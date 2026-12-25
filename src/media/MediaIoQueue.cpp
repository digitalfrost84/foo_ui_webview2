#include "pch.h"
#include "media/MediaFile.h"
#include <chrono>
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace media {
namespace {

void PinMediaModule() noexcept {
    HMODULE module = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                       reinterpret_cast<LPCWSTR>(&PinMediaModule), &module);
}

class IoQueue {
public:
    struct Task { std::function<void()> run; std::function<void()> cancelled; };
    explicit IoQueue(unsigned threads) : state_(std::make_shared<State>()) {
        try {
            for (unsigned i = 0; i < threads; ++i) {
                auto state = state_;
                threads_.emplace_back([state = std::move(state)] { Run(state); });
            }
        } catch (...) {
            Stop();
            throw;
        }
    }
    ~IoQueue() { Stop(); }
    bool Enqueue(Task task) {
        std::lock_guard lock(state_->mutex);
        if (state_->stopping || state_->tasks.size() >= 32) return false;
        state_->tasks.push_back(std::move(task));
        state_->wake.notify_one();
        return true;
    }
    void Stop() {
        // Swap out pending tasks and thread handles under lock so reentrant Stop() calls
        // during task.cancelled() cannot double-join threads_.
        std::deque<Task> abandoned;
        std::vector<std::thread> toJoin;
        {
            std::lock_guard lock(state_->mutex);
            state_->stopping = true;
            detail::ioStopping.store(true, std::memory_order_release);
            abandoned.swap(state_->tasks);
            toJoin.swap(threads_);
        }
        // Wake workers immediately before running callbacks on the main thread.
        state_->wake.notify_all();
        for (auto& task : abandoned) if (task.cancelled) {
            try { task.cancelled(); } catch (...) {
                // 单个取消通知失败不能跳过其余任务和线程的退出清理。
            }
        }
        // Bound shutdown wait so a hung SMB/kernel driver ignoring CancelSynchronousIo
        // cannot freeze foobar2000 exit indefinitely. Workers hold shared_ptr<State> and
        // pin the DLL if detached so late unblocking never touches freed memory or unmapped code.
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        bool pinned = false;
        for (auto& thread : toJoin) {
            if (!thread.joinable()) continue;
            bool finished = false;
            while (std::chrono::steady_clock::now() < deadline) {
                if (WaitForSingleObject(thread.native_handle(), 20) == WAIT_OBJECT_0) {
                    finished = true;
                    break;
                }
                CancelSynchronousIo(thread.native_handle());
            }
            if (finished) {
                thread.join();
            } else {
                if (!pinned) {
                    PinMediaModule();
                    pinned = true;
                }
                thread.detach();
            }
        }
    }

private:
    struct State {
        std::mutex mutex;
        std::condition_variable wake;
        std::deque<Task> tasks;
        bool stopping = false;
    };

    static void Run(const std::shared_ptr<State>& state) {
        for (;;) {
            Task task;
            {
                std::unique_lock lock(state->mutex);
                state->wake.wait(lock, [&state] { return state->stopping || !state->tasks.empty(); });
                if (state->stopping) return;
                task = std::move(state->tasks.front());
                state->tasks.pop_front();
            }
            try { task.run(); }
            catch (...) {
                // 失败通知投递时也可能分配失败；cancelled 可能操作 COM，不能改在 worker 执行。
                if (!detail::ioStopping.load(std::memory_order_acquire)) {
                    try { if (task.cancelled) fb2k::inMainThread(std::move(task.cancelled)); }
                    catch (...) {
                        // 无法投递时保留主线程清理责任，不能在 worker 上释放 COM 请求。
                    }
                }
            }
        }
    }
    std::shared_ptr<State> state_;
    std::vector<std::thread> threads_;
};

std::unique_ptr<IoQueue>& Queue() { static std::unique_ptr<IoQueue> queue; return queue; }
std::unique_ptr<IoQueue>& ScanQueue() { static std::unique_ptr<IoQueue> queue; return queue; }
bool Enqueue(std::unique_ptr<IoQueue>& queue, unsigned threads, std::function<void()> task, std::function<void()> cancelled) {
    if (detail::ioStopping.load(std::memory_order_acquire)) return false;
    if (!queue) queue = std::make_unique<IoQueue>(threads);
    return queue->Enqueue({std::move(task), std::move(cancelled)});
}
class Shutdown : public initquit {
public:
    void on_init() override {
        // IO 线程按首次请求延迟创建；此服务只登记退出清理。
    }
    void on_quit() override { StopMediaIo(); }
};
static initquit_factory_t<Shutdown> shutdown;

}  // namespace

bool QueueMediaIo(std::function<void()> task, std::function<void()> cancelled) {
    return Enqueue(Queue(), 2, std::move(task), std::move(cancelled));
}
bool QueueMediaScan(std::function<void()> task, std::function<void()> cancelled) {
    return Enqueue(ScanQueue(), 1, std::move(task), std::move(cancelled));
}
void StopMediaIo() {
    detail::ioStopping.store(true, std::memory_order_release);
    if (Queue()) Queue()->Stop();
    if (ScanQueue()) ScanQueue()->Stop();
}

}  // namespace media
