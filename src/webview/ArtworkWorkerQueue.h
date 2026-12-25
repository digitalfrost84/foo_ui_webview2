#pragma once
// ArtworkWorkerQueue — safe async artwork extraction off the UI thread.
//
// Bounded queue + single-flight + cancel-aware abort.
// Two lanes, one request in flight on each: a cover whose media file is slow to
// open (a share, a mapped network drive, a cloud placeholder) moves to the slow
// lane, so it holds up only other slow covers. Same split as api::MediaReadQueue.
// Extraction runs on fb2k::inCpuWorkerThread (NOT raw std::thread).
// foobar2000 album-art SDK asserts when called from non-fb2k worker threads
// (crash failure_00000252: uBugCheck inside GetArtworkBinaryForMetadbHandle).
// Completions post via fb2k::inMainThread back to the owner thread.
// Include only after pch.h (depends on foobar2000 SDK types).

#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "api/ArtworkApi.h"
#include "utils/ImageUtils.h"
#include "utils/SlowMediaPath.h"

namespace artwork_worker {

inline constexpr size_t kMaxArtworkSourceBytes = static_cast<size_t>(64) * 1024 * 1024;
inline constexpr uint32_t kMaxArtworkSourceDimension = 16384;
inline constexpr uint64_t kMaxArtworkSourcePixels = 64ull * 1024 * 1024;
inline constexpr size_t kMaxUnresizedCacheBytes = static_cast<size_t>(2) * 1024 * 1024;
inline constexpr size_t kMaxUnresizedFallbackBytes = static_cast<size_t>(16) * 1024 * 1024;

// Header-level dimension check before WIC decode to reject crafted decompression-bomb images
// (e.g. 30000x30000 PNG) without allocating multi-GiB WIC scanline buffers.
inline bool ExceedsSafeImageDimensions(const uint8_t* data, size_t len) {
    if (!data || len == 0 || len > kMaxArtworkSourceBytes) return true;
    const auto badDims = [](uint64_t w, uint64_t h) {
        return w == 0 || h == 0 ||
               w > kMaxArtworkSourceDimension || h > kMaxArtworkSourceDimension ||
               w * h > kMaxArtworkSourcePixels;
    };
    const auto u16be = [&](size_t off) -> uint16_t {
        return static_cast<uint16_t>((static_cast<uint16_t>(data[off]) << 8) | data[off + 1]);
    };
    const auto u32be = [&](size_t off) -> uint32_t {
        return (static_cast<uint32_t>(data[off]) << 24) |
               (static_cast<uint32_t>(data[off + 1]) << 16) |
               (static_cast<uint32_t>(data[off + 2]) << 8) |
               static_cast<uint32_t>(data[off + 3]);
    };
    const auto u16le = [&](size_t off) -> uint16_t {
        return static_cast<uint16_t>(data[off] | (static_cast<uint16_t>(data[off + 1]) << 8));
    };
    const auto u32le = [&](size_t off) -> uint32_t {
        return static_cast<uint32_t>(data[off]) |
               (static_cast<uint32_t>(data[off + 1]) << 8) |
               (static_cast<uint32_t>(data[off + 2]) << 16) |
               (static_cast<uint32_t>(data[off + 3]) << 24);
    };

    // PNG: 89 50 4E 47 0D 0A 1A 0A + IHDR
    static constexpr uint8_t kPngSig[8] = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
    if (len >= 24 && std::memcmp(data, kPngSig, 8) == 0 && std::memcmp(data + 12, "IHDR", 4) == 0) {
        return badDims(u32be(16), u32be(20));
    }

    // GIF: GIF87a / GIF89a
    if (len >= 10 && (std::memcmp(data, "GIF87a", 6) == 0 || std::memcmp(data, "GIF89a", 6) == 0)) {
        return badDims(u16le(6), u16le(8));
    }

    // BMP: 'B','M'
    if (len >= 26 && data[0] == 'B' && data[1] == 'M') {
        const uint32_t dibSize = u32le(14);
        if (dibSize == 12) {
            return badDims(u16le(18), u16le(20));
        }
        if (dibSize >= 40) {
            const int64_t rawW = static_cast<int32_t>(u32le(18));
            const int64_t rawH = static_cast<int32_t>(u32le(22));
            if (rawW <= 0 || rawH == 0) return true;
            const uint64_t absH = rawH < 0 ? static_cast<uint64_t>(-rawH) : static_cast<uint64_t>(rawH);
            return badDims(static_cast<uint64_t>(rawW), absH);
        }
    }

    // WebP: RIFF....WEBP
    if (len >= 25 && std::memcmp(data, "RIFF", 4) == 0 && std::memcmp(data + 8, "WEBP", 4) == 0) {
        if (len >= 30 && std::memcmp(data + 12, "VP8 ", 4) == 0 &&
            data[23] == 0x9D && data[24] == 0x01 && data[25] == 0x2A) {
            return badDims(u16le(26) & 0x3FFFu, u16le(28) & 0x3FFFu);
        }
        if (std::memcmp(data + 12, "VP8L", 4) == 0 && data[20] == 0x2F) {
            const uint32_t bits = u32le(21);
            return badDims((bits & 0x3FFFu) + 1u, ((bits >> 14) & 0x3FFFu) + 1u);
        }
        if (len >= 30 && std::memcmp(data + 12, "VP8X", 4) == 0) {
            const uint64_t w = (static_cast<uint64_t>(data[24]) |
                                (static_cast<uint64_t>(data[25]) << 8) |
                                (static_cast<uint64_t>(data[26]) << 16)) + 1ull;
            const uint64_t h = (static_cast<uint64_t>(data[27]) |
                                (static_cast<uint64_t>(data[28]) << 8) |
                                (static_cast<uint64_t>(data[29]) << 16)) + 1ull;
            return badDims(w, h);
        }
    }

    // JPEG: FF D8 ... SOF markers
    if (len >= 4 && data[0] == 0xFF && data[1] == 0xD8) {
        size_t pos = 2;
        while (pos + 1 < len) {
            if (data[pos] != 0xFF) {
                ++pos;
                continue;
            }
            while (pos < len && data[pos] == 0xFF) {
                ++pos;
            }
            if (pos >= len) break;
            const uint8_t marker = data[pos++];
            if (marker == 0xD9 || marker == 0xDA) break;  // EOI or SOS
            if (marker == 0x00 || marker == 0x01 || (marker >= 0xD0 && marker <= 0xD8)) continue;
            if (pos + 2 > len) break;
            const uint16_t segLen = u16be(pos);
            if (segLen < 2 || pos + segLen > len) break;
            const bool isSof = (marker >= 0xC0 && marker <= 0xCF) &&
                               marker != 0xC4 && marker != 0xC8 && marker != 0xCC;
            if (isSof && segLen >= 7) {
                return badDims(u16be(pos + 5), u16be(pos + 3));
            }
            pos += segLen;
        }
    }

    return false;
}

// Result produced by the worker; owner thread builds the WebView2 response.
struct ArtworkResult {
    int statusCode = 500;
    std::vector<uint8_t> bytes;  // legacy / single-caller buffer
    std::shared_ptr<const std::vector<uint8_t>> sharedBytes;  // zero-copy across single-flight followers & cache hits
    std::string mime;
    std::string etag;
    bool is304 = false;
    bool isNegative = false;  // 404 from extractor → write L1N
    std::string negCacheKey;
    std::string cacheKey;  // for L1 write-back on 200
    std::string fingerprint;  // source fingerprint captured with the request; stored on L1 write-back
};

using CompletionFn = std::function<void(ArtworkResult)>;
struct WorkItem;
// Runs on the worker before extraction and may answer the request itself.
using PrepareFn = std::function<std::optional<ArtworkResult>(WorkItem&, abort_callback&)>;

struct WorkItem {
    std::string pathUtf8;
    std::string nativePath;  // container file without |subsong:N; empty when not a local file
    std::string artworkType;
    int maxSize = 0;
    std::string flightKey;  // identical requests share one extraction; empty → no single-flight
    std::string ifNoneMatchEtag;

    // Filled by `prepare` from the cover's source files.
    std::string cacheKey;  // empty if maxSize==0
    std::string negCacheKey;
    std::string fingerprint;  // empty when no source file was resolved
    std::string etag;

    uint64_t navGen = 0;
    uint64_t hostGen = 0;

    std::shared_ptr<abort_callback_impl> abort;
    PrepareFn prepare;
    CompletionFn complete;
};

class ArtworkWorkerQueue {
public:
    // A cover wall submits every visible tile at once; a rejected request
    // gets 503 and the page shows no cover, since <img> does not retry.
    static constexpr size_t kMaxQueueDepth = 512;

    ArtworkWorkerQueue() = default;

    ~ArtworkWorkerQueue() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            running_ = false;
        }
        // Complete every outstanding deferral, then wait for in-flight CPU work.
        DrainAll();
        {
            std::unique_lock<std::mutex> lock(mutex_);
            cv_.wait(lock, [this]() {
                return std::ranges::none_of(lanes_, [](const Lane& lane) { return lane.busy; });
            });
        }
    }

    static std::string FlightKeyFor(const WorkItem& item) {
        if (item.flightKey.empty()) return {};
        return item.flightKey + "#" + std::to_string(item.hostGen) + ":" + std::to_string(item.navGen);
    }

    // Returns false if queue is full and no older normal-lane item can be displaced (caller responds 503).
    // Call from owner thread only.
    bool Submit(WorkItem item) {
        std::vector<CompletionFn> evictedCompletions;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!running_) {
                return false;
            }

            // single-flight keyed by (flightKey, hostGen, navGen) so a fresh post-navigation
            // request can never attach to an aborted leader from a prior navigation.
            constexpr size_t kMaxFollowersPerFlight = 64;
            const std::string sfKey = FlightKeyFor(item);
            if (!sfKey.empty()) {
                auto fit = singleFlight_.find(sfKey);
                if (fit != singleFlight_.end()) {
                    if (fit->second.size() >= kMaxFollowersPerFlight) {
                        return false;
                    }
                    fit->second.push_back(std::move(item.complete));
                    return true;  // follower does not count against depth
                }
            }

            if (lanes_[kNormal].queue.size() + lanes_[kSlow].queue.size() >= kMaxQueueDepth) {
                if (lanes_[kNormal].queue.empty()) {
                    return false;
                }
                // Displace the oldest queued normal-lane request (already scrolled off-screen)
                // so the newest visible-viewport tile is never rejected with 503.
                WorkItem oldest = std::move(lanes_[kNormal].queue.front());
                lanes_[kNormal].queue.pop_front();
                if (oldest.abort) {
                    oldest.abort->abort();
                }
                if (oldest.complete) {
                    evictedCompletions.push_back(std::move(oldest.complete));
                }
                const std::string oldSfKey = FlightKeyFor(oldest);
                if (!oldSfKey.empty()) {
                    auto oldFit = singleFlight_.find(oldSfKey);
                    if (oldFit != singleFlight_.end()) {
                        for (auto& fn : oldFit->second) {
                            if (fn) evictedCompletions.push_back(std::move(fn));
                        }
                        singleFlight_.erase(oldFit);
                    }
                }
            }

            if (!sfKey.empty()) {
                singleFlight_[sfKey] = {};  // register leader
            }
            lanes_[kNormal].queue.push_back(std::move(item));
            PumpLocked(kNormal);
        }

        if (!evictedCompletions.empty()) {
            ArtworkResult displaced;
            displaced.statusCode = 503;
            for (auto& fn : evictedCompletions) {
                PostCompletion(std::move(fn), displaced);
            }
        }
        return true;
    }

    // Cancel queued items that are stale (generation changed).
    // Aborts the item so Execute() returns 503; completion still runs via Dispatch.
    void CancelStale(uint64_t currentNavGen, uint64_t currentHostGen) {
        std::lock_guard<std::mutex> lock(mutex_);
        for (Lane& lane : lanes_) {
            for (auto& item : lane.queue) {
                if (item.navGen != currentNavGen || item.hostGen != currentHostGen) {
                    if (item.abort) {
                        item.abort->abort();
                    }
                }
            }
            if (lane.inFlightAbort) {
                if (lane.inFlightNavGen != currentNavGen || lane.inFlightHostGen != currentHostGen) {
                    lane.inFlightAbort->abort();
                }
            }
        }
    }

    // Drain all outstanding work (on host close).
    // Every queued completion is invoked with 503 so deferrals never hang.
    void DrainAll() {
        std::vector<CompletionFn> toComplete;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            running_ = false;
            for (Lane& lane : lanes_) {
                for (auto& item : lane.queue) {
                    if (item.abort) {
                        item.abort->abort();
                    }
                    if (item.complete) {
                        toComplete.push_back(std::move(item.complete));
                    }
                }
                lane.queue.clear();
                if (lane.inFlightAbort) {
                    lane.inFlightAbort->abort();
                }
            }

            for (auto& entry : singleFlight_) {
                for (auto& fn : entry.second) {
                    if (fn) {
                        toComplete.push_back(std::move(fn));
                    }
                }
            }
            singleFlight_.clear();
        }

        ArtworkResult cancelled;
        cancelled.statusCode = 503;
        for (auto& fn : toComplete) {
            PostCompletion(std::move(fn), cancelled);
        }
    }

private:
    struct Lane {
        std::deque<WorkItem> queue;
        bool busy = false;
        std::shared_ptr<abort_callback_impl> inFlightAbort;
        uint64_t inFlightNavGen = 0;
        uint64_t inFlightHostGen = 0;
    };

    static constexpr size_t kNormal = 0;
    static constexpr size_t kSlow = 1;

    // Must hold mutex_.
    void PumpLocked(size_t laneIndex) {
        Lane& lane = lanes_[laneIndex];
        if (!running_ || lane.busy || lane.queue.empty()) {
            return;
        }

        // Pop LIFO on the normal lane so the user's current visible viewport is serviced
        // ahead of off-screen covers queued during rapid scrolling; keep FIFO on the slow lane.
        WorkItem item = (laneIndex == kNormal)
            ? std::move(lane.queue.back())
            : std::move(lane.queue.front());
        if (laneIndex == kNormal) {
            lane.queue.pop_back();
        } else {
            lane.queue.pop_front();
        }
        lane.busy = true;
        lane.inFlightAbort = item.abort;
        lane.inFlightNavGen = item.navGen;
        lane.inFlightHostGen = item.hostGen;

        // Run extraction on foobar2000 CPU worker — raw std::thread causes uBugCheck.
        fb2k::inCpuWorkerThread([this, laneIndex, item = std::move(item)]() mutable {
            // The probe may touch a dead volume, which is why it runs here and not
            // in Submit on the main thread. Once the queue stops, the slow lane no
            // longer starts work, so the item runs here and still completes its deferral.
            if (laneIndex == kNormal &&
                !(item.abort && item.abort->is_aborting()) &&
                slow_media_path::IsSlow(item.nativePath.empty() ? item.pathUtf8 : item.nativePath)) {
                std::lock_guard<std::mutex> lock(mutex_);
                if (running_ && !(item.abort && item.abort->is_aborting())) {
                    lanes_[kSlow].queue.push_back(std::move(item));
                    FinishLocked(kNormal);
                    PumpLocked(kSlow);
                    PumpLocked(kNormal);
                    return;
                }
            }

            ArtworkResult result = Execute(item);
            Dispatch(item, std::move(result));

            {
                std::lock_guard<std::mutex> lock(mutex_);
                FinishLocked(laneIndex);
                PumpLocked(laneIndex);
            }
        });
    }

    // Must hold mutex_.
    void FinishLocked(size_t laneIndex) {
        Lane& lane = lanes_[laneIndex];
        lane.inFlightAbort = nullptr;
        lane.inFlightNavGen = 0;
        lane.inFlightHostGen = 0;
        lane.busy = false;
        cv_.notify_all();
    }

    // Cloud Files placeholders (OneDrive Files On-Demand and the like) that are
    // not on disk carry RECALL_ON_DATA_ACCESS; reading one downloads the file.
    static bool IsOnlineOnlyFile(const std::string& nativePath) {
        if (nativePath.empty()) {
            return false;
        }
        const DWORD attrs = GetFileAttributesW(
            pfc::stringcvt::string_wide_from_utf8(nativePath.c_str()).get_ptr());
        return attrs != INVALID_FILE_ATTRIBUTES &&
               (attrs & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0;
    }

    ArtworkResult Execute(WorkItem& item) {
        ArtworkResult result;

        if (item.abort && item.abort->is_aborting()) {
            result.statusCode = 503;
            return result;
        }

        try {
            // Looking for a picture is not worth downloading the whole media file.
            if (IsOnlineOnlyFile(item.nativePath)) {
                result.statusCode = 404;
                return result;
            }

            // The item's aborter reaches the SDK calls, so CancelStale/DrainAll
            // interrupt an in-flight item instead of waiting for it to finish.
            abort_callback& abort = item.abort
                ? static_cast<abort_callback&>(*item.abort)
                : static_cast<abort_callback&>(fb2k::noAbort);
            if (item.prepare) {
                if (auto answered = item.prepare(item, abort)) {
                    return std::move(*answered);
                }
            }
            result.etag = item.etag;
            result.negCacheKey = item.negCacheKey;
            result.cacheKey = item.cacheKey;
            result.fingerprint = item.fingerprint;

            artwork_internal::BinaryArtwork artwork;
            const bool found = artwork_internal::GetArtworkBinaryForPath(
                item.pathUtf8, item.artworkType, artwork, abort);

            if (item.abort && item.abort->is_aborting()) {
                result.statusCode = 503;
                return result;
            }

            if (!found || artwork.bytes.empty()) {
                result.statusCode = 404;
                result.isNegative = true;
                return result;
            }

            if (artwork.bytes.size() > kMaxArtworkSourceBytes ||
                ExceedsSafeImageDimensions(artwork.bytes.data(), artwork.bytes.size())) {
                result.cacheKey.clear();
                result.statusCode = 415;
                return result;
            }

            if (item.maxSize > 0) {
                int outW = 0, outH = 0;
                const char* outMime = nullptr;
                auto resized = ResizeImageWIC(
                    artwork.bytes.data(),
                    artwork.bytes.size(),
                    item.maxSize,
                    outW,
                    outH,
                    outMime);

                if (!resized.empty()) {
                    result.sharedBytes = std::make_shared<const std::vector<uint8_t>>(std::move(resized));
                    result.mime = outMime ? outMime : "image/jpeg";
                } else if (outW > 0) {
                    // Source dimensions already fit within maxSize; avoid caching oversized uncompressed blobs.
                    if (artwork.bytes.size() > kMaxUnresizedCacheBytes) {
                        result.cacheKey.clear();
                    }
                    result.sharedBytes = std::make_shared<const std::vector<uint8_t>>(std::move(artwork.bytes));
                    result.mime = artwork.mimeType;
                } else {
                    // WIC failed to decode: never poison ScaledArtworkCache with corrupt/unresized bytes.
                    result.cacheKey.clear();
                    if (artwork.mimeType == "application/octet-stream" ||
                        artwork.bytes.size() > kMaxUnresizedFallbackBytes) {
                        result.statusCode = 415;
                        return result;
                    }
                    result.sharedBytes = std::make_shared<const std::vector<uint8_t>>(std::move(artwork.bytes));
                    result.mime = artwork.mimeType;
                }
            } else {
                result.cacheKey.clear();
                result.sharedBytes = std::make_shared<const std::vector<uint8_t>>(std::move(artwork.bytes));
                result.mime = artwork.mimeType;
            }
            result.statusCode = 200;
        } catch (const exception_aborted&) {
            result.statusCode = 503;
        } catch (const std::exception& ex) {
            LOG("[ArtworkWorker] exception: ", ex.what());
            result.statusCode = 500;
        } catch (...) {
            LOG("[ArtworkWorker] unknown exception");
            result.statusCode = 500;
        }

        return result;
    }

    void Dispatch(const WorkItem& leader, ArtworkResult result) {
        std::vector<CompletionFn> followers;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const std::string sfKey = FlightKeyFor(leader);
            if (!sfKey.empty()) {
                auto fit = singleFlight_.find(sfKey);
                if (fit != singleFlight_.end()) {
                    followers = std::move(fit->second);
                    singleFlight_.erase(fit);
                }
            }
        }

        if (!result.sharedBytes && !result.bytes.empty()) {
            result.sharedBytes = std::make_shared<const std::vector<uint8_t>>(std::move(result.bytes));
        }

        if (followers.empty()) {
            PostCompletion(leader.complete, std::move(result));
            return;
        }

        ArtworkResult followerResult = result;
        followerResult.cacheKey.clear();  // Leader writes L1 cache once; followers share sharedBytes zero-copy.
        PostCompletion(leader.complete, std::move(result));
        for (auto& fn : followers) {
            PostCompletion(std::move(fn), followerResult);
        }
    }

    static void PostCompletion(CompletionFn fn, ArtworkResult r) {
        if (!fn) {
            return;
        }
        try {
            fb2k::inMainThread([fn = std::move(fn), r = std::move(r)]() mutable {
                if (fn) {
                    fn(std::move(r));
                }
            });
        } catch (...) {
            // Never invoke a moved-from std::function or call STA WebView2 COM APIs on a worker thread.
        }
    }

    mutable std::mutex mutex_;
    std::condition_variable cv_;
    Lane lanes_[2];
    bool running_ = true;

    std::unordered_map<std::string, std::vector<CompletionFn>> singleFlight_;
};

}  // namespace artwork_worker
