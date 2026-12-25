// PortHub.cpp - Cross-window communication hub implementation
// Part of foo_ui_webview2 - foobar2000 WebView2 UI Plugin
#include "pch.h"
#include "PortHub.h"
#include "ErrorEnvelope.h"
#include "api/EventEmit.h"
#include "../core/WebViewContext.h"
#include <sstream>
#include <iomanip>

// ============================================================================
// Singleton Instance
// ============================================================================

PortHub& PortHub::Instance() {
    static PortHub instance;
    return instance;
}

// ============================================================================
// Helper Functions
// ============================================================================

std::string PortHub::GeneratePortId() {
    std::ostringstream oss;
    oss << "port_" << std::hex << std::setfill('0') << std::setw(8) << (++m_portIdCounter);
    return oss.str();
}

std::vector<api::state::DeletedPayload> PortHub::CollectExpiredStatesLocked() {
    const auto now = std::chrono::steady_clock::now();
    std::vector<api::state::DeletedPayload> expired;

    for (auto it = m_states.begin(); it != m_states.end(); ) {
        if (it->second.expiresAt && *it->second.expiresAt <= now) {
            api::state::DeletedPayload payload;
            payload.key = it->first;
            payload.sourceWindowId = "";  // No source for TTL expiration
            payload.reason = "expired";
            expired.push_back(std::move(payload));
            it = m_states.erase(it);
        } else {
            ++it;
        }
    }
    return expired;
}

static void BroadcastExpiredStates(const std::vector<api::state::DeletedPayload>& expired) {
    for (const auto& payload : expired) {
        api::emit::Broadcast<api::state::events::Deleted>(payload);
    }
}

static void AnnounceDisconnected(const std::string& portId, const std::string& name,
                                 const std::string& windowId) {
    api::port::DisconnectedPayload payload;
    payload.portId = portId;
    payload.name = name;
    payload.windowId = windowId;
    api::emit::Broadcast<api::port::events::Disconnected>(payload);
}

static api::port::MessagePayload MessageTo(const std::string& targetPortId, const std::string& sourcePortId,
                                           const std::string& sourceWindowId, const json& message) {
    api::port::MessagePayload payload;
    payload.portId = targetPortId;
    payload.sourcePortId = sourcePortId;
    payload.sourceWindowId = sourceWindowId;
    payload.message = message;
    return payload;
}

// Epoch milliseconds, the form expiry times are reported in.
static std::int64_t EpochMs(std::chrono::system_clock::time_point time) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(time.time_since_epoch()).count();
}

// ============================================================================
// Port API Implementation
// ============================================================================

api::port::ConnectResult PortHub::CreatePort(const std::string& name, const std::string& windowId,
                                             HWND page) {
    std::string portId;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        portId = GeneratePortId();
        m_ports.Add({portId, name, windowId, page});
    }

    api::port::ConnectedPayload event;
    event.portId = portId;
    event.name = name;
    event.windowId = windowId;
    api::emit::Broadcast<api::port::events::Connected>(event);

    api::port::ConnectResult result;
    result.portId = std::move(portId);
    result.name = name;
    result.windowId = windowId;
    return result;
}

api::Result<void> PortHub::DestroyPort(const std::string& portId, const std::string& callerWindowId) {
    std::optional<port_registry::Port> removed;
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        const auto* info = m_ports.Find(portId);
        if (!info) {
            return api::Fail("Port not found", ApiErrorCode::PORT_NOT_FOUND);
        }

        // Ownership check: only the window that created the port can disconnect it
        if (!callerWindowId.empty() && info->windowId != callerWindowId) {
            return api::Fail("Permission denied: port belongs to another window", ApiErrorCode::PERMISSION_DENIED);
        }

        removed = m_ports.Remove(portId);
    }

    if (removed) {
        AnnounceDisconnected(removed->portId, removed->name, removed->windowId);
    }

    return api::Ok();
}

api::Result<api::port::PostMessageResult> PortHub::PostMessage(const std::string& portId, const json& message,
                                                               const std::string& sourceWindowId) {
    std::vector<std::pair<std::string, std::string>> targets;
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        const auto* senderInfo = m_ports.Find(portId);
        if (!senderInfo) {
            return api::Fail("Port not found", ApiErrorCode::PORT_NOT_FOUND);
        }

        // Verify sender owns this port
        if (!sourceWindowId.empty() && senderInfo->windowId != sourceWindowId) {
            return api::Fail("Port does not belong to caller window", ApiErrorCode::PERMISSION_DENIED);
        }

        for (const auto* target : m_ports.ChannelPorts(senderInfo->name)) {
            if (target->portId == portId) continue; // Skip sender
            targets.emplace_back(target->windowId, target->portId);
        }
    }

    api::port::PostMessageResult result;
    for (const auto& [targetWindowId, targetPortId] : targets) {
        if (api::emit::SendTo<api::port::events::Message>(targetWindowId,
                                                          MessageTo(targetPortId, portId, sourceWindowId, message))) {
            result.recipients++;
        }
    }

    return result;
}

api::Result<void> PortHub::PostMessageTo(const std::string& portId, const std::string& targetPortId,
                                         const json& message, const std::string& sourceWindowId) {
    std::string targetWindowId;
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        // Verify sender port exists
        const auto* senderInfo = m_ports.Find(portId);
        if (!senderInfo) {
            return api::Fail("Sender port not found", ApiErrorCode::PORT_NOT_FOUND);
        }

        // Verify sender owns this port
        if (!sourceWindowId.empty() && senderInfo->windowId != sourceWindowId) {
            return api::Fail("Port does not belong to caller window", ApiErrorCode::PERMISSION_DENIED);
        }

        // Verify target port exists
        const auto* targetInfo = m_ports.Find(targetPortId);
        if (!targetInfo) {
            return api::Fail("Target port not found", ApiErrorCode::TARGET_NOT_FOUND);
        }
        targetWindowId = targetInfo->windowId;
    }

    // The target port is known, so a failed send means its window is gone or
    // did not take the event.
    if (!api::emit::SendTo<api::port::events::Message>(targetWindowId,
                                                       MessageTo(targetPortId, portId, sourceWindowId, message))) {
        return api::Fail("Target window did not receive the message", ApiErrorCode::OPERATION_FAILED,
                         {{"targetPortId", targetPortId}});
    }
    return api::Ok();
}

api::port::GetPortsResult PortHub::GetPorts(const std::optional<std::string>& name) {
    std::lock_guard<std::mutex> lock(m_mutex);

    api::port::GetPortsResult result;
    const auto add = [&result](const port_registry::Port& info) {
        api::port::PortInfo row;
        row.portId = info.portId;
        row.windowId = info.windowId;
        row.name = info.name;
        result.ports.push_back(std::move(row));
    };

    if (name) {
        // Filter by name
        for (const auto* info : m_ports.ChannelPorts(*name)) {
            add(*info);
        }
    } else {
        // Return all ports
        for (const auto& [portId, info] : m_ports.All()) {
            add(info);
        }
    }

    return result;
}

void PortHub::CleanupWindowPorts(const std::string& windowId) {
    std::vector<port_registry::Port> removed;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        removed = m_ports.RemoveWindow(windowId);
    }
    for (const auto& port : removed) {
        AnnounceDisconnected(port.portId, port.name, port.windowId);
    }
}

void PortHub::CleanupPagePorts(HWND page) {
    std::vector<port_registry::Port> removed;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        removed = m_ports.RemovePage(page);
    }
    for (const auto& port : removed) {
        AnnounceDisconnected(port.portId, port.name, port.windowId);
    }
}

// ============================================================================
// Event API Implementation
// ============================================================================

api::event::EmitResult PortHub::EmitEvent(const std::string& event, const json& payload,
                                          const std::string& sourceWindowId, bool excludeSelf) {
    // Build event envelope per design doc: { payload, sourceWindowId }
    // Do not hold m_mutex across WebViewContext/COM dispatch to avoid STA reentrancy deadlocks.
    json envelope = {
        {"payload", payload},
        {"sourceWindowId", sourceWindowId}
    };

    auto& ctx = WebViewContext::GetInstance();
    api::event::EmitResult result;

    if (excludeSelf && !sourceWindowId.empty()) {
        // Get HWND for source window to exclude
        HWND excludeHwnd = ctx.GetHwndByWindowId(sourceWindowId);
        if (excludeHwnd) {
            ctx.BroadcastEventExcept(event, envelope, excludeHwnd);
            const size_t count = ctx.GetInstanceCount();
            result.recipients = count > 0 ? static_cast<std::int64_t>(count - 1) : 0;
        } else {
            ctx.BroadcastEvent(event, envelope);
            result.recipients = static_cast<std::int64_t>(ctx.GetInstanceCount());
        }
    } else {
        ctx.BroadcastEvent(event, envelope);
        result.recipients = static_cast<std::int64_t>(ctx.GetInstanceCount());
    }

    return result;
}

api::Result<void> PortHub::EmitEventTo(const std::string& event, const json& payload,
                                       const std::string& sourceWindowId, const std::string& targetWindowId) {
    json envelope = {
        {"payload", payload},
        {"sourceWindowId", sourceWindowId}
    };

    if (!WebViewContext::GetInstance().SendEventTo(targetWindowId, event, envelope)) {
        return api::Fail("No window has this id", ApiErrorCode::NOT_FOUND, {{"targetWindowId", targetWindowId}});
    }
    return api::Ok();
}

// ============================================================================
// State API Implementation
// ============================================================================

api::state::GetResult PortHub::GetState(const std::string& key) {
    api::state::GetResult result;
    std::vector<api::state::DeletedPayload> expired;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        expired = CollectExpiredStatesLocked();

        auto it = m_states.find(key);
        if (it == m_states.end()) {
            result.exists = false;
        } else {
            result.exists = true;
            result.key = key;
            result.value = it->second.value;
            result.expiresAt = it->second.expiresAtEpochMs;
        }
    }
    BroadcastExpiredStates(expired);
    return result;
}

api::state::SetResult PortHub::SetState(const std::string& key, const json& value,
                                        const std::string& sourceWindowId,
                                        bool silent,
                                        std::optional<int64_t> ttlMs) {
    api::state::SetResult result;
    std::vector<api::state::DeletedPayload> expired;
    std::optional<api::state::ChangedPayload> changed;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        expired = CollectExpiredStatesLocked();

        constexpr size_t kMaxStateKeys = 4096;
        if (!m_states.contains(key) && m_states.size() >= kMaxStateKeys && !m_states.empty()) {
            auto victim = m_states.end();
            for (auto it = m_states.begin(); it != m_states.end(); ++it) {
                if (!it->second.expiresAt) continue;
                if (victim == m_states.end() || *it->second.expiresAt < *victim->second.expiresAt) {
                    victim = it;
                }
            }
            if (victim == m_states.end()) {
                victim = m_states.begin();
            }
            api::state::DeletedPayload evicted;
            evicted.key = victim->first;
            evicted.sourceWindowId = victim->second.expiresAt ? "" : sourceWindowId;
            evicted.reason = victim->second.expiresAt ? "expired" : "deleted";
            expired.push_back(std::move(evicted));
            m_states.erase(victim);
        }

        // Get previous value for event
        json previousValue = nullptr;
        auto existingIt = m_states.find(key);
        if (existingIt != m_states.end()) {
            previousValue = existingIt->second.value;
        }

        StateEntry entry;
        entry.value = value;

        if (ttlMs && *ttlMs > 0) {
            entry.expiresAt = std::chrono::steady_clock::now() + std::chrono::milliseconds(*ttlMs);
            entry.expiresAtEpochMs = EpochMs(std::chrono::system_clock::now() + std::chrono::milliseconds(*ttlMs));
            result.expiresAt = entry.expiresAtEpochMs;
        }

        m_states[key] = std::move(entry);

        if (!silent) {
            api::state::ChangedPayload payload;
            payload.key = key;
            payload.value = value;
            payload.previousValue = previousValue;
            payload.sourceWindowId = sourceWindowId;
            payload.expiresAt = result.expiresAt;
            changed = std::move(payload);
        }
    }
    BroadcastExpiredStates(expired);
    if (changed) {
        api::emit::Broadcast<api::state::events::Changed>(*changed);
    }
    return result;
}

api::state::DeleteResult PortHub::DeleteState(const std::string& key, const std::string& sourceWindowId) {
    api::state::DeleteResult result;
    std::vector<api::state::DeletedPayload> expired;
    std::optional<api::state::DeletedPayload> deleted;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        expired = CollectExpiredStatesLocked();

        auto it = m_states.find(key);
        result.existed = (it != m_states.end());

        if (result.existed) {
            m_states.erase(it);
            api::state::DeletedPayload payload;
            payload.key = key;
            payload.sourceWindowId = sourceWindowId;
            payload.reason = "deleted";
            deleted = std::move(payload);
        }
    }
    BroadcastExpiredStates(expired);
    if (deleted) {
        api::emit::Broadcast<api::state::events::Deleted>(*deleted);
    }
    return result;
}

// Helper: Match key against pattern with * wildcard
static bool MatchPattern(const std::string& key, const std::string& pattern) {
    if (pattern == "*") return true;

    // Simple wildcard matching: only support trailing * (e.g., "lyrics:*")
    if (!pattern.empty() && pattern.back() == '*') {
        return key.starts_with(std::string_view(pattern).substr(0, pattern.length() - 1));
    }

    // Exact match
    return key == pattern;
}

api::state::KeysResult PortHub::GetStateKeys(const std::string& pattern) {
    api::state::KeysResult result;
    std::vector<api::state::DeletedPayload> expired;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        expired = CollectExpiredStatesLocked();

        for (const auto& [key, _] : m_states) {
            if (MatchPattern(key, pattern)) {
                result.keys.push_back(key);
            }
        }
    }
    BroadcastExpiredStates(expired);
    return result;
}
