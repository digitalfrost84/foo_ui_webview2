// OriginPolicy.cpp
#include "pch.h"
#include "webview/OriginPolicy.h"

#include <algorithm>
#include <format>

namespace origin_policy {
namespace {

std::wstring LowerAscii(std::wstring_view text) {
    std::wstring out(text);
    for (wchar_t& c : out) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    }
    return out;
}

// 十进制 1..65535。前导零按数值重写，与浏览器序列化后的形态一致。
bool ParsePort(std::wstring_view text, unsigned& port) {
    if (text.empty()) return false;
    unsigned value = 0;
    for (wchar_t c : text) {
        if (c < L'0' || c > L'9') return false;
        if (value <= 65535) {
            value = value * 10 + static_cast<unsigned>(c - L'0');
        }
    }
    if (value < 1 || value > 65535) return false;
    port = value;
    return true;
}

// 恰好四段、每段 1–3 位十进制且不超过 255，首段为 127；同时产出无前导零的标准形态。
bool TryParseLoopbackIpv4(std::wstring_view host, std::wstring* canonicalOut = nullptr) {
    unsigned parts = 0;
    unsigned octets[4] = {};
    while (true) {
        const size_t dot = host.find(L'.');
        const std::wstring_view part = host.substr(0, dot);
        if (part.empty() || part.size() > 3) return false;
        unsigned value = 0;
        for (wchar_t c : part) {
            if (c < L'0' || c > L'9') return false;
            value = value * 10 + static_cast<unsigned>(c - L'0');
        }
        if (value > 255 || parts >= 4) return false;
        octets[parts++] = value;
        if (dot == std::wstring_view::npos) break;
        host.remove_prefix(dot + 1);
    }
    if (parts != 4 || octets[0] != 127) return false;
    if (canonicalOut) {
        *canonicalOut = std::format(L"{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3]);
    }
    return true;
}

bool IsExpandedIpv6Loopback(std::wstring_view host) {
    if (host == L"[::1]" || host == L"[0:0:0:0:0:0:0:1]") return true;
    if (host.size() < 4 || host.front() != L'[' || host.back() != L']') return false;
    std::wstring_view inner = host.substr(1, host.size() - 2);
    // Match 8 colon-separated hex groups equal to 0..0:1
    unsigned groups = 0;
    while (true) {
        const size_t colon = inner.find(L':');
        const std::wstring_view part = inner.substr(0, colon);
        if (part.empty() || part.size() > 4) return false;
        unsigned val = 0;
        for (wchar_t c : part) {
            unsigned d = 0;
            if (c >= L'0' && c <= L'9') d = static_cast<unsigned>(c - L'0');
            else if (c >= L'a' && c <= L'f') d = 10u + static_cast<unsigned>(c - L'a');
            else if (c >= L'A' && c <= L'F') d = 10u + static_cast<unsigned>(c - L'A');
            else return false;
            val = (val << 4) | d;
        }
        ++groups;
        if (colon == std::wstring_view::npos) {
            return groups == 8 && val == 1;
        }
        if (val != 0 || groups >= 8) return false;
        inner.remove_prefix(colon + 1);
    }
}

}  // namespace

std::wstring OriginOf(std::wstring_view url) {
    const size_t schemeEnd = url.find(L"://");
    if (schemeEnd == std::wstring_view::npos) return {};
    const std::wstring scheme = LowerAscii(url.substr(0, schemeEnd));
    unsigned defaultPort = 0;
    if (scheme == L"https") {
        defaultPort = 443;
    } else if (scheme == L"http") {
        defaultPort = 80;
    } else {
        return {};
    }

    // 反斜杠在 http(s) 地址里与斜杠等价，同样结束主机段。
    const std::wstring_view rest = url.substr(schemeEnd + 3);
    const std::wstring_view authority = rest.substr(0, rest.find_first_of(L"/\\?#"));
    // 带用户信息的地址一律不认：真正的主机在 @ 之后，前面那段可以写成任何受信任的来源。
    if (authority.empty() || authority.find(L'@') != std::wstring_view::npos) return {};

    std::wstring_view host = authority;
    std::wstring_view portText;
    if (authority.front() == L'[') {
        const size_t close = authority.find(L']');
        if (close == std::wstring_view::npos) return {};
        host = authority.substr(0, close + 1);
        const std::wstring_view after = authority.substr(close + 1);
        if (!after.empty()) {
            if (after.front() != L':') return {};
            portText = after.substr(1);
        }
    } else {
        const size_t colon = authority.find(L':');
        if (colon != std::wstring_view::npos) {
            host = authority.substr(0, colon);
            portText = authority.substr(colon + 1);
        }
    }
    if (host.empty() || host == L"[]") return {};
    for (wchar_t c : host) {
        if (c <= 0x20 || c == 0x7F) return {};
    }

    std::wstring canonicalHost;
    if (host.front() == L'[' && IsExpandedIpv6Loopback(host)) {
        canonicalHost = L"[::1]";
    } else if (host.front() != L'[' && TryParseLoopbackIpv4(host, &canonicalHost)) {
        // WHATWG URL canonicalizes leading-zero IPv4 octets (e.g. 127.000.0.1 -> 127.0.0.1).
    } else {
        canonicalHost = LowerAscii(host);
    }
    std::wstring origin = scheme + L"://" + canonicalHost;
    // 冒号后为空等同省略端口。
    if (!portText.empty()) {
        unsigned port = 0;
        if (!ParsePort(portText, port)) return {};
        if (port != defaultPort) origin += std::format(L":{}", port);
    }
    return origin;
}

std::wstring DevServerOrigin(bool useDevServer, const std::string& urlUtf8) {
    if (!useDevServer || urlUtf8.empty()) return {};
    const auto size = static_cast<int>(urlUtf8.size());
    const int length = MultiByteToWideChar(CP_UTF8, 0, urlUtf8.data(), size, nullptr, 0);
    if (length <= 0) return {};
    std::wstring wide(static_cast<size_t>(length), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, urlUtf8.data(), size, wide.data(), length);
    return OriginOf(wide);
}

bool IsTrustedPage(std::wstring_view url, const std::vector<std::wstring>& registered) {
    if (url == kInlinePageSource) return true;
    const std::wstring origin = OriginOf(url);
    if (origin.empty()) return false;
    if (origin == kBundledOrigin) return true;
    return std::ranges::find(registered, origin) != registered.end();
}

bool IsLoopbackOrigin(std::wstring_view origin) {
    const size_t schemeEnd = origin.find(L"://");
    if (schemeEnd == std::wstring_view::npos) return false;
    const std::wstring_view authority = origin.substr(schemeEnd + 3);
    if (!authority.empty() && authority.front() == L'[') {
        const size_t close = authority.find(L']');
        if (close == std::wstring_view::npos) return false;
        const std::wstring_view host = authority.substr(0, close + 1);
        if (close + 1 < authority.size() && authority[close + 1] != L':') return false;
        return IsExpandedIpv6Loopback(host);
    }
    std::wstring_view host = authority.substr(0, authority.find(L':'));
    if (host.ends_with(L'.')) host.remove_suffix(1);
    return host == L"localhost" || TryParseLoopbackIpv4(host);
}

std::wstring PanelUrlTrustedOrigin(std::wstring_view url, std::wstring_view approvedOrigin) {
    std::wstring origin = OriginOf(url);
    if (origin.empty()) return {};
    if (origin == kBundledOrigin || IsLoopbackOrigin(origin) || origin == approvedOrigin) return origin;
    return {};
}

}  // namespace origin_policy
