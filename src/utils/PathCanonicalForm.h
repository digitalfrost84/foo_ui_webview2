#pragma once
// ============================================
// PathCanonicalForm.h - 路径规范化 (canonical + 8.3 展开) 的单点实现
// ============================================
//
// 从 PathSecurity.h 抽出为独立单元。抽出的理由是可测性而非分层美感:
// PathSecurity.h 依赖 foobar2000 SDK 头链, 而测试工程刻意 build against
// tests/compat/fb2k_types.h 以避开完整 SDK —— SDK 会拉入 winsock2.h, 与测试
// pch 已含的 windows.h (winsock v1) 冲突, 主项目靠 WIN32_LEAN_AND_MEAN 规避,
// 测试工程没有该定义。本函数只需 STL 与 Win32, 抽出后单元测试可直接针对真实
// 现断言, 而不必像其余五个 PathSecurity 测试那样退化为独立重实现。
//
// ============================================

#include <string>
#include <string_view>
#include <optional>
#include <filesystem>
#include <cwctype>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

namespace path_canonical {

namespace detail {

inline bool IsDriveAbsolute(std::wstring_view p) {
    return p.size() >= 3 &&
           ((p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z')) &&
           p[1] == L':' && (p[2] == L'\\' || p[2] == L'/');
}

inline bool HasRelativeSegment(std::wstring_view p) {
    size_t start = 0;
    for (size_t i = 0; i <= p.size(); ++i) {
        if (i == p.size() || p[i] == L'\\' || p[i] == L'/') {
            const std::wstring_view seg = p.substr(start, i - start);
            size_t dots = 0;
            bool onlyDotsAndSpaces = !seg.empty();
            for (wchar_t c : seg) {
                if (c == L'.') {
                    ++dots;
                } else if (c != L' ') {
                    onlyDotsAndSpaces = false;
                    break;
                }
            }
            if (onlyDotsAndSpaces && dots > 0) return true;
            start = i + 1;
        }
    }
    return false;
}

// foobar2000.exe 未声明 longPathAware, 无 \\?\ 前缀的 Win32 调用在 >= 260 字符时
// 会报 ERROR_FILENAME_EXCED_RANGE (206) 或 ERROR_PATH_NOT_FOUND (3), 既阻断合法长路径
// 又使 >= 260 字符处的联接点与 8.3 短名漏过解析。对盘符绝对路径先按 DOS 规则归一分隔符与
// 末尾空格/句点, 再挂上 \\?\ 交内核解析, 返回前剥回常规形态。
inline std::wstring ToExtendedDrivePath(const std::wstring& input) {
    if (!IsDriveAbsolute(input)) {
        return input;
    }
    if (HasRelativeSegment(input)) {
        if (input.size() < MAX_PATH) {
            return input;
        }
        std::wstring lex = std::filesystem::path(input).lexically_normal().wstring();
        while (lex.size() > 3 && (lex.back() == L' ' || lex.back() == L'.')) {
            lex.pop_back();
        }
        return IsDriveAbsolute(lex) ? (L"\\\\?\\" + lex) : input;
    }
    std::wstring norm;
    norm.reserve(input.size() + 4);
    norm.append(L"\\\\?\\");
    norm.push_back(input[0]);
    norm.push_back(L':');
    norm.push_back(L'\\');
    for (size_t i = 3; i < input.size(); ++i) {
        const wchar_t c = input[i] == L'/' ? L'\\' : input[i];
        if (c == L'\\' && norm.back() == L'\\') continue;
        norm.push_back(c);
    }
    while (norm.size() > 7 && (norm.back() == L' ' || norm.back() == L'.')) {
        norm.pop_back();
    }
    return norm;
}

inline std::wstring StripExtendedPrefix(std::wstring p) {
    if (p.starts_with(L"\\\\?\\UNC\\")) {
        return L"\\\\" + p.substr(8);
    }
    if (p.starts_with(L"\\\\?\\")) {
        p.erase(0, 4);
    }
    return p;
}

}  // namespace detail

// 请求校验侧使用的 fail-closed 规范化入口: 文件系统异常时返回 std::nullopt,
// 拒绝退回未解析的原字符串。
inline std::optional<std::wstring> TryResolveToCanonicalForm(const std::wstring& input, wchar_t systemDrive) {
    if (input.empty()) {
        return input;
    }

    // 解析符号链接到真实路径 (防止符号链接绕过)
    std::wstring resolved;
    try {
        const std::wstring query = detail::ToExtendedDrivePath(input);
        if (std::filesystem::exists(query)) {
            resolved = std::filesystem::canonical(query).wstring();
        } else {
            resolved = std::filesystem::weakly_canonical(query).wstring();
        }
    } catch (...) {
        return std::nullopt;
    }
    resolved = detail::StripExtendedPrefix(std::move(resolved));

    // 展开 8.3 短文件名 (防止 PROGRA~1 等绕过黑名单)
    //
    // 仅对系统盘执行: 8.3 展开的唯一消费者是黑白名单前缀匹配，而
    //   - ValidatePath 对非系统盘在盘符判断处直接放行，不查黑白名单;
    //   - ValidateMediaWriteAccess 的黑名单全是本机系统目录，非系统盘匹配不上;
    //   - 其写白名单 (profile/temp) 若在非系统盘则匹配失败，落到"非系统盘放行"，
    //     方向是更严格而非更宽松。
    //
    // 判据必须取 canonical **之后**的盘符: 按 raw 路径盘符提前跳过会让
    // D:\link -> C:\Windows\System32 的 junction 被当作非系统盘，绕过黑名单。
    const bool onSystemDrive = resolved.length() >= 2 &&
                               resolved[1] == L':' &&
                               ::towupper(resolved[0]) == ::towupper(systemDrive);
    if (onSystemDrive) {
        // 两段式调用: 缓冲区不足时 GetLongPathNameW 返回所需长度而不写入，
        // 旧实现只判 len < MAX_PATH 会静默跳过超长路径的展开，形成黑名单弱化点。
        // 传入 \\?\ 前缀使 >= MAX_PATH 的系统盘路径在未声明 longPathAware 时仍能展开短名。
        const std::wstring longQuery = detail::IsDriveAbsolute(resolved)
                                           ? (L"\\\\?\\" + resolved)
                                           : resolved;
        wchar_t stackBuf[MAX_PATH];
        DWORD len = GetLongPathNameW(longQuery.c_str(), stackBuf, MAX_PATH);
        if (len > 0 && len < MAX_PATH) {
            resolved = detail::StripExtendedPrefix(std::wstring(stackBuf, len));
        } else if (len >= MAX_PATH) {
            std::wstring longPath(len, L'\0');
            DWORD written = GetLongPathNameW(longQuery.c_str(), longPath.data(), len);
            if (written > 0 && written < len) {
                longPath.resize(written);
                resolved = detail::StripExtendedPrefix(std::move(longPath));
            }
        }
    }

    return resolved;
}

// 把路径规范化到前缀匹配所用的统一形态: canonical 解析 + 系统盘 8.3 短名展开。
//
// 名单建表与 PassBasicPathSafetyChecks 共用同一套规范化规则, 因为三张名单的条目必须与
// 被判定的 realPath 处于同一形态。名单存原始路径而判定用 canonical 后的路径时,
// 经 junction / 符号链接 / 已知文件夹重定向的机器上前缀匹配恒 miss, 名单静默失效
// (实测: profile 目录 junction 到非系统盘后, temp 写白名单整体失效)。
//
// 失败一律回退原值而非抛出: 名单建表在单例构造期运行, 此时个别目录可能尚不可访问,
// 回退到未解析形态只会让该条目匹配面变窄, 方向安全; 请求校验侧应调用
// TryResolveToCanonicalForm 做到 fail-closed。
inline std::wstring ResolveToCanonicalForm(const std::wstring& input, wchar_t systemDrive) {
    if (auto resolved = TryResolveToCanonicalForm(input, systemDrive)) {
        return std::move(*resolved);
    }
    return input;
}

}  // namespace path_canonical
