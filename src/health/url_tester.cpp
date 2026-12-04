#include "url_tester.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <thread>
#include <vector>

namespace keen_pbr3 {
namespace {

bool ipv4_fallback_error(const std::string& error) {
    std::string lower = error;
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return lower.find("timed out") != std::string::npos ||
           lower.find("timeout") != std::string::npos ||
           lower.find("connect") != std::string::npos ||
           lower.find("ssl") != std::string::npos ||
           lower.find("tls") != std::string::npos;
}

bool dns_error(const std::string& error) {
    std::string lower = error;
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return lower.find("resolve") != std::string::npos || lower.find("resolving") != std::string::npos;
}

bool is_address_literal(const std::string& host) {
    if (host.find(':') != std::string::npos) return true;
    return !host.empty() && host.find_first_not_of("0123456789.") == std::string::npos;
}

} // namespace

std::optional<ProbeTarget> probe_target_of(const std::string& url) {
    std::string port;
    size_t start = 0;
    if (url.rfind("https://", 0) == 0) {
        start = 8;
        port = "443";
    } else if (url.rfind("http://", 0) == 0) {
        start = 7;
        port = "80";
    } else {
        return std::nullopt;
    }
    const auto end = url.find_first_of("/?#", start);
    std::string authority = url.substr(start, end == std::string::npos ? std::string::npos : end - start);
    if (authority.empty() || authority.find('@') != std::string::npos || authority.front() == '[') return std::nullopt;
    const auto colon = authority.find(':');
    if (colon != std::string::npos) {
        port = authority.substr(colon + 1);
        authority.resize(colon);
        if (port.empty() || port.find_first_not_of("0123456789") != std::string::npos) return std::nullopt;
    }
    if (authority.empty() || is_address_literal(authority)) return std::nullopt;
    for (char& c : authority) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return ProbeTarget{authority, port};
}

URLTester::URLTester() : URLTester(default_http_transport()) {}
URLTester::URLTester(std::shared_ptr<HttpTransport> transport) : transport_(std::move(transport)) {
    if (!transport_) throw std::invalid_argument("URLTester requires an HTTP transport");
}
URLTester::~URLTester() = default;

void URLTester::forget_probe_hosts() {
    std::lock_guard<std::mutex> lock(hosts_mutex_);
    hosts_.clear();
}

URLTestResult URLTester::test_once(const std::string& url, uint32_t fwmark, uint32_t timeout_ms,
                                   HttpIpResolve ip_resolve, const std::function<bool()>& cancelled) {
    const auto target = probe_target_of(url);
    if (!target) return perform_probe(url, fwmark, timeout_ms, ip_resolve, {}, nullptr, cancelled);

    std::string pinned;
    bool refresh_due = true;
    {
        std::lock_guard<std::mutex> lock(hosts_mutex_);
        const auto found = hosts_.find(target->host);
        if (found != hosts_.end()) {
            const auto& known = found->second;
            if (ip_resolve == HttpIpResolve::v4) pinned = known.v4;
            else if (ip_resolve == HttpIpResolve::v6) pinned = known.v6;
            else pinned = known.v4.empty() ? known.v6 : known.v4;
            refresh_due = known.refreshed == std::chrono::steady_clock::time_point{} ||
                          std::chrono::steady_clock::now() - known.refreshed >= kProbeHostRefresh;
        }
    }
    const auto remember = [&](const std::string& address, bool refreshed) {
        std::lock_guard<std::mutex> lock(hosts_mutex_);
        auto& known = hosts_[target->host];
        if (!address.empty()) (address.find(':') == std::string::npos ? known.v4 : known.v6) = address;
        known.refreshed = refreshed ? std::chrono::steady_clock::now() : std::chrono::steady_clock::time_point{};
    };

    std::string primary;
    if (!pinned.empty() && !refresh_due) {
        // The address is known and fresh: no lookup, the probe cannot fail on DNS.
        auto result = perform_probe(url, fwmark, timeout_ms, ip_resolve, pinned, &primary, cancelled);
        // A failed connection may mean the address went stale. Look it up again
        // on the next probe; if that lookup fails, the old address is used again.
        if (!result.success && !dns_error(result.error)) remember({}, false);
        return result;
    }
    // Unknown or due for a refresh: resolve normally. With a remembered address
    // the lookup gets half the budget and a resolver failure falls back to it.
    const uint32_t first = pinned.empty() ? timeout_ms : std::max<uint32_t>(1U, timeout_ms / 2U);
    const auto started = std::chrono::steady_clock::now();
    auto result = perform_probe(url, fwmark, first, ip_resolve, {}, &primary, cancelled);
    if (result.success) {
        remember(primary, true);
        return result;
    }
    if (pinned.empty() || !dns_error(result.error)) return result;
    remember({}, true);  // the resolver is down: do not try it again for a while
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - started)
                             .count();
    const int64_t remaining = static_cast<int64_t>(timeout_ms) - elapsed;
    if (remaining <= 0) return result;
    auto pinned_result = perform_probe(url, fwmark, static_cast<uint32_t>(remaining), ip_resolve, pinned, &primary, cancelled);
    if (pinned_result.success) return pinned_result;
    pinned_result.error = result.error + "; with the remembered address " + pinned + ": " + pinned_result.error;
    return pinned_result;
}

URLTestResult URLTester::perform_probe(const std::string& url, uint32_t fwmark, uint32_t timeout_ms,
                                       HttpIpResolve ip_resolve, const std::string& pinned_address,
                                       std::string* primary_ip, const std::function<bool()>& cancelled) {
    URLTestResult result;
    HttpTransportRequest request;
    request.url = url;
    request.timeout_ms = static_cast<long>(timeout_ms);
    request.ip_resolve = ip_resolve;
    request.user_agent = "keen-pbr-sx-urltest";
    request.fwmark = fwmark;
    request.max_redirects = 3;
    request.discard_body = true;
    request.cancelled = cancelled;
    if (!pinned_address.empty()) {
        if (const auto target = probe_target_of(url)) {
            request.resolve.push_back(target->host + ":" + target->port + ":" + pinned_address);
        }
    }
    try {
        const auto response = transport_->perform(request);
        if (primary_ip) *primary_ip = response.primary_ip;
        if (response.status_code >= 200 && response.status_code < 300) {
            result.success = true;
            const auto elapsed_us = static_cast<uint32_t>(
                std::min<int64_t>(response.elapsed.count(), UINT32_MAX));
            result.latency_us = elapsed_us;
            result.latency_ms = elapsed_us / 1000;
        } else {
            result.error = "HTTP " + std::to_string(response.status_code);
        }
    } catch (const HttpTransportError& error) {
        result.error = error.what();
    }
    return result;
}

URLTestResult URLTester::test(const std::string& url, uint32_t fwmark, uint32_t timeout_ms,
                              const RetryConfig& retry, bool ipv6_enabled, const std::function<bool()>& cancelled) {
    URLTestResult best;
    best.error = "No attempts made";
    const auto attempts = static_cast<uint32_t>(retry.attempts.value_or(1));
    // One attempt has a single wall-clock budget of timeout_ms. With IPv6
    // enabled, the first try (either family) is limited to half of that so a
    // hung IPv6 handshake cannot consume it all. A timeout, connect, or TLS
    // failure is retried at once over IPv4 with the time still left. The
    // reported latency is only the successful try. retry.attempts repeats
    // this whole budgeted attempt.
    const uint32_t budget = std::min(timeout_ms == 0 ? 1U : timeout_ms, kMaxUrltestProbeTimeoutMs);
    for (uint32_t attempt = 0; attempt < attempts; ++attempt) {
        if (attempt) {
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(retry.interval_ms.value_or(1000));
            while (std::chrono::steady_clock::now() < deadline) {
                if (cancelled && cancelled()) break;
                std::this_thread::sleep_until(std::min(deadline, std::chrono::steady_clock::now() + std::chrono::milliseconds(25)));
            }
        }
        if (cancelled && cancelled()) { best.error = "probe cancelled"; return best; }
        if (!ipv6_enabled) {
            auto result = test_once(url, fwmark, budget, HttpIpResolve::v4, cancelled);
            if (result.success) return result;
            best.error = result.error;
            continue;
        }
        const uint32_t first_budget = std::max<uint32_t>(1U, budget / 2U);
        const auto started = std::chrono::steady_clock::now();
        auto result = test_once(url, fwmark, first_budget, HttpIpResolve::whatever, cancelled);
        if (result.success) return result;
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - started)
                                 .count();
        const auto remaining = elapsed >= static_cast<int64_t>(budget)
                                   ? int64_t{0}
                                   : static_cast<int64_t>(budget) - elapsed;
        if (remaining > 0 && ipv4_fallback_error(result.error)) {
            auto ipv4 = test_once(url, fwmark, static_cast<uint32_t>(remaining), HttpIpResolve::v4, cancelled);
            if (ipv4.success) return ipv4;
            result.error = ipv4.error;
        }
        best.error = result.error;
    }
    return best;
}
} // namespace keen_pbr3
