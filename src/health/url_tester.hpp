#pragma once

#include "../config/config.hpp"
#include "../http/http_transport.hpp"

#include <chrono>
#include <functional>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

namespace keen_pbr3 {

// Keep urltest probe timeouts independent from circuit-breaker cooldowns.
constexpr uint32_t kDefaultUrltestProbeTimeoutMs = 5000;
// No probe attempt waits longer than this, whatever the config says: a probe
// that hangs on a broken path must not hold an executor thread for minutes.
constexpr uint32_t kMaxUrltestProbeTimeoutMs = 15000;
// The address of a probe host is looked up again at most this often.
constexpr auto kProbeHostRefresh = std::chrono::minutes(10);

struct ProbeTarget {
    std::string host;
    std::string port;
};
// Host and port of an http(s) URL. Empty for an address literal or anything
// odd, which needs no lookup anyway.
std::optional<ProbeTarget> probe_target_of(const std::string& url);

struct URLTestResult {
    bool success{false};
    // Millisecond latency drives selection (thresholds are in ms).
    uint32_t latency_ms{0};
    // Sub-millisecond latency for metrics; when unset, latency_ms is used.
    // min/max are only filled by ICMP probes (fastest/slowest reply).
    std::optional<uint32_t> latency_us;
    std::optional<uint32_t> latency_min_us;
    std::optional<uint32_t> latency_max_us;
    std::string error;
    std::optional<std::string> probe_target;
    std::optional<uint32_t> packets_attempted;
    std::optional<uint32_t> packets_sent;
    std::optional<uint32_t> packets_received;
    std::optional<uint32_t> packets_failed;
};

class URLTester {
public:
    URLTester();
    explicit URLTester(std::shared_ptr<HttpTransport> transport);
    ~URLTester();

    URLTester(const URLTester&) = delete;
    URLTester& operator=(const URLTester&) = delete;

    // Test a URL through an outbound identified by its fwmark.
    // Uses CURLOPT_MARK to route test traffic via the correct routing table.
    // Retries up to retry.attempts times with retry.interval_ms delay between attempts.
    // Returns the result with latency_ms from the fastest successful attempt.
    // When ipv6_enabled is false, every attempt is IPv4. When it is true, an
    // attempt starts on either family and, after a timeout, connect, or TLS
    // failure, retries once on IPv4 inside the same attempt.
    URLTestResult test(const std::string& url, uint32_t fwmark,
                       uint32_t timeout_ms, const RetryConfig& retry,
                       bool ipv6_enabled = true, const std::function<bool()>& cancelled = {});

    // Drops the remembered addresses (tests).
    void forget_probe_hosts();

private:
    struct HostAddresses {
        std::string v4;
        std::string v6;
        std::chrono::steady_clock::time_point refreshed{};
    };
    URLTestResult test_once(const std::string& url, uint32_t fwmark,
                            uint32_t timeout_ms, HttpIpResolve ip_resolve,
                            const std::function<bool()>& cancelled);
    URLTestResult perform_probe(const std::string& url, uint32_t fwmark, uint32_t timeout_ms,
                                HttpIpResolve ip_resolve, const std::string& pinned_address,
                                std::string* primary_ip, const std::function<bool()>& cancelled);
    std::shared_ptr<HttpTransport> transport_;
    // The probe host (www.gstatic.com) is resolved once through the normal
    // resolver and then remembered. A probe through a broken tunnel must not
    // fail on a lookup that itself rides that tunnel.
    std::mutex hosts_mutex_;
    std::map<std::string, HostAddresses> hosts_;
};

} // namespace keen_pbr3
