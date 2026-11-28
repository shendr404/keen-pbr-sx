#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>

namespace keen_pbr3 {

// Limits for the Xray watchdog. The defaults come from outages on a 254 MB
// router: Xray kept 2365-2489 fds and 130-138 MB (much of it pushed out to
// zram swap) while every client reconnected at once. They sit well below that.
// Memory is resident plus swapped: under swapping the resident part shrinks.
struct XrayWatchdogLimits {
    bool enabled{true};
    long max_rss_kib{100L * 1024L};
    int max_fds{1500};
    int interval_s{15};
    // Minimum time between restarts. It doubles after each restart that follows
    // the previous one within max_backoff_s, and is capped at max_backoff_s.
    int backoff_s{120};
    int max_backoff_s{3600};
    // Consecutive checks with every member of a test group down before that
    // counts as a reason to restart (the probes themselves already apply
    // failover_failures).
    int group_down_checks{2};
};

// What one look at the Xray process found.
struct XraySample {
    bool alive{false};
    int pid{0};
    long rss_kib{0};   // VmRSS
    long swap_kib{0};  // VmSwap: what the kernel has already pushed out
    int fds{0};
    // What the process costs the router, resident or swapped out.
    long memory_kib() const { return rss_kib + swap_kib; }
};

enum class XrayWatchdogAction { none, restart };

struct XrayWatchdogDecision {
    XrayWatchdogAction action{XrayWatchdogAction::none};
    // Why a restart is wanted, even when it is held back by the backoff.
    std::string reason;
    // True when a reason exists but the backoff holds the restart back.
    bool throttled{false};
    int wait_s{0};
};

struct XrayRestartInfo {
    std::string reason;
    std::int64_t unix_time{0};
    bool ok{true};
};

// Pure decision logic with an injected clock. It never touches the process:
// the caller samples, asks evaluate(), restarts, then calls record_restart().
class XrayWatchdog {
public:
    using Clock = std::chrono::steady_clock;

    void set_limits(const XrayWatchdogLimits& limits) { limits_ = limits; }
    const XrayWatchdogLimits& limits() const { return limits_; }

    XrayWatchdogDecision evaluate(const XraySample& sample, bool group_all_down, Clock::time_point now);
    // Counts the restart and starts the next backoff window.
    void record_restart(Clock::time_point now, std::int64_t unix_time, const std::string& reason, bool ok);

    std::uint64_t restarts() const { return restarts_; }
    const std::optional<XrayRestartInfo>& last_restart() const { return last_restart_; }
    int backoff_level() const { return level_; }

private:
    XrayWatchdogLimits limits_;
    std::uint64_t restarts_{0};
    int group_down_checks_{0};
    int level_{0};
    std::optional<Clock::time_point> last_restart_at_;
    Clock::time_point next_allowed_{};
    std::optional<XrayRestartInfo> last_restart_;
};

// Reads the Xray process named in /tmp/keen-pbr-sx-xray.pid: pid, VmRSS, VmSwap
// and the open fd count. Small /proc reads only: it must work while the router swaps.
XraySample sample_xray_process();

// "rss 131072 KiB over the limit of 122880 KiB" style text, shared by the log
// line and the status output.
std::string describe_xray_rss(long rss_kib, long max_kib);

}  // namespace keen_pbr3
