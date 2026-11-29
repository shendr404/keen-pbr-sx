#include "proxy_tuning.hpp"

#include "xray_config.hpp"

#include <algorithm>

namespace keen_pbr3 {
namespace {

int clamp_int(std::int64_t value, int low, int high) {
    return static_cast<int>(std::min<std::int64_t>(std::max<std::int64_t>(value, low), high));
}

}  // namespace

ProxyTuning proxy_tuning_from_config(const Config& config) {
    ProxyTuning out;
    const api::ProxyConfig empty;
    const auto& proxy = config.proxy ? *config.proxy : empty;
    out.xray = proxy.core && *proxy.core == "xray";

    XrayPolicy policy;
    if (proxy.xray_handshake_s) policy.handshake_s = clamp_int(*proxy.xray_handshake_s, 1, 60);
    if (proxy.xray_conn_idle_s) policy.conn_idle_s = clamp_int(*proxy.xray_conn_idle_s, 10, 3600);
    if (proxy.xray_uplink_only_s) policy.uplink_only_s = clamp_int(*proxy.xray_uplink_only_s, 0, 600);
    if (proxy.xray_downlink_only_s) policy.downlink_only_s = clamp_int(*proxy.xray_downlink_only_s, 0, 600);
    out.policy = sanitize_xray_policy(policy);

    XrayWatchdogLimits limits;
    if (proxy.xray_watchdog) limits.enabled = *proxy.xray_watchdog;
    if (proxy.xray_max_rss_mb) limits.max_rss_kib = static_cast<long>(clamp_int(*proxy.xray_max_rss_mb, 16, 4096)) * 1024L;
    if (proxy.xray_max_fds) limits.max_fds = clamp_int(*proxy.xray_max_fds, 64, 65535);
    if (proxy.xray_watchdog_interval_s) limits.interval_s = clamp_int(*proxy.xray_watchdog_interval_s, 5, 3600);
    if (proxy.xray_restart_backoff_s) limits.backoff_s = clamp_int(*proxy.xray_restart_backoff_s, 30, 3600);
    limits.max_backoff_s = std::max(limits.max_backoff_s, limits.backoff_s);
    out.watchdog = limits;

    // The default is the previous behaviour with sing-box (one failed probe) and
    // two in a row with Xray, where a CPU-loaded core fails probes it could pass.
    out.failover_failures = proxy.failover_failures ? clamp_int(*proxy.failover_failures, 1, 10)
                                                    : (out.xray ? 2 : 1);
    return out;
}

}  // namespace keen_pbr3
