#pragma once

#include "../config/config.hpp"
#include "xray_policy.hpp"
#include "xray_watchdog.hpp"

namespace keen_pbr3 {

// The proxy.* knobs that tune Xray and test-group failover, with their defaults
// applied and every value clamped to the range the schema allows.
struct ProxyTuning {
    bool xray{false};
    XrayPolicy policy;
    XrayWatchdogLimits watchdog;
    // Failed probes in a row before a test-group member is declared down.
    int failover_failures{1};
};

ProxyTuning proxy_tuning_from_config(const Config& config);

}  // namespace keen_pbr3
