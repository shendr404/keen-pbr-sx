#include <doctest/doctest.h>

#include "routing/urltest_manager.hpp"

namespace keen_pbr3 {
namespace {

UrltestState state_for(OutboundType type) {
    UrltestState state;
    state.config.type = type;
    state.config.tolerance_ms = 10;
    OutboundGroup preferred;
    OutboundGroup fallback;
    const auto member = [type](const char* tag, const char* target) {
        api::OutboundGroupMemberElement value;
        value.outbound = tag;
        if (type == OutboundType::ICMPTEST) value.target = target;
        return value;
    };
    preferred.members = std::vector<api::OutboundGroupMemberElement>{
        member("a", "1.1.1.1"), member("b", "8.8.8.8")};
    fallback.members = std::vector<api::OutboundGroupMemberElement>{member("c", "9.9.9.9")};
    state.config.outbound_groups = std::vector<OutboundGroup>{preferred, fallback};
    for (const auto* tag : {"a", "b", "c"}) {
        state.circuit_breakers.emplace(tag, CircuitBreaker(CircuitBreakerConfig{}));
    }
    return state;
}

URLTestResult result(bool success, uint32_t latency) {
    URLTestResult value;
    value.success = success;
    value.latency_ms = latency;
    return value;
}

} // namespace

TEST_CASE("URLTEST and ICMPTEST share selection and tolerance behavior") {
    for (const auto type : {OutboundType::URLTEST, OutboundType::ICMPTEST}) {
        CAPTURE(type);
        auto state = state_for(type);
        CHECK(select_test_group_outbound(state).empty());

        state.last_results = {{"a", result(true, 30)}, {"b", result(true, 20)}};
        CHECK(select_test_group_outbound(state) == "a");
        CHECK(select_test_group_usable_outbounds(state) ==
              std::vector<std::string>{"a", "b"});

        state.selected_outbound = "a";
        state.last_results["a"] = result(true, 35);
        CHECK(select_test_group_outbound(state) == "b");

        state.selected_outbound = "b";
        state.last_results["b"] = result(false, 0);
        CHECK(select_test_group_outbound(state) == "a");

        state.last_results["a"] = result(false, 0);
        state.last_results["c"] = result(true, 50);
        CHECK(select_test_group_outbound(state) == "c");
    }
}

TEST_CASE("balance candidates use only the first healthy priority tier") {
    auto state = state_for(OutboundType::URLTEST);
    state.last_results = {{"a", result(false, 0)}, {"b", result(true, 20)},
                          {"c", result(true, 1)}};
    CHECK(select_test_group_usable_outbounds(state) ==
          std::vector<std::string>{"b"});
}

} // namespace keen_pbr3

namespace keen_pbr3 {

TEST_CASE("failover hysteresis: a single failed probe does not switch the group") {
    auto state = state_for(OutboundType::URLTEST);
    state.last_results = {{"a", result(true, 30)}, {"b", result(true, 20)}, {"c", result(true, 50)}};
    state.selected_outbound = select_test_group_outbound(state);
    REQUIRE(state.selected_outbound == "a");

    // Two failures in a row are needed (the Xray default). The first is held.
    const auto first = apply_probe_result(state, "a", result(false, 0), 2);
    CHECK(first.held);
    CHECK_FALSE(first.went_down);
    CHECK(first.failures == 1);
    CHECK(state.last_results.at("a").success);
    CHECK(select_test_group_outbound(state) == "a");

    // A success in between resets the count.
    CHECK_FALSE(apply_probe_result(state, "a", result(true, 31), 2).held);
    CHECK(state.consecutive_failures.at("a") == 0);
    CHECK(apply_probe_result(state, "a", result(false, 0), 2).held);

    const auto second = apply_probe_result(state, "a", result(false, 0), 2);
    CHECK_FALSE(second.held);
    CHECK(second.went_down);
    CHECK(second.failures == 2);
    CHECK_FALSE(state.last_results.at("a").success);
    CHECK(select_test_group_outbound(state) == "b");
}

TEST_CASE("failover hysteresis: threshold 1 keeps the original behaviour, a new member is down at once") {
    auto state = state_for(OutboundType::ICMPTEST);
    state.last_results = {{"a", result(true, 30)}};
    const auto outcome = apply_probe_result(state, "a", result(false, 0), 1);
    CHECK_FALSE(outcome.held);
    CHECK(outcome.went_down);
    CHECK_FALSE(state.last_results.at("a").success);

    // Never succeeded: nothing to keep, even with a higher threshold.
    const auto fresh = apply_probe_result(state, "b", result(false, 0), 3);
    CHECK_FALSE(fresh.held);
    CHECK_FALSE(fresh.went_down);
    CHECK_FALSE(state.last_results.at("b").success);

    CHECK(test_group_failure_confirmed(true, 1, 1));
    CHECK_FALSE(test_group_failure_confirmed(true, 1, 2));
    CHECK(test_group_failure_confirmed(true, 2, 2));
    CHECK(test_group_failure_confirmed(false, 1, 5));
    CHECK(test_group_failure_confirmed(true, 1, 0));  // a bad threshold counts as 1
}

TEST_CASE("failover hysteresis: with three failures a member survives two bad probes") {
    auto state = state_for(OutboundType::URLTEST);
    state.last_results = {{"a", result(true, 30)}, {"b", result(true, 40)}};
    CHECK(apply_probe_result(state, "a", result(false, 0), 3).held);
    CHECK(apply_probe_result(state, "a", result(false, 0), 3).held);
    CHECK(select_test_group_usable_outbounds(state) == std::vector<std::string>{"a", "b"});
    CHECK(apply_probe_result(state, "a", result(false, 0), 3).went_down);
    CHECK(select_test_group_usable_outbounds(state) == std::vector<std::string>{"b"});
}

}  // namespace keen_pbr3
