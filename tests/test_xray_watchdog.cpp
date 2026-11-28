#include <doctest/doctest.h>

#include "../src/log/event_log.hpp"
#include "../src/singbox/proxy_tuning.hpp"
#include "../src/singbox/xray_config.hpp"
#include "../src/singbox/xray_watchdog.hpp"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <thread>

#include <csignal>
#include <sys/wait.h>
#include <unistd.h>

using namespace keen_pbr3;
using std::chrono::seconds;

namespace {

XraySample healthy() { return XraySample{true, 4242, 60L * 1024L, 0, 300}; }

}  // namespace

TEST_CASE("xray watchdog: healthy process, no action") {
    XrayWatchdog watchdog;
    const auto now = XrayWatchdog::Clock::now();
    const auto decision = watchdog.evaluate(healthy(), false, now);
    CHECK(decision.action == XrayWatchdogAction::none);
    CHECK(decision.reason.empty());
    CHECK_FALSE(decision.throttled);
}

TEST_CASE("xray watchdog: swapped-out memory counts, a small resident size does not hide a big process") {
    XrayWatchdog watchdog;
    const auto now = XrayWatchdog::Clock::now();
    XraySample sample;
    sample.alive = true;
    sample.pid = 1;
    sample.rss_kib = 30L * 1024L;   // the kernel has pushed most of it out to zram
    sample.swap_kib = 80L * 1024L;
    sample.fds = 100;
    CHECK(sample.memory_kib() == 110L * 1024L);
    const auto decision = watchdog.evaluate(sample, false, now);
    CHECK(decision.action == XrayWatchdogAction::restart);
    CHECK(decision.reason.find("110 MiB (30 resident + 80 swapped)") != std::string::npos);

    sample.swap_kib = 60L * 1024L;
    XrayWatchdog other;
    CHECK(other.evaluate(sample, false, now).action == XrayWatchdogAction::none);
}

TEST_CASE("xray watchdog: thresholds are strict, over the limit restarts") {
    XrayWatchdog watchdog;
    XrayWatchdogLimits limits;  // 100 MiB, 1500 fds
    watchdog.set_limits(limits);
    const auto now = XrayWatchdog::Clock::now();

    auto at_limit = healthy();
    at_limit.rss_kib = limits.max_rss_kib;
    at_limit.fds = limits.max_fds;
    CHECK(watchdog.evaluate(at_limit, false, now).action == XrayWatchdogAction::none);

    auto memory = healthy();
    memory.rss_kib = limits.max_rss_kib + 1;
    const auto by_memory = watchdog.evaluate(memory, false, now);
    CHECK(by_memory.action == XrayWatchdogAction::restart);
    CHECK(by_memory.reason.find("memory") != std::string::npos);

    auto fds = healthy();
    fds.fds = limits.max_fds + 1;
    const auto by_fds = watchdog.evaluate(fds, false, now);
    CHECK(by_fds.action == XrayWatchdogAction::restart);
    CHECK(by_fds.reason.find("1501 open file descriptors") != std::string::npos);

    const auto dead = watchdog.evaluate(XraySample{}, false, now);
    CHECK(dead.action == XrayWatchdogAction::restart);
    CHECK(dead.reason.find("not running") != std::string::npos);
}

TEST_CASE("xray watchdog: a group that stays down restarts only after two checks") {
    XrayWatchdog watchdog;
    const auto now = XrayWatchdog::Clock::now();
    CHECK(watchdog.evaluate(healthy(), true, now).action == XrayWatchdogAction::none);
    const auto second = watchdog.evaluate(healthy(), true, now + seconds(30));
    CHECK(second.action == XrayWatchdogAction::restart);
    CHECK(second.reason.find("test group") != std::string::npos);

    // A recovery in between resets the count.
    XrayWatchdog other;
    CHECK(other.evaluate(healthy(), true, now).action == XrayWatchdogAction::none);
    CHECK(other.evaluate(healthy(), false, now + seconds(30)).action == XrayWatchdogAction::none);
    CHECK(other.evaluate(healthy(), true, now + seconds(60)).action == XrayWatchdogAction::none);
}

TEST_CASE("xray watchdog: backoff holds restarts back and doubles") {
    XrayWatchdog watchdog;
    XrayWatchdogLimits limits;
    limits.backoff_s = 120;
    limits.max_backoff_s = 3600;
    watchdog.set_limits(limits);
    auto bad = healthy();
    bad.fds = 5000;

    const auto t0 = XrayWatchdog::Clock::now();
    CHECK(watchdog.evaluate(bad, false, t0).action == XrayWatchdogAction::restart);
    watchdog.record_restart(t0, 1000, "fds", true);
    CHECK(watchdog.restarts() == 1);
    CHECK(watchdog.last_restart()->reason == "fds");

    // Within the first 120 s the restart is wanted but throttled.
    const auto held = watchdog.evaluate(bad, false, t0 + seconds(60));
    CHECK(held.action == XrayWatchdogAction::none);
    CHECK(held.throttled);
    CHECK_FALSE(held.reason.empty());
    CHECK(held.wait_s >= 60);
    CHECK(held.wait_s <= 61);

    // After it, allowed again. The next window is twice as long.
    const auto t1 = t0 + seconds(121);
    CHECK(watchdog.evaluate(bad, false, t1).action == XrayWatchdogAction::restart);
    watchdog.record_restart(t1, 1121, "fds", true);
    CHECK(watchdog.backoff_level() == 1);
    CHECK(watchdog.evaluate(bad, false, t1 + seconds(200)).throttled);
    CHECK(watchdog.evaluate(bad, false, t1 + seconds(241)).action == XrayWatchdogAction::restart);

    // A long quiet time resets the escalation.
    const auto t2 = t1 + seconds(3 * 3600);
    watchdog.record_restart(t2, 5000, "memory", true);
    CHECK(watchdog.backoff_level() == 0);
    CHECK(watchdog.restarts() == 3);
}

TEST_CASE("xray watchdog: the backoff never exceeds its cap") {
    XrayWatchdog watchdog;
    XrayWatchdogLimits limits;
    limits.backoff_s = 600;
    limits.max_backoff_s = 900;
    watchdog.set_limits(limits);
    auto bad = healthy();
    bad.rss_kib = 500L * 1024L;
    auto now = XrayWatchdog::Clock::now();
    for (int i = 0; i < 6; ++i) {
        watchdog.record_restart(now, i, "memory", true);
        now += seconds(1);
    }
    CHECK(watchdog.evaluate(bad, false, now + seconds(901)).action == XrayWatchdogAction::restart);
}

TEST_CASE("xray watchdog: disabled means never") {
    XrayWatchdog watchdog;
    XrayWatchdogLimits limits;
    limits.enabled = false;
    watchdog.set_limits(limits);
    CHECK(watchdog.evaluate(XraySample{}, true, XrayWatchdog::Clock::now()).action == XrayWatchdogAction::none);
}

TEST_CASE("xray policy: defaults and clamping") {
    const auto policy = xray_policy_json(XrayPolicy{});
    const auto& level = policy.at("levels").at("0");
    CHECK(level.at("handshake") == 8);
    CHECK(level.at("connIdle") == 120);
    CHECK(level.at("uplinkOnly") == 2);
    CHECK(level.at("downlinkOnly") == 2);
    CHECK(policy.at("system").at("statsInboundUplink") == false);
    CHECK(policy.at("system").at("statsOutboundDownlink") == false);

    const auto clamped = sanitize_xray_policy(XrayPolicy{0, 5, -4, 99999});
    CHECK(clamped.handshake_s == 1);
    CHECK(clamped.conn_idle_s == 10);
    CHECK(clamped.uplink_only_s == 0);
    CHECK(clamped.downlink_only_s == 600);

    // The rendered config carries it.
    SingboxNode node;
    node.id = "n1";
    node.tag = "n1";
    node.interface_name = "xrtun";
    node.link = "vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443?security=tls&sni=a.example.org&type=tcp#n";
    const auto config = render_xray_config({node}, false, XrayPolicy{5, 60, 1, 3});
    CHECK(config.at("policy").at("levels").at("0").at("handshake") == 5);
    CHECK(config.at("policy").at("levels").at("0").at("connIdle") == 60);
    CHECK(config.at("policy").at("levels").at("0").at("downlinkOnly") == 3);
    CHECK(render_xray_config({node}).at("policy").at("levels").at("0").at("connIdle") == 120);
}

TEST_CASE("proxy tuning: defaults depend on the core, overrides are clamped") {
    Config config;
    auto tuning = proxy_tuning_from_config(config);
    CHECK_FALSE(tuning.xray);
    CHECK(tuning.failover_failures == 1);  // sing-box keeps the original behaviour
    CHECK(tuning.watchdog.enabled);
    CHECK(tuning.watchdog.max_rss_kib == 100L * 1024L);
    CHECK(tuning.watchdog.max_fds == 1500);
    CHECK(tuning.watchdog.interval_s == 15);

    config.proxy = api::ProxyConfig{};
    config.proxy->core = "xray";
    tuning = proxy_tuning_from_config(config);
    CHECK(tuning.xray);
    CHECK(tuning.failover_failures == 2);
    CHECK(tuning.policy.conn_idle_s == 120);

    config.proxy->failover_failures = 3;
    config.proxy->xray_max_rss_mb = 64;
    config.proxy->xray_max_fds = 1000000;
    config.proxy->xray_conn_idle_s = 5;
    config.proxy->xray_watchdog = false;
    config.proxy->xray_restart_backoff_s = 300;
    tuning = proxy_tuning_from_config(config);
    CHECK(tuning.failover_failures == 3);
    CHECK(tuning.watchdog.max_rss_kib == 64L * 1024L);
    CHECK(tuning.watchdog.max_fds == 65535);
    CHECK(tuning.policy.conn_idle_s == 10);
    CHECK_FALSE(tuning.watchdog.enabled);
    CHECK(tuning.watchdog.backoff_s == 300);

    config.proxy->core = "sing-box";
    config.proxy->failover_failures.reset();
    CHECK(proxy_tuning_from_config(config).failover_failures == 1);
}

TEST_CASE("event log: lines are appended in full and rotated") {
    const auto dir = std::filesystem::temp_directory_path() / "keen-pbr-sx-event-log";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const auto path = (dir / "events.log").string();
    set_event_log_path(path);
    const std::string long_text(3000, 'x');
    event_log_append("Test group 'xr_auto' switch old='a' new='b' reason=selected_path_unhealthy conntrack=delete-mark " +
                     long_text);
    std::ifstream input(path);
    std::stringstream body;
    body << input.rdbuf();
    CHECK(body.str().find("reason=selected_path_unhealthy conntrack=delete-mark") != std::string::npos);
    CHECK(body.str().find(long_text) != std::string::npos);  // not truncated

    for (int i = 0; i < 100; ++i) event_log_append(std::string(4000, 'y'));
    CHECK(std::filesystem::exists(path + ".1"));
    CHECK(std::filesystem::file_size(path) < 300 * 1024);
    set_event_log_path("/tmp/keen-pbr-sx-events.log");
    std::filesystem::remove_all(dir);
}

// Samples a real process named "xray" (a copy of sleep) through the pid file
// the daemon uses. Skipped when a real pid file exists on the machine.
TEST_CASE("sample_xray_process reads memory, swap and fds from /proc") {
    const std::string pid_file = "/tmp/keen-pbr-sx-xray.pid";
    if (std::filesystem::exists(pid_file)) return;
    const auto dir = std::filesystem::temp_directory_path() / "keen-pbr-sx-sample-xray";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    std::error_code ec;
    std::filesystem::copy_file("/bin/sleep", dir / "xray", ec);
    if (ec) return;
    const pid_t child = ::fork();
    REQUIRE(child >= 0);
    if (child == 0) {
        ::execl((dir / "xray").c_str(), "xray", "30", static_cast<char*>(nullptr));
        ::_exit(127);
    }
    for (int i = 0; i < 100; ++i) {  // wait for exec: comm turns into "xray"
        std::ifstream comm("/proc/" + std::to_string(child) + "/comm");
        std::string name;
        if (comm && std::getline(comm, name) && name == "xray") break;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    { std::ofstream(pid_file) << child << "\n"; }
    const auto sample = sample_xray_process();
    ::kill(child, SIGKILL);
    ::waitpid(child, nullptr, 0);
    std::filesystem::remove(pid_file);
    std::filesystem::remove_all(dir);
    CHECK(sample.alive);
    CHECK(sample.pid == child);
    CHECK(sample.rss_kib > 0);
    CHECK(sample.swap_kib >= 0);
    CHECK(sample.fds >= 3);  // stdin, stdout, stderr at least
    // The process is gone and the pid file with it: nothing is reported alive.
    CHECK_FALSE(sample_xray_process().alive);
}
