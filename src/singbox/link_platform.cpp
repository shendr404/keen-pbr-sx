#include "link_store.hpp"
#include "xray_config.hpp"

#include "../http/http_client.hpp"
#include "../util/safe_exec.hpp"

#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <thread>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <sys/types.h>
#include <unistd.h>

namespace keen_pbr3 {
namespace {

std::string start_stop_daemon() {
    for (const char* path : {"/opt/sbin/start-stop-daemon", "/opt/bin/start-stop-daemon",
                             "/usr/sbin/start-stop-daemon", "/sbin/start-stop-daemon"}) {
        std::ifstream probe(path);
        if (probe) return path;
    }
    return "start-stop-daemon";
}

bool singbox_script(const char* action) {
    for (const char* script : {"/opt/etc/init.d/S99sing-box", "/opt/etc/init.d/S98sing-box"}) {
        std::ifstream probe(script);
        if (!probe) continue;
        const auto result = safe_exec_capture_with_timeouts(
            {script, action}, safe_exec_timeouts(), true, 0, true, false);
        return result.exit_code == 0;
    }
    return std::string(action) == "stop";
}

void stop_packaged_xray() {
    // The Entware init must not also hold a TUN. Stopping it does not write flash.
    for (const char* script : {"/opt/etc/init.d/S24xray", "/opt/etc/init.d/S22xray", "/opt/etc/init.d/S99xray"}) {
        std::ifstream probe(script);
        if (!probe) continue;
        safe_exec_capture_with_timeouts({script, "stop"}, safe_exec_timeouts(), true, 0, true, false);
    }
}

// True when /proc has a process whose name is exactly comm_name.
bool process_named(const std::string& comm_name) {
    std::error_code ec;
    for (const auto& entry : std::filesystem::directory_iterator("/proc", ec)) {
        const auto name = entry.path().filename().string();
        if (name.empty() || name.find_first_not_of("0123456789") != std::string::npos) continue;
        std::ifstream comm(entry.path() / "comm");
        std::string text;
        if (comm && std::getline(comm, text) && text == comm_name) return true;
    }
    return false;
}

// The process named in the pid file is alive and is xray.
bool xray_alive() {
    std::ifstream input("/tmp/keen-pbr-sx-xray.pid");
    long pid = 0;
    if (!(input >> pid) || pid <= 0) return false;
    std::ifstream comm("/proc/" + std::to_string(pid) + "/comm");
    std::string text;
    return comm && std::getline(comm, text) && text == "xray";
}

// Stops the xray named in the pid file without start-stop-daemon: SIGTERM, a
// short wait, then SIGKILL. A restart must not hang on a process that is busy
// on a swapping router, and must not start a second Xray next to it.
void terminate_xray(int term_wait_ms, int kill_wait_ms) {
    std::ifstream input("/tmp/keen-pbr-sx-xray.pid");
    long pid = 0;
    if (!(input >> pid) || pid <= 1 || !xray_alive()) return;
    const auto wait_dead = [&](int ms) {
        for (int waited = 0; waited < ms; waited += 100) {
            if (!xray_alive()) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        return !xray_alive();
    };
    ::kill(static_cast<pid_t>(pid), SIGTERM);
    if (wait_dead(term_wait_ms)) return;
    ::kill(static_cast<pid_t>(pid), SIGKILL);
    wait_dead(kill_wait_ms);
}

bool xray_process(const std::string& action, const std::string& bin, const std::string& config) {
    if (action == "alive") return xray_alive();
    const auto ssd = start_stop_daemon();
    const std::string pid = "/tmp/keen-pbr-sx-xray.pid";
    if (action != "stop") stop_packaged_xray();
    if (action == "stop") {
        terminate_xray(3000, 3000);
        const auto result = safe_exec_capture_with_timeouts(
            {ssd, "-K", "-p", pid}, safe_exec_timeouts(), true, 0, true, false);
        return result.exit_code == 0 || result.exit_code == 1;
    }
    terminate_xray(3000, 3000);
    safe_exec_capture_with_timeouts({ssd, "-K", "-p", pid}, safe_exec_timeouts(), true, 0, true, false);
    // xray.json sends warnings and errors to this file. Start each run with an
    // empty one so it stays small on tmpfs.
    { std::ofstream truncate(kXrayLogPath, std::ios::trunc); }
    const auto result = safe_exec_capture_with_timeouts(
        {ssd, "-S", "-b", "-m", "-p", pid, "-x", bin, "--", "run", "-format", "json", "-c", config},
        safe_exec_timeouts(), true, 0, true, false);
    return result.exit_code == 0;
}

bool interface_up(const std::string& name) {
    if (name.empty() || name.find('/') != std::string::npos) return false;
    std::ifstream input("/sys/class/net/" + name + "/flags");
    if (!input) return false;
    std::string text;
    input >> text;
    if (text.empty()) return false;
    try {
        return (std::stoul(text, nullptr, 0) & 0x1U) != 0;  // IFF_UP
    } catch (const std::exception&) {
        return false;
    }
}

bool wait_interfaces_up(const std::vector<std::string>& names, int timeout_ms) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        bool all = true;
        for (const auto& name : names) {
            if (!interface_up(name)) {
                all = false;
                break;
            }
        }
        if (all) return true;
        if (std::chrono::steady_clock::now() >= deadline) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
}

std::string read_meminfo() {
    std::ifstream input("/proc/meminfo");
    std::ostringstream buffer;
    buffer << input.rdbuf();
    return buffer.str();
}

}  // namespace

SingboxLinkService make_singbox_link_service() {
    SingboxPaths paths;
    if (const char* value = std::getenv("KEEN_PBR_SINGBOX_STORE")) paths.store = value;
    if (const char* value = std::getenv("KEEN_PBR_SINGBOX_CONFIG")) paths.singbox_config = value;
    if (const char* value = std::getenv("KEEN_PBR_SINGBOX_BIN")) paths.singbox_bin = value;

    return SingboxLinkService(
        paths,
        [bin = paths.singbox_bin](const std::string& config, std::string* error) {
            // Keep a bounded merged stderr so the UI can show the FATAL/ERROR line.
            // format_singbox_check_error redacts uuids, passwords and keys.
            const auto result = safe_exec_capture_with_timeouts(
                {bin, "check", "-c", config}, safe_exec_timeouts(), false, std::size_t{2} * 1024U, true, true);
            if (error) *error = result.timed_out ? "timed out" : result.stdout_output;
            return result.exit_code;
        },
        {},
        [] {
            if (!singbox_script("restart")) throw std::runtime_error("sing-box restart failed");
            return true;
        },
        [](const std::string& url, const SubscriptionStopFn& stopping) {
            HttpClient client;
            client.set_timeout(std::chrono::seconds{20});
            client.set_max_response_size(std::size_t{2} * 1024U * 1024U);
            // Do not wait behind unrelated transfers outside curl's timeout.
            return client.download(url, {0, true, stopping});
        },
        {},
        [](const std::string& core, const std::string& action, const std::string& bin, const std::string& config) {
            if (core == "sing-box") {
                if (action == "alive") return process_named("sing-box");
                return singbox_script(action == "stop" ? "stop" : "restart");
            }
            return xray_process(action, bin, config);
        },
        [](const std::string& bin, const std::string& config, std::string* error) {
            const auto result = safe_exec_capture_with_timeouts(
                {bin, "run", "-test", "-format", "json", "-c", config}, safe_exec_timeouts(), false, std::size_t{2} * 1024U, true, true);
            if (error) *error = result.timed_out ? "xray run -test timed out" : result.stdout_output;
            return result.exit_code;
        },
        [](const std::string& bin) {
            const auto result = safe_exec_capture_with_timeouts(
                {bin, "version"}, safe_exec_timeouts(), false, std::size_t{2} * 1024U, true, true);
            return result.stdout_output;
        },
        [] { return ram_total_kib(read_meminfo()); }, wait_interfaces_up, sample_xray_process);
}

}  // namespace keen_pbr3
