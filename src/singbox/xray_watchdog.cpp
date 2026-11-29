#include "xray_watchdog.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

namespace keen_pbr3 {
namespace {

// Value in kB of a "Name:   123 kB" line of /proc/<pid>/status, 0 when absent.
long status_kib(const char* text, const char* name) {
    const char* line = std::strstr(text, name);
    if (!line) return 0;
    line += std::strlen(name);
    while (*line == ' ' || *line == '\t') ++line;
    return std::strtol(line, nullptr, 10);
}

}  // namespace


XrayWatchdogDecision XrayWatchdog::evaluate(const XraySample& sample, bool group_all_down,
                                            Clock::time_point now) {
    XrayWatchdogDecision decision;
    if (!limits_.enabled) return decision;

    group_down_checks_ = group_all_down ? group_down_checks_ + 1 : 0;

    if (!sample.alive) {
        decision.reason = "the Xray process is not running";
    } else if (limits_.max_rss_kib > 0 && sample.memory_kib() > limits_.max_rss_kib) {
        decision.reason = "memory " + std::to_string(sample.memory_kib() / 1024) + " MiB (" +
                          std::to_string(sample.rss_kib / 1024) + " resident + " +
                          std::to_string(sample.swap_kib / 1024) + " swapped) is over the limit of " +
                          std::to_string(limits_.max_rss_kib / 1024) + " MiB";
    } else if (limits_.max_fds > 0 && sample.fds > limits_.max_fds) {
        decision.reason = std::to_string(sample.fds) + " open file descriptors, over the limit of " +
                          std::to_string(limits_.max_fds);
    } else if (group_down_checks_ >= std::max(1, limits_.group_down_checks)) {
        decision.reason = "every member of a test group has been down for " +
                          std::to_string(group_down_checks_) + " checks";
    }
    if (decision.reason.empty()) return decision;

    if (last_restart_at_ && now < next_allowed_) {
        decision.throttled = true;
        decision.wait_s = static_cast<int>(
            std::chrono::duration_cast<std::chrono::seconds>(next_allowed_ - now).count()) + 1;
        return decision;
    }
    decision.action = XrayWatchdogAction::restart;
    return decision;
}

void XrayWatchdog::record_restart(Clock::time_point now, std::int64_t unix_time, const std::string& reason,
                                  bool ok) {
    const auto max_backoff = std::chrono::seconds(std::max(limits_.max_backoff_s, limits_.backoff_s));
    if (last_restart_at_ && now - *last_restart_at_ < max_backoff) {
        level_ = std::min(level_ + 1, 16);
    } else {
        level_ = 0;
    }
    auto wait = std::chrono::seconds(std::max(limits_.backoff_s, 1));
    for (int i = 0; i < level_ && wait < max_backoff; ++i) wait *= 2;
    wait = std::min<std::chrono::seconds>(wait, max_backoff);
    ++restarts_;
    last_restart_at_ = now;
    next_allowed_ = now + wait;
    group_down_checks_ = 0;
    last_restart_ = XrayRestartInfo{reason, unix_time, ok};
}

std::string describe_xray_rss(long rss_kib, long max_kib) {
    return "rss " + std::to_string(rss_kib / 1024) + " MiB (limit " + std::to_string(max_kib / 1024) + " MiB)";
}

XraySample sample_xray_process() {
    // Runs on the watchdog thread while the router may be swapping hard: only
    // small /proc reads and one directory walk, no allocation-heavy iterators,
    // no child processes, no locks shared with the rest of the daemon.
    XraySample sample;
    long pid = 0;
    {
        char buffer[32] = {};
        const int fd = ::open("/tmp/keen-pbr-sx-xray.pid", O_RDONLY | O_CLOEXEC);
        if (fd < 0) return sample;
        const auto n = ::read(fd, buffer, sizeof(buffer) - 1);
        ::close(fd);
        if (n <= 0) return sample;
        pid = std::strtol(buffer, nullptr, 10);
    }
    if (pid <= 0) return sample;
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%ld/comm", pid);
    {
        char buffer[32] = {};
        const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return sample;
        const auto n = ::read(fd, buffer, sizeof(buffer) - 1);
        ::close(fd);
        if (n <= 0 || std::strncmp(buffer, "xray", 4) != 0 || (buffer[4] != '\n' && buffer[4] != '\0')) return sample;
    }
    sample.alive = true;
    sample.pid = static_cast<int>(pid);
    std::snprintf(path, sizeof(path), "/proc/%ld/status", pid);
    {
        char buffer[4096] = {};
        const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            const auto n = ::read(fd, buffer, sizeof(buffer) - 1);
            ::close(fd);
            if (n > 0) {
                sample.rss_kib = status_kib(buffer, "VmRSS:");
                sample.swap_kib = status_kib(buffer, "VmSwap:");
            }
        }
    }
    std::snprintf(path, sizeof(path), "/proc/%ld/fd", pid);
    if (DIR* dir = ::opendir(path)) {
        int fds = 0;
        while (const dirent* entry = ::readdir(dir)) {
            if (entry->d_name[0] != '.') ++fds;
            if (fds >= 1000000) break;
        }
        ::closedir(dir);
        sample.fds = fds;
    }
    return sample;
}

}  // namespace keen_pbr3
