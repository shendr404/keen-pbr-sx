#include "event_log.hpp"

#include <sys/stat.h>

#include <chrono>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <mutex>

namespace keen_pbr3 {
namespace {

constexpr long kMaxEventLogBytes = 256L * 1024L;

std::mutex& event_log_mutex() {
    static std::mutex mutex;
    return mutex;
}

std::string& configured_path() {
    static std::string path = "/tmp/keen-pbr-sx-events.log";
    return path;
}

}  // namespace

void set_event_log_path(std::string path) {
    std::lock_guard<std::mutex> lock(event_log_mutex());
    configured_path() = std::move(path);
}

std::string event_log_path() {
    std::lock_guard<std::mutex> lock(event_log_mutex());
    return configured_path();
}

void event_log_append(std::string_view message) {
    std::lock_guard<std::mutex> lock(event_log_mutex());
    const auto& path = configured_path();
    if (path.empty()) return;
    struct stat info {};
    if (::stat(path.c_str(), &info) == 0 && info.st_size >= kMaxEventLogBytes) {
        const auto old = path + ".1";
        std::rename(path.c_str(), old.c_str());
    }
    std::ofstream out(path, std::ios::app);
    if (!out) return;
    const auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm local{};
    localtime_r(&now, &local);
    char stamp[32];
    std::strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", &local);
    out << stamp << ' ' << message << '\n';
}

void log_event(LogLevel level, const std::string& message) {
    auto& log = Logger::instance();
    switch (level) {
        case LogLevel::error: log.error(std::string_view(message)); break;
        case LogLevel::warn: log.warn(std::string_view(message)); break;
        default: log.info(std::string_view(message)); break;
    }
    event_log_append(message);
}

}  // namespace keen_pbr3
