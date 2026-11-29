#pragma once

#include "logger.hpp"

#include <string>
#include <string_view>

namespace keen_pbr3 {

// Failover and Xray watchdog decisions are rare and important. syslog on the
// router can cut a long line, so each one is also appended in full, with a
// timestamp, to /tmp/keen-pbr-sx-events.log. That is RAM on Keenetic: nothing
// is written to flash. At 256 KiB the file is moved to <path>.1 (one old copy).
void event_log_append(std::string_view message);
void set_event_log_path(std::string path);  // empty disables the file (tests)
std::string event_log_path();

// Logger line at `level` plus event_log_append().
void log_event(LogLevel level, const std::string& message);

}  // namespace keen_pbr3
