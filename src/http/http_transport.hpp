#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace keen_pbr3 {

// Values match libcurl CURLOPT_IPRESOLVE (WHATEVER=0, V4=1, V6=2).
enum class HttpIpResolve : long {
    whatever = 0,
    v4 = 1,
    v6 = 2,
};

struct HttpTransportRequest {
    std::string url;
    long timeout_ms{0};
    std::string user_agent;
    uint32_t fwmark{0};
    long max_redirects{5};
    std::vector<std::string> headers;
    std::string method{"GET"};
    std::string body;
    bool discard_body{false};
    size_t max_response_size{size_t{8} * 1024U * 1024U};
    bool skip_if_busy{false};
    std::function<bool()> cancelled;
    HttpIpResolve ip_resolve{HttpIpResolve::whatever};
    // libcurl CURLOPT_RESOLVE entries ("host:port:address"): the host is not
    // looked up at all, so the request does not depend on any resolver.
    std::vector<std::string> resolve;
};

struct HttpTransportResponse {
    long status_code{0};
    std::string body;
    // Lower-case names; values belong only to the final response after redirects.
    std::map<std::string, std::string> headers;
    std::chrono::microseconds elapsed{0};
    // Address of the last connection (libcurl CURLINFO_PRIMARY_IP), if known.
    std::string primary_ip;
};

class HttpTransportError : public std::runtime_error {
public:
    explicit HttpTransportError(const std::string& message) : std::runtime_error(message) {}
};

class HttpTransport {
public:
    virtual ~HttpTransport() = default;
    virtual HttpTransportResponse perform(const HttpTransportRequest& request) = 0;
};

class LibcurlHttpTransport final : public HttpTransport {
public:
    HttpTransportResponse perform(const HttpTransportRequest& request) override;
};

std::shared_ptr<HttpTransport> default_http_transport();

} // namespace keen_pbr3
