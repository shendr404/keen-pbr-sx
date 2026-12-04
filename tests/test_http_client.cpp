#include <doctest/doctest.h>

#include "../src/http/http_client.hpp"
#include "../src/http/curl_runtime.hpp"
#include "../src/health/url_tester.hpp"

namespace {

class FakeTransport final : public keen_pbr3::HttpTransport {
public:
    keen_pbr3::HttpTransportRequest request;
    keen_pbr3::HttpTransportResponse response;
    bool fail{false};
    int calls{0};
    keen_pbr3::HttpTransportResponse perform(const keen_pbr3::HttpTransportRequest& value) override {
        request = value;
        ++calls;
        if (fail) throw keen_pbr3::HttpTransportError("transport unavailable");
        return response;
    }
};

constexpr const char* kReadmeUrl =
    "https://raw.githubusercontent.com/maksimkurb/keen-pbr/refs/heads/main/README.md";

bool is_network_unavailable(const keen_pbr3::HttpError& error) {
    const std::string message = error.what();
    return message.find("Couldn't resolve host name") != std::string::npos ||
           message.find("Could not resolve host") != std::string::npos ||
           message.find("Couldn't connect to server") != std::string::npos ||
           message.find("Timeout was reached") != std::string::npos;
}

} // namespace

TEST_CASE("http client rejects non-HTTP initial protocols") {
    keen_pbr3::CurlRuntime curl_runtime;
    keen_pbr3::HttpClient client;
    CHECK_THROWS_AS(client.download("file:///etc/hosts"), keen_pbr3::HttpError);
    CHECK_THROWS_AS(client.download_conditional("file:///etc/hosts"), keen_pbr3::HttpError);
}

TEST_CASE("http client enforces configured max response size for remote file [network]") {
    keen_pbr3::CurlRuntime curl_runtime;

    SUBCASE("download fails when limit is 30 bytes") {
        keen_pbr3::HttpClient client;
        client.set_timeout(std::chrono::seconds(15));
        client.set_max_response_size(30);

        try {
            (void)client.download(kReadmeUrl);
            FAIL("Expected HttpError");
        } catch (const keen_pbr3::HttpError& error) {
            if (is_network_unavailable(error)) {
                INFO("Skipping network-dependent assertion");
                INFO(error.what());
                return;
            }
        }
    }

    SUBCASE("download succeeds when limit is 10 MiB") {
        keen_pbr3::HttpClient client;
        client.set_timeout(std::chrono::seconds(15));
        client.set_max_response_size(10 * 1024 * 1024);

        std::string body;
        try {
            body = client.download(kReadmeUrl);
        } catch (const keen_pbr3::HttpError& error) {
            if (is_network_unavailable(error)) {
                INFO("Skipping network-dependent assertion");
                INFO(error.what());
                return;
            }
            throw;
        }

        CHECK_FALSE(body.empty());
        CHECK(body.size() > 30);
    }
}

TEST_CASE("conditional download captures validators only from final redirect response") {
    std::string etag;
    std::string last_modified;
    keen_pbr3::detail::capture_response_header_line("HTTP/1.1 302 Found\r\n", etag, last_modified);
    keen_pbr3::detail::capture_response_header_line("ETag: \"redirect-poison\"\r\n", etag, last_modified);
    keen_pbr3::detail::capture_response_header_line("Last-Modified: Mon, 01 Jan 2024 00:00:00 GMT\r\n", etag, last_modified);
    keen_pbr3::detail::capture_response_header_line("HTTP/1.1 200 OK\r\n", etag, last_modified);
    keen_pbr3::detail::capture_response_header_line("ETag: \"final\"\r\n", etag, last_modified);

    CHECK(etag == "\"final\"");
    CHECK(last_modified.empty());
}

TEST_CASE("http client builds conditional transport request and maps errors") {
    auto transport = std::make_shared<FakeTransport>();
    transport->response = {304, {}, {{"etag", "new"}, {"last-modified", "now"}}, std::chrono::milliseconds(7)};
    keen_pbr3::HttpClient client(transport);
    client.set_timeout(std::chrono::seconds(3));
    client.set_user_agent("test-agent");
    const auto result = client.download_conditional("https://example.test/a", "old", "yesterday", {42});
    CHECK(result.not_modified);
    CHECK(result.etag == "new");
    CHECK(transport->request.timeout_ms == 3000);
    CHECK(transport->request.fwmark == 42);
    CHECK(transport->request.headers.size() == 2);
    transport->fail = true;
    CHECK_THROWS_AS(client.download("https://example.test/a"), keen_pbr3::HttpError);
}

TEST_CASE("http client builds JSON POST transport request") {
    auto transport = std::make_shared<FakeTransport>();
    transport->response = {200, "{}", {}, std::chrono::milliseconds(1)};
    keen_pbr3::HttpClient client(transport);

    CHECK(client.post_json("http://127.0.0.1:79/rci/", "{\"show\":{}}")== "{}");
    CHECK(transport->request.method == "POST");
    CHECK(transport->request.body == "{\"show\":{}}");
    CHECK(transport->request.headers == std::vector<std::string>{"Content-Type: application/json"});
}

TEST_CASE("url tester uses discard transport probes and retry policy") {
    auto transport = std::make_shared<FakeTransport>();
    transport->response = {204, {}, {}, std::chrono::microseconds(12345)};
    keen_pbr3::URLTester tester(transport);
    keen_pbr3::RetryConfig retry;
    retry.attempts = 1;
    const auto result = tester.test("https://example.test/health", 77, 456, retry);
    CHECK(result.success);
    CHECK(result.latency_ms == 12);
    CHECK(result.latency_us.value_or(0) == 12345);
    CHECK(transport->request.discard_body);
    // IPv6 is enabled, so the first try keeps half the budget for an IPv4 retry.
    CHECK(transport->request.timeout_ms == 228);
    CHECK(transport->request.ip_resolve == keen_pbr3::HttpIpResolve::whatever);
    CHECK(transport->request.fwmark == 77);
    CHECK(transport->request.max_redirects == 3);
}

TEST_CASE("url tester falls back to IPv4 after a dual-stack timeout") {
    class ScriptedTransport final : public keen_pbr3::HttpTransport {
    public:
        std::vector<keen_pbr3::HttpTransportRequest> requests;
        keen_pbr3::HttpTransportResponse perform(const keen_pbr3::HttpTransportRequest& value) override {
            requests.push_back(value);
            if (value.ip_resolve == keen_pbr3::HttpIpResolve::whatever) {
                throw keen_pbr3::HttpTransportError(
                    "HTTP request failed: Connection timed out after 2500 milliseconds");
            }
            return {204, {}, {}, std::chrono::microseconds(700000)};
        }
    };
    auto transport = std::make_shared<ScriptedTransport>();
    keen_pbr3::URLTester tester(transport);
    keen_pbr3::RetryConfig retry;
    retry.attempts = 1;
    const auto result = tester.test("https://example.test/generate_204", 9, 5000, retry, true);
    REQUIRE(transport->requests.size() == 2);
    CHECK(transport->requests[0].ip_resolve == keen_pbr3::HttpIpResolve::whatever);
    CHECK(transport->requests[0].timeout_ms == 2500);
    CHECK(transport->requests[1].ip_resolve == keen_pbr3::HttpIpResolve::v4);
    CHECK(transport->requests[1].timeout_ms <= 5000);
    CHECK(transport->requests[1].timeout_ms >= 4000);
    CHECK(result.success);
    CHECK(result.latency_ms == 700);
    CHECK(result.latency_us.value_or(0) == 700000);
}

TEST_CASE("url tester stays on IPv4 when IPv6 is disabled and skips fallback for HTTP errors") {
    class ScriptedTransport final : public keen_pbr3::HttpTransport {
    public:
        std::vector<keen_pbr3::HttpTransportRequest> requests;
        bool http_error{false};
        keen_pbr3::HttpTransportResponse perform(const keen_pbr3::HttpTransportRequest& value) override {
            requests.push_back(value);
            if (http_error) return {503, {}, {}, std::chrono::microseconds(1000)};
            return {204, {}, {}, std::chrono::microseconds(800000)};
        }
    };
    auto transport = std::make_shared<ScriptedTransport>();
    keen_pbr3::URLTester tester(transport);
    keen_pbr3::RetryConfig retry;
    retry.attempts = 1;
    const auto v4 = tester.test("https://example.test/health", 3, 5000, retry, false);
    REQUIRE(transport->requests.size() == 1);
    CHECK(v4.success);
    CHECK(transport->requests[0].ip_resolve == keen_pbr3::HttpIpResolve::v4);
    CHECK(transport->requests[0].timeout_ms == 5000);

    transport->requests.clear();
    transport->http_error = true;
    const auto http = tester.test("https://example.test/health", 3, 5000, retry, true);
    CHECK_FALSE(http.success);
    CHECK(http.error == "HTTP 503");
    REQUIRE(transport->requests.size() == 1);
    CHECK(transport->requests[0].ip_resolve == keen_pbr3::HttpIpResolve::whatever);
}

namespace {
// A transport whose resolver can be broken: a request without a resolve entry
// fails like curl does when DNS rides a dead tunnel.
class ResolverTransport final : public keen_pbr3::HttpTransport {
public:
    std::vector<keen_pbr3::HttpTransportRequest> requests;
    bool dns_down{false};
    bool connect_fails{false};
    keen_pbr3::HttpTransportResponse perform(const keen_pbr3::HttpTransportRequest& value) override {
        requests.push_back(value);
        if (value.resolve.empty() && dns_down) {
            throw keen_pbr3::HttpTransportError("HTTP request failed: Resolving timed out after 2500 milliseconds");
        }
        if (connect_fails) {
            throw keen_pbr3::HttpTransportError("HTTP request failed: Connection timed out after 5000 milliseconds");
        }
        keen_pbr3::HttpTransportResponse response{204, {}, {}, std::chrono::microseconds(40000), "192.0.2.7"};
        return response;
    }
};
}  // namespace

TEST_CASE("probe_target_of reads the host and port and skips address literals") {
    using keen_pbr3::probe_target_of;
    REQUIRE(probe_target_of("https://www.gstatic.com/generate_204"));
    CHECK(probe_target_of("https://www.gstatic.com/generate_204")->host == "www.gstatic.com");
    CHECK(probe_target_of("https://www.gstatic.com/generate_204")->port == "443");
    CHECK(probe_target_of("http://Example.test:8080/x?y=1")->host == "example.test");
    CHECK(probe_target_of("http://Example.test:8080/x?y=1")->port == "8080");
    CHECK(probe_target_of("http://example.test")->port == "80");
    CHECK_FALSE(probe_target_of("https://192.0.2.1/x"));
    CHECK_FALSE(probe_target_of("https://[2001:db8::1]/x"));
    CHECK_FALSE(probe_target_of("https://user@example.test/x"));
    CHECK_FALSE(probe_target_of("ftp://example.test/x"));
}

TEST_CASE("url tester remembers the probe host so a probe does not depend on DNS") {
    auto transport = std::make_shared<ResolverTransport>();
    keen_pbr3::URLTester tester(transport);
    keen_pbr3::RetryConfig retry;
    retry.attempts = 1;
    const std::string url = "https://www.gstatic.com/generate_204";

    // First probe: nothing is known, the normal resolver is used.
    CHECK(tester.test(url, 5, 5000, retry, false).success);
    REQUIRE(transport->requests.size() == 1);
    CHECK(transport->requests[0].resolve.empty());

    // From then on the address is pinned, so a dead resolver cannot fail the probe.
    transport->dns_down = true;
    CHECK(tester.test(url, 5, 5000, retry, false).success);
    REQUIRE(transport->requests.size() == 2);
    CHECK(transport->requests[1].resolve == std::vector<std::string>{"www.gstatic.com:443:192.0.2.7"});
    CHECK(transport->requests[1].timeout_ms == 5000);

    // A failed connection marks the address for a new lookup. The lookup gets
    // half of the budget; when the resolver is still down the probe goes on
    // with the remembered address instead of failing.
    transport->dns_down = false;
    transport->connect_fails = true;
    CHECK_FALSE(tester.test(url, 5, 5000, retry, false).success);
    CHECK(transport->requests.back().resolve.size() == 1);
    transport->connect_fails = false;
    transport->dns_down = true;
    const auto before = transport->requests.size();
    const auto recovered = tester.test(url, 5, 5000, retry, false);
    CHECK(recovered.success);
    REQUIRE(transport->requests.size() == before + 2);
    CHECK(transport->requests[before].resolve.empty());
    CHECK(transport->requests[before].timeout_ms == 2500);
    CHECK(transport->requests[before + 1].resolve.size() == 1);

    // The resolver is not retried at once: the next probe is pinned right away.
    CHECK(tester.test(url, 5, 5000, retry, false).success);
    REQUIRE(transport->requests.size() == before + 3);
    CHECK(transport->requests.back().resolve.size() == 1);

    // Forgotten hosts are looked up again.
    tester.forget_probe_hosts();
    transport->dns_down = false;
    CHECK(tester.test(url, 5, 5000, retry, false).success);
    CHECK(transport->requests.back().resolve.empty());
}

TEST_CASE("url tester bounds the probe timeout") {
    auto transport = std::make_shared<ResolverTransport>();
    keen_pbr3::URLTester tester(transport);
    keen_pbr3::RetryConfig retry;
    retry.attempts = 1;
    CHECK(tester.test("https://example.test/x", 1, 600000, retry, false).success);
    REQUIRE(transport->requests.size() == 1);
    CHECK(transport->requests[0].timeout_ms == static_cast<long>(keen_pbr3::kMaxUrltestProbeTimeoutMs));
}

TEST_CASE("cancelled URL test does not start a transfer") {
    auto transport = std::make_shared<FakeTransport>();
    keen_pbr3::URLTester tester(transport);
    const auto result = tester.test("https://example.test", 0, 1000, keen_pbr3::RetryConfig{}, true, [] { return true; });
    CHECK_FALSE(result.success);
    CHECK(result.error == "probe cancelled");
    CHECK(transport->calls == 0);
}
