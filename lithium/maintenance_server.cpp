// Lithium (matt-42/lithium master @ 33da2beb). Less common registration shapes, plus a client call that must
// not be reported.
//
// Expected endpoints:
//   status_api, served on port 9090 by run_status_server():
//     GET    /internal/version  -> lambda (path built from a constexpr prefix plus a literal)
//     POST   /internal/flush    -> flush_caches (handler reference taken first, assigned on the next statement)
//     GET    /internal/config   -> lambda (the route string comes from a const std::string variable)
//   maintenance_api, served on port 9091 by run_maintenance_server():
//     ANY    *  (every path)    -> lambda via global_handler() (bypasses the routing table; no path)
//     GET    /ignored           -> lambda, registered but never reached because global_handler() is set
// Not endpoints: notifier.post("/notify", ...) and li::http_get(...) are li::http_client calls.

#include <lithium_http_client.hh>
#include <lithium_http_server.hh>

#include <string>

#include "symbols.hh"

namespace {

constexpr const char* kInternalPrefix = "/internal";

void flush_caches(li::http_request& request, li::http_response& response) {
  response.write("flushed");
}

} // namespace

void run_status_server() {
  li::api<li::http_request, li::http_response> status_api;

  status_api.get(std::string(kInternalPrefix) + "/version") =
      [](li::http_request& request, li::http_response& response) { response.write("1.4.2"); };

  auto& flush_handler = status_api.post("/internal/flush");
  flush_handler = flush_caches;

  const std::string config_route = "/internal/config";
  status_api.get(config_route) = [](li::http_request& request, li::http_response& response) {
    response.write_json(s::debug = false);
  };

  li::http_client notifier("http://localhost:7000");
  auto notify_result = notifier.post("/notify", s::post_parameters = li::mmm(s::event = "starting"));
  auto probe = li::http_get("http://localhost:7000/health");

  li::http_serve(status_api, 9090, s::non_blocking);
}

void run_maintenance_server() {
  li::http_api maintenance_api;

  maintenance_api.get("/ignored") = [](li::http_request& request, li::http_response& response) {
    response.write("unreachable");
  };

  maintenance_api.global_handler() = [](li::http_request& request, li::http_response& response) {
    response.set_status(503);
    response.write("down for maintenance");
  };

  li::http_serve(maintenance_api, 9091);
}
