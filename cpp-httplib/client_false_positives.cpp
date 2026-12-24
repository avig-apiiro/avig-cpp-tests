// cpp-httplib v0.72.0 — CLIENT-side calls that share method names (Get/Post/Put/Patch/Delete/Options) with the
// server registration API. NEGATIVE example for the analyzer.
//
// Expected endpoints: NONE. Every call below is an outgoing HTTP request, not a route registration.

#include "httplib.h"

#include <iostream>
#include <string>

int fetch_everything() {
  httplib::Client cli("http://localhost:8080");
  httplib::SSLClient tls_cli("example.com", 443);
  auto shared = std::make_shared<httplib::Client>("https://example.com");

  // 1 argument
  auto r1 = cli.Get("/hi");
  auto r2 = shared->Delete("/users/1");
  auto r3 = cli.Options("*");

  // 2 arguments where the 2nd is NOT a (Request, Response) handler
  httplib::Headers headers = {{"Accept", "application/json"}};
  auto r4 = cli.Get("/users", headers);
  auto r5 = cli.Post("/form", httplib::Params{{"k", "v"}});

  // 2 arguments where the 2nd IS a lambda — ContentReceiver (const char*, size_t) -> bool
  auto r6 = cli.Get("/large-file", [&](const char *data, size_t data_length) {
    std::cout.write(data, static_cast<std::streamsize>(data_length));
    return true;
  });

  // 2 arguments where the 2nd IS a lambda — ProgressHandler (const Progress&) -> bool
  auto r7 = tls_cli.Get("/download", [](const httplib::Progress &p) {
    return p.download_total == 0 || p.downloaded <= p.download_total;
  });

  // ResponseHandler (const Response&) -> bool followed by a ContentReceiver
  auto r8 = cli.Get(
      "/stream", [](const httplib::Response &response) { return response.status == 200; },
      [](const char *, size_t) { return true; });

  // body + content type
  auto r9 = cli.Post("/users", R"({"name":"x"})", "application/json");
  auto r10 = cli.Put("/users/1", "{}", "application/json");
  auto r11 = cli.Patch("/users/1", "{}", "application/json");

  // WebSocket client (not a server route)
  httplib::ws::WebSocketClient ws("ws://localhost:8080/ws");
  if (ws.connect()) {
    ws.send("hello");
    ws.close();
  }

  return (r1 && r4 && r6 && r7 && r8 && r9 && r10 && r11 && r2 && r3 && r5) ? 0 : 1;
}
