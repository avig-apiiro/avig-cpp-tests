// CivetWeb v1.16 - C++ wrapper (CivetServer / CivetHandler / CivetWebSocketHandler / CivetAuthHandler).
//
// Expected endpoints registered in THIS file (methods = the handleXxx overrides of the handler's class, see api_handlers.hpp):
//   GET, HEAD   /health                -> HealthHandler::handleGet / ::handleHead     (addHandler, reference overload)
//   GET         /version               -> VersionHandler::handleGet                   (heap-allocated handler: new)
//   GET, POST   /status                -> StatusPage::handleGet / ::handlePost        (object registers itself: this)
//   GET         /reports/*/summary     -> ReportSummaryHandler::handleGet             (unique_ptr .get(); "*" = one segment)
//   GET         /legacy/**.php$|/old/** -> LegacyRedirectHandler::handleGet           ("|" = alternatives, two routes)
//   GET         /metrics               -> MetricsHandler::handleGet                   (addHandler called unqualified inside a CivetServer subclass)
//   GET         /debug                 -> (registered, then removed by removeHandler: NOT live)
//   GET         **  (catch-all)        -> FallbackHandler::handleGet                  (glob matching every path; registered last)
//   WEBSOCKET   /ws/events             -> EventsSocket                                (addWebSocketHandler)
//   + everything from registerUserRoutes(server, "/api/v1") in api_handlers.cpp:
//       GET|POST /api/v1/users, GET|PUT|PATCH|DELETE /api/v1/users/*, POST|OPTIONS /api/v1/uploads/**.bin$, WEBSOCKET /api/v1/chat
//   (auth)      /internal              -> InternalAuth::authorize                     (guard, not an endpoint)
//   STATIC      /  -> files under document_root "./www"                               (STATIC mount, option, any path not handled above)
//   STATIC      /assets/ -> /opt/app/assets                                           (STATIC mount via url_rewrite_patterns)
//
// Methods with no handleXxx override fall through to the CivetWeb core (static file from document_root, or 404/405).

#include "CivetServer.h"
#include "api_handlers.hpp"

#include <chrono>
#include <csignal>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#define VERSION_URI "/version"

class VersionHandler : public CivetHandler
{
  public:
	bool handleGet(CivetServer *server, struct mg_connection *conn) override
	{
		mg_send_http_ok(conn, "text/plain", 4);
		mg_printf(conn, "1.16");
		return true;
	}
};

// A handler that registers itself with `this`.
class StatusPage : public CivetHandler
{
  public:
	explicit StatusPage(CivetServer &server) { server.addHandler("/status", this); }

	bool handleGet(CivetServer *server, struct mg_connection *conn) override
	{
		mg_printf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<h1>up</h1>");
		return true;
	}

	bool handlePost(CivetServer *server, struct mg_connection *conn) override
	{
		mg_send_http_redirect(conn, "/status", 303);
		return true;
	}
};

class ReportSummaryHandler : public CivetHandler
{
  public:
	bool handleGet(CivetServer *server, struct mg_connection *conn) override
	{
		// "/reports/*/summary": the report id is the 2nd segment of local_uri; CivetWeb does not extract it for us.
		const char *uri = mg_get_request_info(conn)->local_uri;
		mg_send_http_ok(conn, "text/plain", -1);
		mg_send_chunk(conn, uri, strlen(uri));
		mg_send_chunk(conn, "", 0);
		return true;
	}
};

class LegacyRedirectHandler : public CivetHandler
{
  public:
	bool handleGet(CivetServer *server, struct mg_connection *conn) override
	{
		mg_send_http_redirect(conn, "/", 301);
		return true;
	}
};

class FallbackHandler : public CivetHandler
{
  public:
	bool handleGet(CivetServer *server, struct mg_connection *conn) override
	{
		const char *uri = mg_get_request_info(conn)->local_uri;
		// Hand-written routing inside a catch-all handler: invisible to registration-based detection.
		if (strcmp(uri, "/robots.txt") == 0) {
			mg_send_http_ok(conn, "text/plain", 0);
			return true;
		}
		return false;  // false -> CivetWeb core serves the file from document_root
	}
};

class DebugHandler : public CivetHandler
{
  public:
	bool handleGet(CivetServer *server, struct mg_connection *conn) override { return false; }
};

// WEBSOCKET handler.
class EventsSocket : public CivetWebSocketHandler
{
  public:
	bool handleData(CivetServer *server, struct mg_connection *conn, int bits, char *data, size_t len) override
	{
		return true;
	}
};

class InternalAuth : public CivetAuthHandler
{
  public:
	bool authorize(CivetServer *server, struct mg_connection *conn) override
	{
		return mg_get_request_info(conn)->remote_addr[0] == '1';
	}
};

class MetricsHandler : public CivetHandler
{
  public:
	bool handleGet(CivetServer *server, struct mg_connection *conn) override
	{
		mg_send_http_ok(conn, "text/plain; version=0.0.4", -1);
		mg_send_chunk(conn, "", 0);
		return true;
	}
};

// Subclassing CivetServer: addHandler is called without a receiver object.
class AppServer : public CivetServer
{
  public:
	explicit AppServer(const std::vector<std::string> &options) : CivetServer(options)
	{
		addHandler("/metrics", metrics_);
	}

  private:
	MetricsHandler metrics_;
};

static volatile bool g_exit = false;

int main()
{
	mg_init_library(0);

	// Options are name/value pairs. None of them adds a prefix to handler URIs; they only affect file serving.
	std::vector<std::string> options = {
	    "document_root", "./www",                                 // STATIC: serve ./www for anything no handler took
	    "url_rewrite_patterns", "/assets/=/opt/app/assets",       // STATIC: extra directory mount
	    "listening_ports", "8080,8443s",
	    "enable_directory_listing", "no",
	    "ssl_certificate", "server.pem",
	};

	AppServer server(options);

	HealthHandler health;
	server.addHandler("/health", health);

	server.addHandler(VERSION_URI, new VersionHandler());

	StatusPage status(server);

	auto reports = std::make_unique<ReportSummaryHandler>();
	server.addHandler("/reports/*/summary", reports.get());

	LegacyRedirectHandler legacy;
	server.addHandler("/legacy/**.php$|/old/**", legacy);

	DebugHandler debug;
	server.addHandler("/debug", debug);
	server.removeHandler("/debug");

	EventsSocket events;
	server.addWebSocketHandler("/ws/events", events);

	InternalAuth internalAuth;
	server.addAuthHandler("/internal", internalAuth);

	registerUserRoutes(server, "/api/v1");

	// Catch-all. Do NOT use "" here: "" wins in the prefix step for every URI and would shadow all the glob routes above.
	FallbackHandler fallback;
	server.addHandler("**", fallback);

	std::signal(SIGINT, [](int) { g_exit = true; });
	while (!g_exit) {
		std::this_thread::sleep_for(std::chrono::seconds(1));
	}

	mg_exit_library();
	return 0;
}
