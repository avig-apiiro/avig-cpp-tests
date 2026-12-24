// CivetWeb v1.16 - plain C API (civetweb.h) used from C++.
//
// The C API has no HTTP method in the registration. A request handler gets every method, and any method filtering is a
// strcmp on mg_get_request_info(conn)->request_method inside the handler body.
//
// Expected endpoints:
//   GET          /api/v2/orders           -> OrdersHandler      (method from strcmp(..., "GET") in the body)
//   POST         /api/v2/orders           -> OrdersHandler      (method from strcmp(..., "POST") in the body)
//   ANY          /api/v2/orders/*$        -> OrderItemHandler   (no method check -> every method; "*" = one segment, "$" = end)
//   GET          /ping                    -> lambda in main     (captureless lambda converted to mg_request_handler)
//   GET          /api/v2/inventory        -> InventoryService::onRequest (static member fn; cbdata = this)
//   ANY          /files/**                -> FileHandler        (cbdata = file path; sends a file outside document_root)
//   ANY          /docs                    -> FileHandler        (same function, other cbdata)
//   ANY          /b$ | /b/a$ | /b/b$      -> BXHandler          (three registrations, one function, cbdata picks behaviour)
//   (removed)    /old                     -> mg_set_request_handler(ctx, "/old", NULL, NULL) removes it: NOT live
//   (dynamic)    <tenantPath>/settings    -> SettingsHandler    (URI built at runtime with snprintf: path not resolvable)
//   WEBSOCKET    /ws                      -> WsConnect / WsReady / WsData / WsClose
//   WEBSOCKET    /ws/json                 -> WsConnect / WsReady / WsData / WsClose (with subprotocols "json","v2.json")
//   (auth)       /api/v2                  -> ApiKeyAuth         (guard, not an endpoint)
//   GET          /legacy/hello            -> BeginRequest       (hand-written path compare in the begin_request callback, no routing table)
//   STATIC       /                        -> document_root "./public"                    (STATIC mount)
//   STATIC       /**.cgi                  -> CGI scripts under document_root (cgi_pattern matches the file path)  (script mount)
//   STATIC       (domain admin.example.com) / -> document_root "./admin_public" via mg_start_domain (STATIC mount, per domain)

#include "civetweb.h"

#include <cstdio>
#include <cstring>

#define API_PREFIX "/api/v2"
#define ORDERS_URI API_PREFIX "/orders"

static int OrdersHandler(struct mg_connection *conn, void *cbdata)
{
	const struct mg_request_info *ri = mg_get_request_info(conn);

	if (0 == strcmp(ri->request_method, "GET")) {
		mg_send_http_ok(conn, "application/json", 2);
		mg_printf(conn, "[]");
		return 200;
	}
	if (0 == strcmp(ri->request_method, "POST")) {
		char body[1024];
		int len = mg_read(conn, body, sizeof(body));
		mg_send_http_error(conn, 201, "read %d bytes", len);
		return 201;
	}
	mg_send_http_error(conn, 405, "Method %s not allowed", ri->request_method);
	return 405;
}

static int OrderItemHandler(struct mg_connection *conn, void *cbdata)
{
	const char *uri = mg_get_request_info(conn)->local_uri;
	const char *id = uri + strlen(ORDERS_URI "/");
	mg_send_http_ok(conn, "text/plain", (long long)strlen(id));
	mg_printf(conn, "%s", id);
	return 200;
}

static int FileHandler(struct mg_connection *conn, void *cbdata)
{
	mg_send_file(conn, (const char *)cbdata);
	return 200;
}

static int BXHandler(struct mg_connection *conn, void *cbdata)
{
	mg_printf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n%s", (const char *)cbdata);
	return 200;
}

static int SettingsHandler(struct mg_connection *conn, void *cbdata)
{
	mg_send_http_ok(conn, "application/json", 2);
	mg_printf(conn, "{}");
	return 200;
}

class InventoryService
{
  public:
	void attach(struct mg_context *ctx) { mg_set_request_handler(ctx, API_PREFIX "/inventory", &InventoryService::onRequest, this); }

  private:
	static int onRequest(struct mg_connection *conn, void *cbdata)
	{
		InventoryService *self = static_cast<InventoryService *>(cbdata);
		if (strcmp(mg_get_request_info(conn)->request_method, "GET") != 0) {
			return 0;  // 0 = not handled -> CivetWeb core continues (static file / 404 / 405)
		}
		mg_send_http_ok(conn, "application/json", 2);
		mg_printf(conn, "{}");
		return 200;
	}
};

static int ApiKeyAuth(struct mg_connection *conn, void *cbdata)
{
	if (mg_get_header(conn, "X-Api-Key") == NULL) {
		mg_send_http_error(conn, 401, "%s", "missing api key");
		return 0;  // deny
	}
	return 1;  // allow
}

// WEBSOCKET callbacks.
static int WsConnect(const struct mg_connection *conn, void *cbdata) { return 0; }  // 0 = accept handshake
static void WsReady(struct mg_connection *conn, void *cbdata)
{
	mg_websocket_write(conn, MG_WEBSOCKET_OPCODE_TEXT, "ready", 5);
}
static int WsData(struct mg_connection *conn, int bits, char *data, size_t len, void *cbdata)
{
	mg_websocket_write(conn, MG_WEBSOCKET_OPCODE_TEXT, data, len);
	return 1;  // keep open
}
static void WsClose(const struct mg_connection *conn, void *cbdata) {}

// Global callback with hand-written routing: runs before any handler table lookup. There is no URI table here at all.
static int BeginRequest(struct mg_connection *conn)
{
	const struct mg_request_info *ri = mg_get_request_info(conn);
	if (strcmp(ri->request_method, "GET") == 0 && strcmp(ri->local_uri, "/legacy/hello") == 0) {
		mg_send_http_ok(conn, "text/plain", 5);
		mg_printf(conn, "hello");
		return 200;  // 1..999 = handled
	}
	return 0;  // 0 = continue with normal processing (handlers, then files)
}

static const char *ws_protocols[] = {"json", "v2.json"};
static struct mg_websocket_subprotocols ws_subprotocols = {2, ws_protocols};

int main()
{
	mg_init_library(MG_FEATURES_DEFAULT);

	const char *options[] = {
	    "listening_ports", "8081",
	    "document_root", "./public",            // STATIC mount for every URI no handler took
	    "cgi_pattern", "**.cgi$",               // matching files under document_root are executed, not served
	    "authentication_domain", "example.com",
	    "num_threads", "16",
	    NULL};

	struct mg_callbacks callbacks;
	memset(&callbacks, 0, sizeof(callbacks));
	callbacks.begin_request = BeginRequest;

	struct mg_context *ctx = mg_start(&callbacks, NULL, options);
	if (ctx == NULL) {
		return 1;
	}

	// Additional virtual host with its own document_root. Handlers below are only registered on the main domain.
	const char *admin_domain[] = {
	    "authentication_domain", "admin.example.com",
	    "document_root", "./admin_public",
	    NULL};
	mg_start_domain(ctx, admin_domain);

	mg_set_request_handler(ctx, ORDERS_URI "$", OrdersHandler, NULL);
	mg_set_request_handler(ctx, ORDERS_URI "/*$", OrderItemHandler, NULL);

	mg_set_request_handler(
	    ctx,
	    "/ping",
	    [](struct mg_connection *conn, void *) -> int {
		    mg_send_http_ok(conn, "text/plain", 4);
		    mg_printf(conn, "pong");
		    return 200;
	    },
	    nullptr);

	InventoryService inventory;
	inventory.attach(ctx);

	mg_set_request_handler(ctx, "/files/**", FileHandler, (void *)"/srv/files/index.html");
	mg_set_request_handler(ctx, "/docs", FileHandler, (void *)"/srv/docs/index.html");

	mg_set_request_handler(ctx, "/b$", BXHandler, (void *)"alpha");
	mg_set_request_handler(ctx, "/b/a$", BXHandler, (void *)"beta");
	mg_set_request_handler(ctx, "/b/b$", BXHandler, (void *)"gamma");

	mg_set_request_handler(ctx, "/old", BXHandler, (void *)"old");
	mg_set_request_handler(ctx, "/old", NULL, NULL);  // removal

	char tenantPath[128];
	snprintf(tenantPath, sizeof(tenantPath), "/t/%s/settings", "default");
	mg_set_request_handler(ctx, tenantPath, SettingsHandler, NULL);

	mg_set_websocket_handler(ctx, "/ws", WsConnect, WsReady, WsData, WsClose, NULL);
	mg_set_websocket_handler_with_subprotocols(ctx, "/ws/json", &ws_subprotocols, WsConnect, WsReady, WsData, WsClose, NULL);

	mg_set_auth_handler(ctx, API_PREFIX, ApiKeyAuth, NULL);

	getchar();
	mg_stop(ctx);
	mg_exit_library();
	return 0;
}
