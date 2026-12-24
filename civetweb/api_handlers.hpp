// CivetWeb v1.16 (latest tagged release; master = 1.17-dev, same API) - C++ wrapper (CivetServer.h)
//
// This header declares handler CLASSES only. It registers nothing by itself.
// The URIs are bound in api_handlers.cpp (registerUserRoutes) and server_main.cpp.
// The HTTP methods of a CivetHandler are the handleXxx methods its class (or a base class) overrides:
//
//   HealthHandler         : GET, HEAD
//   UsersHandler          : GET, POST                 (handleGet with the status_code overload)
//   UserItemHandler       : GET, PUT, PATCH, DELETE   (handleGet inherited from JsonResourceHandler)
//   JsonResourceHandler   : GET                       (base class, never registered directly)
//   UploadHandler         : POST, OPTIONS             (bodies defined out of line in api_handlers.cpp)
//   ChatSocketHandler     : WEBSOCKET                 (CivetWebSocketHandler)
//   AdminAuthHandler      : not an endpoint           (CivetAuthHandler, guards a URI prefix)
//
// Expected endpoints are listed in api_handlers.cpp and server_main.cpp, where the URIs are bound.

#pragma once

#include "CivetServer.h"

#include <string>

class HealthHandler : public CivetHandler
{
  public:
	bool handleGet(CivetServer *server, struct mg_connection *conn) override
	{
		mg_send_http_ok(conn, "text/plain", 2);
		mg_printf(conn, "ok");
		return true;
	}

	bool handleHead(CivetServer *server, struct mg_connection *conn) override
	{
		mg_send_http_ok(conn, "text/plain", 0);
		return true;
	}
};

class UsersHandler : public CivetHandler
{
  public:
	// Status-code overload: the wrapper calls this one first.
	bool handleGet(CivetServer *server, struct mg_connection *conn, int *status_code) override
	{
		std::string limit;
		CivetServer::getParam(conn, "limit", limit);
		mg_send_http_ok(conn, "application/json", -1);
		mg_send_chunk(conn, "[]", 2);
		mg_send_chunk(conn, "", 0);
		*status_code = 200;
		return true;
	}

	bool handlePost(CivetServer *server, struct mg_connection *conn) override
	{
		std::string body = CivetServer::getPostData(conn);
		mg_send_http_error(conn, 201, "%s", "created");
		return true;
	}
};

// An intermediate base class: anything that derives from this one is also a CivetHandler.
class JsonResourceHandler : public CivetHandler
{
  public:
	bool handleGet(CivetServer *server, struct mg_connection *conn) override
	{
		const struct mg_request_info *ri = mg_get_request_info(conn);
		// There are no named path parameters, so the id is parsed out of ri->local_uri by hand.
		std::string id = std::string(ri->local_uri).substr(resourcePrefix().size());
		mg_send_http_ok(conn, "application/json", -1);
		mg_printf(conn, "{\"id\":\"%s\"}", id.c_str());
		return true;
	}

  protected:
	virtual std::string resourcePrefix() const = 0;
};

class UserItemHandler : public JsonResourceHandler
{
  public:
	explicit UserItemHandler(std::string prefix) : prefix_(std::move(prefix)) {}

	bool handlePut(CivetServer *server, struct mg_connection *conn) override;
	bool handlePatch(CivetServer *server, struct mg_connection *conn) override;
	bool handleDelete(CivetServer *server, struct mg_connection *conn, int *status_code) override;

  protected:
	std::string resourcePrefix() const override { return prefix_; }

  private:
	std::string prefix_;
};

class UploadHandler : public CivetHandler
{
  public:
	bool handlePost(CivetServer *server, struct mg_connection *conn) override;
	bool handleOptions(CivetServer *server, struct mg_connection *conn) override;
};

// WEBSOCKET handler: registered with addWebSocketHandler, never with addHandler.
class ChatSocketHandler : public CivetWebSocketHandler
{
  public:
	bool handleConnection(CivetServer *server, const struct mg_connection *conn) override { return true; }

	void handleReadyState(CivetServer *server, struct mg_connection *conn) override
	{
		mg_websocket_write(conn, MG_WEBSOCKET_OPCODE_TEXT, "hello", 5);
	}

	bool handleData(CivetServer *server, struct mg_connection *conn, int bits, char *data, size_t data_len) override
	{
		mg_websocket_write(conn, MG_WEBSOCKET_OPCODE_TEXT, data, data_len);
		return true;
	}

	void handleClose(CivetServer *server, const struct mg_connection *conn) override {}
};

// Authorization handler: middleware for a URI prefix, NOT an endpoint.
class AdminAuthHandler : public CivetAuthHandler
{
  public:
	bool authorize(CivetServer *server, struct mg_connection *conn) override
	{
		const char *token = CivetServer::getHeader(conn, "X-Admin-Token");
		if (token == nullptr) {
			mg_send_http_error(conn, 401, "%s", "unauthorized");
			return false;
		}
		return true;
	}
};

// Registration helper: takes the server by reference plus a prefix string (see api_handlers.cpp).
void registerUserRoutes(CivetServer &server, const std::string &prefix);
