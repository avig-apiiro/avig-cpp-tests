// CivetWeb v1.16 - C++ wrapper. Out-of-line handler bodies plus a registration helper that gets the server by reference.
//
// Expected endpoints (prefix = "/api/v1", passed in by server_main.cpp: registerUserRoutes(server, "/api/v1")):
//   GET     /api/v1/users$                    -> UsersHandler::handleGet      ("$" = exact, normalize to /api/v1/users)
//   POST    /api/v1/users$                    -> UsersHandler::handlePost
//   GET     /api/v1/users/*                   -> JsonResourceHandler::handleGet  (inherited by UserItemHandler; "*" = one path segment)
//   PUT     /api/v1/users/*                   -> UserItemHandler::handlePut
//   PATCH   /api/v1/users/*                   -> UserItemHandler::handlePatch
//   DELETE  /api/v1/users/*                   -> UserItemHandler::handleDelete
//   POST    /api/v1/uploads/**.bin$           -> UploadHandler::handlePost      ("**" = any chars incl. '/', "$" = end anchor)
//   OPTIONS /api/v1/uploads/**.bin$           -> UploadHandler::handleOptions
//   WEBSOCKET /api/v1/chat                    -> ChatSocketHandler (handleConnection/handleReadyState/handleData/handleClose)
//   (auth)  /api/v1/admin                     -> AdminAuthHandler::authorize    (guard, not an endpoint)
//
// Note: without the "$", "/api/v1/users" would shadow "/api/v1/users/*": the matcher tries exact, then "registered URI + '/'"
// prefix, then glob, so /api/v1/users/42 would reach UsersHandler. See NOTES.md (c) "matching order".

#include "api_handlers.hpp"

#include <cstring>

bool UserItemHandler::handlePut(CivetServer *server, struct mg_connection *conn)
{
	std::string body = CivetServer::getPostData(conn);
	mg_send_http_ok(conn, "application/json", static_cast<long long>(body.size()));
	mg_write(conn, body.data(), body.size());
	return true;
}

bool UserItemHandler::handlePatch(CivetServer *server, struct mg_connection *conn)
{
	mg_send_http_error(conn, 204, "%s", "");
	return true;
}

bool UserItemHandler::handleDelete(CivetServer *server, struct mg_connection *conn, int *status_code)
{
	*status_code = 204;
	mg_send_http_error(conn, 204, "%s", "");
	return true;
}

bool UploadHandler::handlePost(CivetServer *server, struct mg_connection *conn)
{
	mg_send_http_ok(conn, "text/plain", 8);
	mg_printf(conn, "uploaded");
	return true;
}

bool UploadHandler::handleOptions(CivetServer *server, struct mg_connection *conn)
{
	mg_printf(conn, "HTTP/1.1 204 No Content\r\nAllow: POST, OPTIONS\r\n\r\n");
	return true;
}

void registerUserRoutes(CivetServer &server, const std::string &prefix)
{
	// Handlers must outlive the server: the wrapper stores the raw pointer as cbdata.
	static UsersHandler users;
	static UserItemHandler userItem(prefix + "/users/");
	static UploadHandler upload;
	static ChatSocketHandler chat;
	static AdminAuthHandler adminAuth;

	server.addHandler(prefix + "/users$", users);         // reference overload, "$" anchors the end
	server.addHandler(prefix + "/users/*", &userItem);    // pointer overload, glob pattern
	server.addHandler(prefix + "/uploads/**.bin$", upload);

	server.addWebSocketHandler(prefix + "/chat", chat);   // WEBSOCKET
	server.addAuthHandler(prefix + "/admin", adminAuth);  // auth guard for /api/v1/admin and below
}
