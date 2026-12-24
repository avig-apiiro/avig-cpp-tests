// POCO C++ Libraries 1.15.4 (Poco::Net HTTPServer / HTTPReactorServer), the "routing" forms built into Poco itself.
// Poco::Net has NO routing table: a HTTPRequestHandlerFactory subclass inspects the request (URI/method/headers)
// in createRequestHandler() and returns `new SomeHandler`. Every route below is a hand-written comparison.
//
// Expected endpoints (METHOD path -> handler):
//   ANY    /                       -> IndexHandler::handleRequest              (no method check => any method)
//   GET    /time                   -> TimeHandler::handleRequest
//   HEAD   /time                   -> TimeHandler::handleRequest
//   POST   /form                   -> FormHandler::run                         (AbstractHTTPRequestHandler => run())
//   GET    /api/v1/status          -> StatusHandler::handleRequest             (prefix "/api/v1" built by concatenation)
//   GET    /api/v1/users           -> UsersHandler::handleRequest              (method dispatched inside the handler)
//   POST   /api/v1/users           -> UsersHandler::handleRequest
//   GET    /api/v1/users/{id}      -> UserByIdHandler::handleRequest           (regex ^/api/v1/users/([0-9]+)$)
//   DELETE /api/v1/users/{id}      -> UserByIdHandler::handleRequest
//   GET    /static/*               -> StaticFileHandler::handleRequest         (STATIC FILES, prefix match, sendFile)
//   ANY    /ws                     -> ChatWebSocketHandler::handleRequest      (WEBSOCKET, Upgrade: websocket header)
//   ANY    /echo, /body            -> TimeHandler::handleRequest               (second server: HTTPReactorServer)
//   GET    /metrics                -> Poco::Prometheus::MetricsServer built-in handler (fixed library route)
//   anything else                  -> factory returns nullptr => server replies 501 Not Implemented

#include "Poco/Net/HTTPServer.h"
#include "Poco/Net/HTTPReactorServer.h"
#include "Poco/Net/HTTPRequestHandler.h"
#include "Poco/Net/AbstractHTTPRequestHandler.h"
#include "Poco/Net/HTTPRequestHandlerFactory.h"
#include "Poco/Net/HTTPServerParams.h"
#include "Poco/Net/HTTPServerRequest.h"
#include "Poco/Net/HTTPServerResponse.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/ServerSocket.h"
#include "Poco/Net/WebSocket.h"
#include "Poco/Net/NetException.h"
#include "Poco/Prometheus/MetricsServer.h"
#include "Poco/Util/ServerApplication.h"
#include "Poco/RegularExpression.h"
#include "Poco/DateTimeFormatter.h"
#include "Poco/DateTimeFormat.h"
#include "Poco/Timestamp.h"
#include "Poco/String.h"
#include "Poco/URI.h"
#include <iostream>

using Poco::Net::HTTPServer;
using Poco::Net::HTTPRequest;
using Poco::Net::HTTPRequestHandler;
using Poco::Net::HTTPRequestHandlerFactory;
using Poco::Net::HTTPServerParams;
using Poco::Net::HTTPServerRequest;
using Poco::Net::HTTPServerResponse;
using Poco::Net::HTTPResponse;
using Poco::Net::ServerSocket;
using Poco::Net::WebSocket;
using Poco::Util::Application;
using Poco::Util::ServerApplication;

namespace
{
	const std::string API_PREFIX = "/api/v1";
}

// --- Handlers: one class per endpoint, entry point is the virtual handleRequest() --------------------------------

class IndexHandler: public HTTPRequestHandler
{
public:
	void handleRequest(HTTPServerRequest& request, HTTPServerResponse& response) override
	{
		response.setContentType("text/html");
		response.send() << "<html><body>index</body></html>";
	}
};

class TimeHandler: public HTTPRequestHandler
{
public:
	explicit TimeHandler(const std::string& format): _format(format)
	{
	}

	void handleRequest(HTTPServerRequest& request, HTTPServerResponse& response) override
	{
		response.setContentType("text/plain");
		response.send() << Poco::DateTimeFormatter::format(Poco::Timestamp(), _format);
	}

private:
	std::string _format;
};

// AbstractHTTPRequestHandler: request()/response()/form() are members, the entry point is run(), not handleRequest().
class FormHandler: public Poco::Net::AbstractHTTPRequestHandler
{
protected:
	void run() override
	{
		const std::string name = form().get("name", "anonymous");
		response().setContentType("text/plain");
		response().send() << "hello " << name;
	}
};

class StatusHandler: public HTTPRequestHandler
{
public:
	void handleRequest(HTTPServerRequest& request, HTTPServerResponse& response) override
	{
		response.setContentType("application/json");
		response.send() << "{\"status\":\"ok\"}";
	}
};

// Method dispatch inside the handler: the factory routes by path only, the handler branches on getMethod().
class UsersHandler: public HTTPRequestHandler
{
public:
	void handleRequest(HTTPServerRequest& request, HTTPServerResponse& response) override
	{
		if (request.getMethod() == HTTPRequest::HTTP_GET)
		{
			response.setContentType("application/json");
			response.send() << "[]";
		}
		else if (request.getMethod() == HTTPRequest::HTTP_POST)
		{
			response.setStatus(HTTPResponse::HTTP_CREATED);
			response.send();
		}
		else
		{
			response.setStatusAndReason(HTTPResponse::HTTP_METHOD_NOT_ALLOWED);
			response.send();
		}
	}
};

class UserByIdHandler: public HTTPRequestHandler
{
public:
	explicit UserByIdHandler(const std::string& id): _id(id)
	{
	}

	void handleRequest(HTTPServerRequest& request, HTTPServerResponse& response) override
	{
		if (request.getMethod() == "GET")
		{
			response.send() << "{\"id\":\"" << _id << "\"}";
		}
		else if (request.getMethod() == "DELETE")
		{
			response.setStatus(HTTPResponse::HTTP_NO_CONTENT);
			response.send();
		}
		else
		{
			response.setStatusAndReason(HTTPResponse::HTTP_METHOD_NOT_ALLOWED);
			response.send();
		}
	}

private:
	std::string _id;
};

// STATIC FILES: Poco has no static-mount API; a handler serves files with HTTPServerResponse::sendFile().
class StaticFileHandler: public HTTPRequestHandler
{
public:
	explicit StaticFileHandler(const std::string& docRoot): _docRoot(docRoot)
	{
	}

	void handleRequest(HTTPServerRequest& request, HTTPServerResponse& response) override
	{
		Poco::URI uri(request.getURI());
		response.sendFile(_docRoot + uri.getPath().substr(std::string("/static").size()), "application/octet-stream");
	}

private:
	std::string _docRoot;
};

// WEBSOCKET: constructing Poco::Net::WebSocket from (request, response) performs the upgrade handshake.
class ChatWebSocketHandler: public HTTPRequestHandler
{
public:
	void handleRequest(HTTPServerRequest& request, HTTPServerResponse& response) override
	{
		try
		{
			WebSocket ws(request, response);
			char buffer[1024];
			int flags = 0;
			int n = 0;
			do
			{
				n = ws.receiveFrame(buffer, sizeof(buffer), flags);
				ws.sendFrame(buffer, n, flags);
			}
			while (n > 0 && (flags & WebSocket::FRAME_OP_BITMASK) != WebSocket::FRAME_OP_CLOSE);
		}
		catch (Poco::Net::WebSocketException&)
		{
			response.setStatusAndReason(HTTPResponse::HTTP_BAD_REQUEST);
			response.setContentLength(0);
			response.send();
		}
	}
};

// --- The "router": a HTTPRequestHandlerFactory subclass ---------------------------------------------------------

class AppRequestHandlerFactory: public HTTPRequestHandlerFactory
{
public:
	explicit AppRequestHandlerFactory(const std::string& format):
		_format(format),
		_userById("^/api/v1/users/([0-9]+)$")
	{
	}

	HTTPRequestHandler* createRequestHandler(const HTTPServerRequest& request) override
	{
		// getURI() is the raw request-target and includes the query string; real code often parses it with Poco::URI.
		const std::string path = Poco::URI(request.getURI()).getPath();
		const std::string& method = request.getMethod();

		// WEBSOCKET detection by header, as in Net/samples/WebSocketServer.
		if (path == "/ws" && request.find("Upgrade") != request.end() && Poco::icompare(request["Upgrade"], "websocket") == 0)
		{
			return new ChatWebSocketHandler;
		}
		if (request.getURI() == "/")
		{
			return new IndexHandler;
		}
		if (path == "/time" && (method == HTTPRequest::HTTP_GET || method == HTTPRequest::HTTP_HEAD))
		{
			return new TimeHandler(_format);
		}
		if (path == "/form" && method == HTTPRequest::HTTP_POST)
		{
			return new FormHandler;
		}
		if (path == API_PREFIX + "/status" && method == "GET")
		{
			return new StatusHandler;
		}
		if (path == API_PREFIX + "/users")
		{
			return new UsersHandler;
		}
		std::vector<std::string> groups;
		if (_userById.split(path, groups) == 2)
		{
			return new UserByIdHandler(groups[1]);
		}
		if (path.rfind("/static/", 0) == 0 && method == HTTPRequest::HTTP_GET)
		{
			return new StaticFileHandler("/var/www");
		}
		return nullptr;
	}

private:
	std::string _format;
	Poco::RegularExpression _userById;
};

// A second, minimal factory in the style of Net/samples/HTTPReactorTimeServer (getURI() equality chain).
class ReactorRequestHandlerFactory: public HTTPRequestHandlerFactory
{
public:
	HTTPRequestHandler* createRequestHandler(const HTTPServerRequest& request) override
	{
		if (request.getURI() == "/echo" || request.getURI() == "/body")
		{
			return new TimeHandler(Poco::DateTimeFormat::ISO8601_FORMAT);
		}
		return nullptr;
	}
};

// --- Server wiring: the factory is handed to HTTPServer / HTTPReactorServer by pointer -------------------------

class WebServerApp: public ServerApplication
{
protected:
	int main(const std::vector<std::string>& args) override
	{
		const unsigned short port = static_cast<unsigned short>(config().getInt("WebServerApp.port", 9980));
		const std::string format = config().getString("WebServerApp.format", Poco::DateTimeFormat::SORTABLE_FORMAT);

		HTTPServerParams::Ptr pParams = new HTTPServerParams;
		pParams->setMaxQueued(100);
		pParams->setMaxThreads(16);

		ServerSocket svs(port);
		HTTPServer srv(new AppRequestHandlerFactory(format), svs, pParams);
		srv.start();

		Poco::Net::HTTPReactorServer reactor(port + 1, new HTTPServerParams, new ReactorRequestHandlerFactory);
		reactor.start();

		// Library-provided route: Prometheus exporter on its own port, path defaults to "/metrics".
		Poco::Prometheus::MetricsServer metrics(9100);
		metrics.start();

		waitForTerminationRequest();

		metrics.stop();
		reactor.stop();
		srv.stop();
		return Application::EXIT_OK;
	}
};

POCO_SERVER_MAIN(WebServerApp)
