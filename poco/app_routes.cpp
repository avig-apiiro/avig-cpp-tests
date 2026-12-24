// POCO C++ Libraries 1.15.4 — routes registered through the USER-WRITTEN app::Router from app_router.h.
// Shows cross-file registration: helper functions take the router by reference, handlers are free functions,
// lambdas and member functions; groups build prefixes; the router is passed to Poco::Net::HTTPServer.
// Paths are regexes (the router anchors them); "" method = any method.
//
// Expected endpoints (METHOD path -> handler):
//   GET    /health                        -> healthCheck                       (free function)
//   ANY    /version                       -> lambda in registerSystemRoutes    (add("", ...) => any method)
//   GET    /api/v2/items                  -> ItemController::list              (member function via lambda capture)
//   POST   /api/v2/items                  -> ItemController::create            (member function via std::bind)
//   GET    /api/v2/items/{id}             -> ItemController::show              (regex group ([0-9]+))
//   DELETE /api/v2/items/{id}             -> lambda in registerItemRoutes
//   PUT    /api/v2/admin/items/{id}       -> ItemController::replace           (nested group "/api/v2" + "/admin")
//   GET    /files/*                       -> serveFile                         (STATIC FILES via sendFile, regex .*)

#include "app_router.h"
#include "Poco/Net/HTTPServer.h"
#include "Poco/Net/HTTPServerParams.h"
#include "Poco/Net/ServerSocket.h"
#include "Poco/SharedPtr.h"
#include "Poco/Util/ServerApplication.h"
#include <functional>

using Poco::Net::HTTPServerRequest;
using Poco::Net::HTTPServerResponse;
using Poco::Net::HTTPRequest;
using Poco::Net::HTTPResponse;

namespace {

void healthCheck(HTTPServerRequest&, HTTPServerResponse& response, const std::vector<std::string>&)
{
	response.send() << "ok";
}

void serveFile(HTTPServerRequest&, HTTPServerResponse& response, const std::vector<std::string>& params)
{
	response.sendFile("/srv/files/" + params[1], "application/octet-stream");
}

class ItemController
{
public:
	void list(HTTPServerRequest&, HTTPServerResponse& response, const std::vector<std::string>&)
	{
		response.send() << "[]";
	}

	void create(HTTPServerRequest&, HTTPServerResponse& response, const std::vector<std::string>&)
	{
		response.setStatus(HTTPResponse::HTTP_CREATED);
		response.send();
	}

	void show(HTTPServerRequest&, HTTPServerResponse& response, const std::vector<std::string>& params)
	{
		response.send() << "{\"id\":" << params[1] << "}";
	}

	void replace(HTTPServerRequest&, HTTPServerResponse& response, const std::vector<std::string>& params)
	{
		response.send() << "{\"id\":" << params[1] << "}";
	}
};

} // namespace

void registerSystemRoutes(app::Router& router)
{
	router.get("/health", healthCheck);
	router.add("", "/version", [](HTTPServerRequest&, HTTPServerResponse& response, const std::vector<std::string>&)
	{
		response.send() << "1.0.0";
	});
	router.get("/files/(.*)", serveFile);
}

void registerItemRoutes(app::Router& router, ItemController& items)
{
	auto api = router.group("/api/v2");

	api.add(HTTPRequest::HTTP_GET, "/items", [&items](HTTPServerRequest& req, HTTPServerResponse& res, const std::vector<std::string>& p)
	{
		items.list(req, res, p);
	});
	api.add(HTTPRequest::HTTP_POST, "/items",
		std::bind(&ItemController::create, &items, std::placeholders::_1, std::placeholders::_2, std::placeholders::_3));
	api.add("GET", "/items/([0-9]+)", [&items](HTTPServerRequest& req, HTTPServerResponse& res, const std::vector<std::string>& p)
	{
		items.show(req, res, p);
	});
	api.add(HTTPRequest::HTTP_DELETE, "/items/([0-9]+)", [](HTTPServerRequest&, HTTPServerResponse& res, const std::vector<std::string>&)
	{
		res.setStatus(HTTPResponse::HTTP_NO_CONTENT);
		res.send();
	});

	auto admin = api.group("/admin");
	admin.add(HTTPRequest::HTTP_PUT, "/items/([0-9]+)",
		std::bind(&ItemController::replace, &items, std::placeholders::_1, std::placeholders::_2, std::placeholders::_3));
}

class RoutedServerApp: public Poco::Util::ServerApplication
{
protected:
	int main(const std::vector<std::string>&) override
	{
		ItemController items;
		Poco::SharedPtr<app::Router> pRouter = new app::Router;
		registerSystemRoutes(*pRouter);
		registerItemRoutes(*pRouter, items);

		Poco::Net::ServerSocket socket(8080);
		Poco::Net::HTTPServer server(pRouter, socket, new Poco::Net::HTTPServerParams);
		server.start();
		waitForTerminationRequest();
		server.stop();
		return EXIT_OK;
	}
};

POCO_SERVER_MAIN(RoutedServerApp)
