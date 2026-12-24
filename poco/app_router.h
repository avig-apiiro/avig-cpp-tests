// POCO C++ Libraries 1.15.4 — a USER-WRITTEN routing table on top of Poco::Net (NOT a Poco API).
// Poco ships no router and no widely used Poco router add-on exists, so many projects write one like this:
// a HTTPRequestHandlerFactory subclass holding (method, path/regex) -> callback entries, plus a HTTPRequestHandler
// adapter that invokes a std::function. The method names (get/post/add/route/group...) differ per project.
//
// Expected endpoints: none in this file (routes are registered in app_routes.cpp).
// Handler entry points defined here: LambdaHandler::handleRequest (adapter that calls the registered callback).

#pragma once

#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPRequestHandler.h"
#include "Poco/Net/HTTPRequestHandlerFactory.h"
#include "Poco/Net/HTTPServerRequest.h"
#include "Poco/Net/HTTPServerResponse.h"
#include "Poco/RegularExpression.h"
#include "Poco/URI.h"
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace app {

using Handler = std::function<void(Poco::Net::HTTPServerRequest&, Poco::Net::HTTPServerResponse&, const std::vector<std::string>&)>;

class LambdaHandler: public Poco::Net::HTTPRequestHandler
{
public:
	LambdaHandler(Handler handler, std::vector<std::string> params):
		_handler(std::move(handler)),
		_params(std::move(params))
	{
	}

	void handleRequest(Poco::Net::HTTPServerRequest& request, Poco::Net::HTTPServerResponse& response) override
	{
		_handler(request, response, _params);
	}

private:
	Handler _handler;
	std::vector<std::string> _params;
};

class Router: public Poco::Net::HTTPRequestHandlerFactory
{
public:
	// pattern is a regex, anchored by the router; "" method means any method.
	void add(const std::string& method, const std::string& pattern, Handler handler)
	{
		_routes.push_back({method, std::make_shared<Poco::RegularExpression>("^" + pattern + "$"), std::move(handler)});
	}

	void get(const std::string& pattern, Handler handler)
	{
		add(Poco::Net::HTTPRequest::HTTP_GET, pattern, std::move(handler));
	}

	void post(const std::string& pattern, Handler handler)
	{
		add(Poco::Net::HTTPRequest::HTTP_POST, pattern, std::move(handler));
	}

	// Route group: a lightweight view that prepends a prefix.
	class Group
	{
	public:
		Group(Router& router, std::string prefix): _router(router), _prefix(std::move(prefix))
		{
		}

		void add(const std::string& method, const std::string& pattern, Handler handler)
		{
			_router.add(method, _prefix + pattern, std::move(handler));
		}

		Group group(const std::string& prefix)
		{
			return Group(_router, _prefix + prefix);
		}

	private:
		Router& _router;
		std::string _prefix;
	};

	Group group(const std::string& prefix)
	{
		return Group(*this, prefix);
	}

	Poco::Net::HTTPRequestHandler* createRequestHandler(const Poco::Net::HTTPServerRequest& request) override
	{
		const std::string path = Poco::URI(request.getURI()).getPath();
		for (const auto& route: _routes)
		{
			if (!route.method.empty() && route.method != request.getMethod())
			{
				continue;
			}
			std::vector<std::string> params;
			if (route.regex->split(path, params) > 0)
			{
				return new LambdaHandler(route.handler, params);
			}
		}
		return nullptr;
	}

private:
	struct Route
	{
		std::string method;
		std::shared_ptr<Poco::RegularExpression> regex;
		Handler handler;
	};

	std::vector<Route> _routes;
};

} // namespace app
