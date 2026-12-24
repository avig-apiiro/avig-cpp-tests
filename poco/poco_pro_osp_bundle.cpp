// POCOPRO (Applied Informatics, commercial; the base of macchina.io EDGE/REMOTE) — OSP Web Server bundle
// + Remoting NG REST endpoints. POCOPRO 2025.1 docs / OSP Web Server; built on POCO 1.15-era Poco::Net.
// Routes here come from three places:
//   (1) extensions.xml (bundle config) maps a path/pattern -> request handler factory class (+ methods filter)
//   (2) WebServerDispatcher::addVirtualPath() called from a BundleActivator (programmatic)
//   (3) Remoting NG REST: //@ annotations on a class (path) + member function NAMES (get/post/put/patch/delete_)
//       give METHOD + path; RemoteGenNG generates the dispatch code; objects are registered with a Listener.
//
// Expected endpoints (METHOD path -> handler):
//   GET,POST  /info and /info/*          -> InfoHandler::handleRequest          (extensions.xml path="/info", methods="GET, POST")
//   ANY       ^/api/legacy/.*$           -> LegacyHandler::handleRequest        (extensions.xml pattern=, no methods => any)
//   GET       /info/css/*                -> static bundle resource "css"        (STATIC FILES, osp.web.server.directory)
//   GET       /sample/*                  -> static bundle resource "html"       (STATIC FILES, osp.web.server.directory)
//   ANY       /info/ws                   -> InfoWebSocketHandler::handleRequest (WEBSOCKET, sub-dispatched by InfoHandlerFactory)
//   GET       /dyn/hello                 -> HelloHandler::handleRequest         (addVirtualPath in BundleActivator)
//   POST      /api/1.0/users             -> Sample::UserCollectionEndpoint::post (Remoting NG REST)
//   GET       /api/1.0/users             -> Sample::UserCollectionEndpoint::get
//   PUT       /api/1.0/users/{name}      -> Sample::UserEndpoint::put
//   PATCH     /api/1.0/users/{name}      -> Sample::UserEndpoint::patch
//   GET       /api/1.0/users/{name}      -> Sample::UserEndpoint::get
//   DELETE    /api/1.0/users/{name}      -> Sample::UserEndpoint::delete_
//   (Remoting also registers default paths /rest/UserCollectionEndpoint/endpoint and /rest/UserEndpoint/endpoint)

#include "Poco/OSP/BundleActivator.h"
#include "Poco/OSP/BundleContext.h"
#include "Poco/OSP/ServiceRegistry.h"
#include "Poco/OSP/ServiceRef.h"
#include "Poco/OSP/Web/WebRequestHandlerFactory.h"
#include "Poco/OSP/Web/WebServerDispatcher.h"
#include "Poco/Net/HTTPRequestHandler.h"
#include "Poco/Net/HTTPServerRequest.h"
#include "Poco/Net/HTTPServerResponse.h"
#include "Poco/Net/WebSocket.h"
#include "Poco/RemotingNG/ORB.h"
#include "Poco/RemotingNG/REST/Listener.h"
#include "Poco/ClassLibrary.h"
#include "Poco/Optional.h"
#include "Poco/URI.h"
#include <set>
#include <vector>

// ---------------------------------------------------------------------------------------------------------------
// (1) OSP request handler factory, referenced BY CLASS NAME from extensions.xml (class="InfoHandlerFactory").
// ---------------------------------------------------------------------------------------------------------------

class InfoHandler: public Poco::Net::HTTPRequestHandler
{
public:
	explicit InfoHandler(Poco::OSP::BundleContext::Ptr pContext): _pContext(pContext)
	{
	}

	void handleRequest(Poco::Net::HTTPServerRequest& request, Poco::Net::HTTPServerResponse& response) override
	{
		response.setContentType("text/html");
		response.send() << "<html><body>" << _pContext->thisBundle()->name() << "</body></html>";
	}

private:
	Poco::OSP::BundleContext::Ptr _pContext;
};

class InfoWebSocketHandler: public Poco::Net::HTTPRequestHandler
{
public:
	void handleRequest(Poco::Net::HTTPServerRequest& request, Poco::Net::HTTPServerResponse& response) override
	{
		Poco::Net::WebSocket ws(request, response);
		ws.sendFrame("hello", 5);
		ws.shutdown();
	}
};

class InfoHandlerFactory: public Poco::OSP::Web::WebRequestHandlerFactory
{
public:
	Poco::Net::HTTPRequestHandler* createRequestHandler(const Poco::Net::HTTPServerRequest& request) override
	{
		// The OSP dispatcher matched the "/info" prefix; sub-paths are compared by hand, exactly as in plain Poco::Net.
		if (Poco::URI(request.getURI()).getPath() == "/info/ws")
		{
			return new InfoWebSocketHandler;
		}
		return new InfoHandler(context());
	}
};

class LegacyHandler: public Poco::Net::HTTPRequestHandler
{
public:
	void handleRequest(Poco::Net::HTTPServerRequest& request, Poco::Net::HTTPServerResponse& response) override
	{
		response.setStatusAndReason(Poco::Net::HTTPResponse::HTTP_GONE);
		response.send();
	}
};

class LegacyHandlerFactory: public Poco::OSP::Web::WebRequestHandlerFactory
{
public:
	Poco::Net::HTTPRequestHandler* createRequestHandler(const Poco::Net::HTTPServerRequest& request) override
	{
		return new LegacyHandler;
	}
};

// Named manifest "WebServer": how the OSP web server finds factory classes named in extensions.xml.
POCO_BEGIN_NAMED_MANIFEST(WebServer, Poco::OSP::Web::WebRequestHandlerFactory)
	POCO_EXPORT_CLASS(InfoHandlerFactory)
	POCO_EXPORT_CLASS(LegacyHandlerFactory)
POCO_END_MANIFEST

// ---------------------------------------------------------------------------------------------------------------
// (3) Remoting NG REST endpoints. In a real project these declarations live in their own header that is fed to
//     RemoteGenNG; the //@ comment annotations ARE the route table (path), the member function name IS the method.
// ---------------------------------------------------------------------------------------------------------------

namespace Sample {

//@ serialize
struct User
{
	Poco::Optional<std::string> name;
	Poco::Optional<std::string> password;
	Poco::Optional<std::set<std::string>> roles;
};

//@ remote
//@ path="/api/1.0/users"
class UserCollectionEndpoint
{
public:
	User post(const User& user);
		/// Create a new user.

	//@ $maxResults={in=query, optional}
	//@ $start={in=query, optional}
	std::vector<User> get(int maxResults = 0, int start = 0);
		/// Return a list of users.
};

//@ remote
//@ path="/api/1.0/users/{name}"
class UserEndpoint
{
public:
	//@ $name={in=path}
	User put(const std::string& name, const User& user);

	//@ $name={in=path}
	User patch(const std::string& name, const User& user);

	//@ $name={in=path}
	User get(const std::string& name);

	//@ $name={in=path}
	void delete_(const std::string& name);
};

} // namespace Sample

// Generated by RemoteGenNG from the annotated header above.
#include "Sample/UserCollectionEndpointServerHelper.h"
#include "Sample/UserEndpointServerHelper.h"

// ---------------------------------------------------------------------------------------------------------------
// (2) Programmatic path mapping + Remoting registration from the bundle activator.
// ---------------------------------------------------------------------------------------------------------------

class HelloHandler: public Poco::Net::HTTPRequestHandler
{
public:
	void handleRequest(Poco::Net::HTTPServerRequest& request, Poco::Net::HTTPServerResponse& response) override
	{
		response.send() << "hello";
	}
};

class HelloHandlerFactory: public Poco::Net::HTTPRequestHandlerFactory
{
public:
	Poco::Net::HTTPRequestHandler* createRequestHandler(const Poco::Net::HTTPServerRequest& request) override
	{
		return new HelloHandler;
	}
};

class SampleBundleActivator: public Poco::OSP::BundleActivator
{
public:
	void start(Poco::OSP::BundleContext::Ptr pContext) override
	{
		using Poco::OSP::Web::WebServerDispatcher;

		Poco::OSP::ServiceRef::Ptr pRef = pContext->registry().findByName(WebServerDispatcher::SERVICE_NAME);
		auto pDispatcher = pRef->castedInstance<WebServerDispatcher>();
		WebServerDispatcher::VirtualPath vpath("/dyn/hello", new HelloHandlerFactory, WebServerDispatcher::PathSecurity(), pContext->thisBundle());
		vpath.methods.insert("GET");
		pDispatcher->addVirtualPath(vpath);

		Poco::RemotingNG::REST::Listener::Ptr pListener = new Poco::RemotingNG::REST::Listener("localhost:8080");
		_listener = Poco::RemotingNG::ORB::instance().registerListener(pListener);
		Sample::UserCollectionEndpointServerHelper::registerObject(new Sample::UserCollectionEndpoint, "endpoint", _listener);
		Sample::UserEndpointServerHelper::registerObject(new Sample::UserEndpoint, "endpoint", _listener);
	}

	void stop(Poco::OSP::BundleContext::Ptr pContext) override
	{
		Poco::RemotingNG::ORB::instance().shutdown();
	}

private:
	std::string _listener;
};

POCO_BEGIN_MANIFEST(Poco::OSP::BundleActivator)
	POCO_EXPORT_CLASS(SampleBundleActivator)
POCO_END_MANIFEST
