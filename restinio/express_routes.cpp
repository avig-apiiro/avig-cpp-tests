// RESTinio v0.7.10 — Express-like router (restinio::router::express_router_t / generic_express_router_t).
//
// Expected endpoints registered in THIS file:
//   GET    /                                       -> lambda (inline)
//   POST   /                                       -> lambda (inline)
//   HEAD   /health                                 -> health_check (free function)
//   GET    /health                                 -> health_check (free function, any_of_methods(GET, HEAD) via add_handler)
//   GET    /single/:param                          -> lambda
//   POST   /many/:year(\d{4}).:month(\d{2}).:day(\d{2}) -> lambda
//   GET    /indexed/([a-z]+)-(\d+)/(one|two|three)  -> lambda (unnamed/indexed params, params[0..2])
//   GET    /files/:name?                           -> lambda (optional param)
//   GET    /tree/:segments*                        -> lambda (zero-or-more)
//   GET    /tags/:tag+                             -> lambda (one-or-more)
//   GET    /CaseSensitive                          -> lambda (path2regex::options_t{}.sensitive(true).strict(true))
//   OPTIONS /api/v1/books                          -> cors_preflight (add_handler + http_method_options())
//   GET,PUT /api/v1/settings                       -> settings_handler (dynamic_any_of_methods_matcher_t, filled at runtime)
//   GET    /static/:path(.*)                       -> lambda serving files with restinio::sendfile   [STATIC FILE MOUNT]
//   GET    /chat                                   -> lambda doing websocket::basic::upgrade        [WEBSOCKET]
//   GET    /re/:id                                 -> lambda (router using PCRE2 engine: express_router_t<pcre2_regex_engine_t<>>)
//   *      (no match)                              -> lambda via non_matched_request_handler (404 fallback, not an endpoint)
//
// Plus everything from books_api.hpp via register_books_routes( *router, "/api/v1", ... ):
//   GET/POST /api/v1/books, GET/PUT/DELETE/PATCH /api/v1/books/:booknum(\d+), GET /api/v1/books/author/:author
//   PATCH handler body (books_handler_t::on_book_patch) is implemented below, out-of-line.

#include <restinio/core.hpp>                         // includes restinio/router/express.hpp
#include <restinio/router/pcre2_regex_engine.hpp>
#include <restinio/websocket/websocket.hpp>

#include "books_api.hpp"

#include <map>

namespace rr = restinio::router;
namespace rws = restinio::websocket::basic;

using router_t = rr::express_router_t<>;                                       // std::regex engine (default)
using pcre2_router_t = rr::express_router_t< rr::pcre2_regex_engine_t<> >;     // alternate regex engine

using traits_t = restinio::traits_t<
	restinio::asio_timer_manager_t,
	restinio::single_threaded_ostream_logger_t,
	router_t >;

// Out-of-line member handler declared in books_api.hpp.
restinio::request_handling_status_t
shop::books_handler_t::on_book_patch( const restinio::request_handle_t & req, rr::route_params_t params )
{
	return req->create_response().set_body( "patched" ).done();
}

// Free function handler: signature (request_handle_t, route_params_t) -> request_handling_status_t
restinio::request_handling_status_t health_check( const restinio::request_handle_t & req, rr::route_params_t )
{
	return req->create_response().set_body( "ok" ).done();
}

restinio::request_handling_status_t cors_preflight( const restinio::request_handle_t & req, rr::route_params_t )
{
	return req->create_response( restinio::status_no_content() )
		.append_header( restinio::http_field::access_control_allow_origin, "*" )
		.done();
}

restinio::request_handling_status_t settings_handler( const restinio::request_handle_t & req, rr::route_params_t )
{
	return req->create_response().set_body( "settings" ).done();
}

using ws_registry_t = std::map< std::uint64_t, rws::ws_handle_t >;

auto make_router( ws_registry_t & registry, const std::string & static_root, bool allow_settings_update )
{
	auto router = std::make_unique< router_t >();

	// http_get / http_post / http_put / http_delete / http_head ( path, handler )
	router->http_get( "/", []( auto req, auto ) {
		return req->create_response().set_body( "GET /" ).done();
	} );
	router->http_post( "/", []( auto req, auto ) {
		return req->create_response().set_body( "POST / " + req->body() ).done();
	} );

	// Free function as handler.
	router->http_head( "/health", health_check );
	// add_handler( method_matcher, path, handler ) — any_of_methods(...) is a fixed-size matcher.
	router->add_handler(
		rr::any_of_methods( restinio::http_method_get(), restinio::http_method_head() ),
		"/health",
		health_check );

	// Named parameter.
	router->http_get( "/single/:param", []( auto req, auto params ) {
		return req->create_response().set_body( std::string{ params[ "param" ] } ).done();
	} );

	// Named parameters constrained by regex.
	router->http_post( R"(/many/:year(\d{4}).:month(\d{2}).:day(\d{2}))", []( auto req, auto params ) {
		return req->create_response().set_body( std::string{ params[ "year" ] } ).done();
	} );

	// Unnamed (indexed) parameters.
	router->http_get( R"(/indexed/([a-z]+)-(\d+)/(one|two|three))", []( auto req, auto params ) {
		return req->create_response().set_body( std::string{ params[ 0 ] } ).done();
	} );

	// Modifiers ? * + (path-to-regexp v1 syntax).
	router->http_get( "/files/:name?", []( auto req, auto params ) {
		return req->create_response().done();
	} );
	router->http_get( "/tree/:segments*", []( auto req, auto params ) {
		return req->create_response().done();
	} );
	router->http_get( "/tags/:tag+", []( auto req, auto params ) {
		return req->create_response().done();
	} );

	// 3-argument overload: ( path, path2regex::options_t, handler ).
	router->http_get(
		"/CaseSensitive",
		restinio::path2regex::options_t{}.sensitive( true ).strict( true ),
		[]( auto req, auto ) { return req->create_response().done(); } );

	// Method without an http_xxx() helper.
	router->add_handler( restinio::http_method_options(), "/api/v1/books", cors_preflight );

	// Dynamic method matcher filled at runtime — the method set is not statically visible at the call.
	rr::dynamic_any_of_methods_matcher_t settings_methods;
	settings_methods.add( restinio::http_method_get() );
	if( allow_settings_update )
	{
		settings_methods.add( restinio::http_method_put() );
	}
	router->add_handler( std::move( settings_methods ), "/api/v1/settings", settings_handler );

	// [STATIC FILE MOUNT] — RESTinio has no static-dir mount; files are served by an ordinary route + restinio::sendfile.
	router->http_get( R"(/static/:path(.*))", [ static_root ]( auto req, auto params ) {
		const auto file_path = static_root + "/" + std::string{ params[ "path" ] };
		return req->create_response()
			.set_body( restinio::sendfile( file_path ) )
			.done();
	} );

	// [WEBSOCKET] — an ordinary GET route whose handler upgrades the connection.
	router->http_get( "/chat", [ &registry ]( auto req, auto ) mutable {
		if( restinio::http_connection_header_t::upgrade == req->header().connection() )
		{
			auto wsh = rws::upgrade< traits_t >(
				*req,
				rws::activation_t::immediate,
				[]( auto wsh, auto m ) { wsh->send_message( *m ); } );
			registry.emplace( wsh->connection_id(), wsh );
			return restinio::request_accepted();
		}
		return restinio::request_rejected();
	} );

	// Class-based handler registered by a helper in another header, with a prefix built at runtime.
	auto books = std::make_shared< shop::books_handler_t >();
	shop::register_books_routes( *router, "/api/v1", books );

	router->non_matched_request_handler( []( auto req ) {
		return req->create_response( restinio::status_not_found() ).connection_close().done();
	} );

	return router;
}

// A second router type with a different regex engine — same registration API.
auto make_pcre2_router()
{
	auto router = std::make_unique< pcre2_router_t >();
	router->http_get( R"(/re/:id)", []( auto req, auto params ) {
		return req->create_response().set_body( std::string{ params[ "id" ] } ).done();
	} );
	return router;
}

int main()
{
	using namespace std::chrono;
	ws_registry_t registry;

	restinio::run(
		restinio::on_this_thread< traits_t >()
			.port( 8080 )
			.address( "localhost" )
			.request_handler( make_router( registry, "/var/www", true ) )
			.read_next_http_message_timelimit( 10s )
			.write_http_response_timelimit( 1s )
			.handle_request_timeout( 1s )
			.cleanup_func( [ & ] { registry.clear(); } ) );
	return 0;
}
