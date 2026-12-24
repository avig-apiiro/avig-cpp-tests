// RESTinio v0.7.10 — plain request handler (NO router) + handler chains + other ways of wiring a handler to a server.
//
// A plain handler is any callable  request_handling_status_t( request_handle_t )  passed to .request_handler(...).
// There is NO routing table: the "routes" below are hand-written comparisons on req->header().method()/path().
//
// Expected endpoints (only recoverable by reading if-conditions, not by matching a registration call):
//   GET    /                     -> legacy_handler (free function, if-chain)
//   GET    /status               -> legacy_handler
//   POST   /api/v1/echo          -> legacy_handler
//   *      <any path>            -> lambda in run_minimal (catch-all, responds to every request)
//   GET    /stats                -> auth_checker (express router used as 1st handler of a sync chain; returns not_handled to continue)
//   GET    /admin                -> auth_checker
//   GET    /                     -> lambda in create_request_handler (2nd handler of the chain)
//   GET    /json                 -> lambda in create_request_handler
//   GET    /metrics              -> metrics_handler (growable_size_chain_t builder.add; if-chain inside)
//   (legacy_handler endpoints again, as the 2nd element of the growable chain)

#include <restinio/core.hpp>
#include <restinio/sync_chain/fixed_size.hpp>
#include <restinio/sync_chain/growable_size.hpp>

using express_router_t = restinio::router::express_router_t<>;

// ---- 1. Plain handler: hand-written dispatch ---------------------------------------------------------
restinio::request_handling_status_t legacy_handler( const restinio::request_handle_t & req )
{
	const auto method = req->header().method();
	const auto path = req->header().path();

	if( restinio::http_method_get() == method && req->header().request_target() == "/" )
	{
		return req->create_response().set_body( "home" ).done();
	}
	if( restinio::http_method_get() == method && path == "/status" )
	{
		return req->create_response().set_body( "up" ).done();
	}
	if( method == restinio::http_method_post() && path == "/api/v1/echo" )
	{
		return req->create_response().set_body( req->body() ).done();
	}
	return restinio::request_rejected();
}

void run_minimal()
{
	// Catch-all inline lambda: every request, every method.
	restinio::run(
		restinio::on_this_thread<>()
			.port( 8081 )
			.address( "localhost" )
			.request_handler( []( auto req ) {
				return req->create_response().set_body( "Hello, World!" ).done();
			} ) );
}

void run_legacy()
{
	restinio::run(
		restinio::on_thread_pool( std::thread::hardware_concurrency() )
			.port( 8082 )
			.address( "localhost" )
			.request_handler( legacy_handler ) );
}

// ---- 2. Fixed-size sync chain of handlers (middleware-like); each element may itself be a router --------
auto create_auth_handler()
{
	auto auth_checker = []( const auto & req, const auto & ) {
		if( req->header().has_field( restinio::http_field::authorization ) )
		{
			return restinio::request_not_handled();      // pass to the next handler in the chain
		}
		return req->create_response( restinio::status_unauthorized() ).connection_close().done();
	};

	auto router = std::make_shared< express_router_t >();
	router->http_get( "/stats", auth_checker );
	router->http_get( "/admin", auth_checker );

	return [ handler = std::move( router ) ]( const auto & req ) { return ( *handler )( req ); };
}

auto create_request_handler()
{
	auto router = std::make_shared< express_router_t >();
	router->http_get( "/", []( const auto & req, const auto & ) {
		return req->create_response().set_body( "root" ).done();
	} );
	router->http_get( "/json", []( const auto & req, const auto & ) {
		return req->create_response().set_body( R"({"a":1})" ).done();
	} );
	return [ handler = std::move( router ) ]( const auto & req ) { return ( *handler )( req ); };
}

void run_fixed_chain()
{
	using traits_t = restinio::traits_t<
		restinio::asio_timer_manager_t,
		restinio::single_threaded_ostream_logger_t,
		restinio::sync_chain::fixed_size_chain_t< 2 > >;

	restinio::run(
		restinio::on_this_thread< traits_t >()
			.port( 8083 )
			.address( "localhost" )
			.request_handler( create_auth_handler(), create_request_handler() ) );
}

// ---- 3. Growable chain + http_server_t constructed directly ------------------------------------------
restinio::request_handling_status_t metrics_handler( const restinio::request_handle_t & req )
{
	if( restinio::http_method_get() == req->header().method() && req->header().path() == "/metrics" )
	{
		return req->create_response().set_body( "# metrics" ).done();
	}
	return restinio::request_not_handled();
}

void run_growable_chain()
{
	// Traits as a struct deriving from default_traits_t — the handler TYPE is named here, the instance elsewhere.
	struct traits_t : public restinio::default_traits_t
	{
		using request_handler_t = restinio::sync_chain::growable_size_chain_t<>;
	};

	restinio::sync_chain::growable_size_chain_t<>::builder_t builder;
	builder.add( metrics_handler );
	builder.add( legacy_handler );

	restinio::http_server_t< traits_t > server{
		restinio::own_io_context(),
		restinio::server_settings_t< traits_t >{}
			.port( 8084 )
			.address( "localhost" )
			.request_handler( builder.release() ) };

	restinio::run( restinio::on_thread_pool( 4, restinio::use_break_signal_handling(), server ) );
}

int main()
{
	run_legacy();
	return 0;
}
