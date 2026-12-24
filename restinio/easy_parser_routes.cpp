// RESTinio v0.7.10 — "experimental type-safe" easy_parser router (restinio::router::easy_parser_router_t).
// Header is NOT pulled in by restinio/core.hpp; it needs its own include.
//
// Route = path_to_params( ... ) or path_to_tuple( ... ): a sequence of string literals and value producers.
// The path for the analyzer is the concatenation of the literal pieces, with a placeholder per producer.
//
// Expected endpoints:
//   GET    /                               -> books_handler_t::on_books_list   (std::bind, path_to_params)
//   POST   /                               -> books_handler_t::on_new_book     (std::bind)
//   <all except GET,POST> /                -> lambda method_not_allowed        (none_of_methods, path_to_tuple)
//   GET    /{booknum}                      -> books_handler_t::on_book_get     (non_negative_decimal_number_p)
//   PUT    /{booknum}                      -> books_handler_t::on_book_update
//   DELETE /{booknum}                      -> books_handler_t::on_book_delete
//   GET    /author/{author}                -> books_handler_t::on_author_get   (path_fragment_p() >> unescape())
//   GET    /api/v1/users/{id}/posts/{slug} -> get_user_post (free function)
//   HEAD   /api/v1/users/{id}              -> lambda
//   GET,HEAD /api/v1/objects/{hex8}        -> lambda (any_of_methods + hexadecimal_number_p)
//   LOCK   /api/v1/locks/{name}            -> lambda (add_handler + http_method_lock())
//   *      (no match)                      -> non_matched_request_handler (404 fallback)

#include <restinio/core.hpp>
#include <restinio/router/easy_parser_router.hpp>

#include <functional>
#include <memory>
#include <string>

namespace epr = restinio::router::easy_parser_router;
using router_t = restinio::router::easy_parser_router_t;

using book_number_t = std::uint32_t;

class books_handler_t
{
public:
	// Handler arity follows the number of producers in path_to_params().
	auto on_books_list( const restinio::request_handle_t & req ) const
	{
		return req->create_response().set_body( "list" ).done();
	}

	auto on_new_book( const restinio::request_handle_t & req )
	{
		return req->create_response().done();
	}

	auto on_book_get( const restinio::request_handle_t & req, book_number_t booknum )
	{
		return req->create_response().set_body( std::to_string( booknum ) ).done();
	}

	auto on_book_update( const restinio::request_handle_t & req, book_number_t booknum )
	{
		return req->create_response().done();
	}

	auto on_book_delete( const restinio::request_handle_t & req, book_number_t booknum )
	{
		return req->create_response().done();
	}

	auto on_author_get( const restinio::request_handle_t & req, const std::string & author )
	{
		return req->create_response().set_body( author ).done();
	}
};

restinio::request_handling_status_t get_user_post( const restinio::request_handle_t & req, std::uint64_t id, const std::string & slug )
{
	return req->create_response().set_body( std::to_string( id ) + "/" + slug ).done();
}

auto server_handler()
{
	auto router = std::make_unique< router_t >();
	auto handler = std::make_shared< books_handler_t >();

	auto book_num = epr::non_negative_decimal_number_p< book_number_t >();

	auto by = [ & ]( auto method ) {
		using namespace std::placeholders;
		return std::bind( method, handler, _1, _2 );
	};
	auto by0 = [ & ]( auto method ) {
		using namespace std::placeholders;
		return std::bind( method, handler, _1 );
	};
	// path_to_tuple handlers receive (req, std::tuple<...>).
	auto method_not_allowed = []( const auto & req, const auto & ) {
		return req->create_response( restinio::status_method_not_allowed() ).connection_close().done();
	};

	router->http_get( epr::path_to_params( "/" ), by0( &books_handler_t::on_books_list ) );
	router->http_post( epr::path_to_params( "/" ), by0( &books_handler_t::on_new_book ) );
	router->add_handler(
		restinio::router::none_of_methods( restinio::http_method_get(), restinio::http_method_post() ),
		epr::path_to_tuple( "/" ),
		method_not_allowed );

	// Producer stored in a local variable, then used in several routes.
	router->http_get( epr::path_to_params( "/", book_num ), by( &books_handler_t::on_book_get ) );
	router->http_put( epr::path_to_params( "/", book_num ), by( &books_handler_t::on_book_update ) );
	router->http_delete( epr::path_to_params( "/", book_num ), by( &books_handler_t::on_book_delete ) );

	router->http_get(
		epr::path_to_params( "/author/", epr::path_fragment_p() >> epr::unescape() ),
		by( &books_handler_t::on_author_get ) );

	// Several literals and producers interleaved; free function handler.
	router->http_get(
		epr::path_to_params(
			"/api/v1/users/", epr::non_negative_decimal_number_p< std::uint64_t >(),
			"/posts/", epr::path_fragment_p() ),
		get_user_post );

	router->http_head(
		epr::path_to_params( "/api/v1/users/", epr::non_negative_decimal_number_p< std::uint64_t >() ),
		[]( const auto & req, std::uint64_t ) { return req->create_response().done(); } );

	router->add_handler(
		restinio::router::any_of_methods( restinio::http_method_get(), restinio::http_method_head() ),
		epr::path_to_params( "/api/v1/objects/", epr::hexadecimal_number_p< std::uint32_t >( epr::expected_digits( 8 ) ) ),
		[]( const auto & req, std::uint32_t ) { return req->create_response().done(); } );

	router->add_handler(
		restinio::http_method_lock(),
		epr::path_to_params( "/api/v1/locks/", epr::path_fragment_p() ),
		[]( const auto & req, const std::string & ) { return req->create_response().done(); } );

	router->non_matched_request_handler( []( auto req ) {
		return req->create_response( restinio::status_not_found() ).connection_close().done();
	} );

	return router;
}

int main()
{
	using traits_t = restinio::traits_t<
		restinio::asio_timer_manager_t,
		restinio::single_threaded_ostream_logger_t,
		router_t >;

	restinio::run(
		restinio::on_thread_pool< traits_t >( 4 )
			.port( 8080 )
			.address( "localhost" )
			.request_handler( server_handler() ) );
	return 0;
}
