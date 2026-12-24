// Restbed 5.0.0 (Corvusoft/restbed, Feb 2026). Also compiles against 4.8 except the LEGACY_RESTBED_4 block,
// which uses the header-filter overload that 5.0.0 removed.
//
// Settings::set_root("/api/v1") is applied to EVERY published resource (in this file and in user_resources.cpp).
// Path parameters "{name: regex}" are normalized here to "{name}".
//
// Expected endpoints (METHOD path -> handler):
//   GET     /api/v1/                         -> lambda (index, resource path "/")
//   GET     /api/v1/health                   -> lambda (inline)
//   GET     /api/v1/items                    -> list_items
//   GET     /api/v1/catalog/items            -> list_items              (second path from set_paths)
//   POST    /api/v1/items                    -> create_item
//   POST    /api/v1/catalog/items            -> create_item             (second path from set_paths)
//   GET     /api/v1/items/{id}               -> get_item                (id regex [0-9]+)
//   PUT     /api/v1/items/{id}               -> ItemController::update  (std::bind member function)
//   DELETE  /api/v1/items/{id}               -> ItemController::remove  (std::bind member function)
//   PATCH   /api/v1/items/{id}               -> patch_item              (method from a constant kPatch)
//   GET     /api/v1/orders/{order_id}/lines/{line} -> get_order_line
//   PURGE   /api/v1/cache                    -> purge_cache             (custom HTTP method)
//   GET     /api/v1/ping                     -> lambda returned by make_ping_handler (handler held in a variable)
//   GET     /api/v1/legacy/.*                -> legacy_catch_all        (REGEX literal segment: matches any one segment)
//   GET     /api/v1/static/{filename}        -> serve_static            (STATIC FILES, hand-written; filename regex)
//   GET     /api/v1/ws/chat                  -> chat_upgrade_handler    (WEBSOCKET: GET handler calls session->upgrade)
//   POST    /api/v1/uploads                  -> upload_json / upload_form (LEGACY_RESTBED_4 only: header filters)
//   + every endpoint in user_resources.cpp (registered via register_user_routes(service))
//
// NOT endpoints:
//   draft resource "/drafts" is configured but never published.
//   set_not_found_handler / set_method_not_allowed_handler are service-wide fallbacks, not routes.

#include <memory>
#include <string>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <restbed>

#include "user_resources.hpp"

using namespace std;
using namespace restbed;

static const string kPatch = "PATCH";

void list_items( const shared_ptr< Session > session )
{
    session->close( OK, "[]", { { "Content-Type", "application/json" }, { "Content-Length", "2" } } );
}

void create_item( const shared_ptr< Session > session )
{
    const auto request = session->get_request( );
    const size_t length = request->get_header( "Content-Length", 0 );

    session->fetch( length, [ ]( const shared_ptr< Session > session, const Bytes& )
    {
        session->close( CREATED );
    } );
}

void get_item( const shared_ptr< Session > session )
{
    const auto id = session->get_request( )->get_path_parameter( "id" );
    session->close( OK, "{\"id\":" + id + "}" );
}

void patch_item( const shared_ptr< Session > session )
{
    session->close( NO_CONTENT );
}

void get_order_line( const shared_ptr< Session > session )
{
    const auto request = session->get_request( );
    session->close( OK, request->get_path_parameter( "order_id" ) + ":" + request->get_path_parameter( "line" ) );
}

void purge_cache( const shared_ptr< Session > session )
{
    session->close( ACCEPTED );
}

void legacy_catch_all( const shared_ptr< Session > session )
{
    session->close( MOVED_PERMANENTLY, { { "Location", "/api/v1/items" } } );
}

void serve_static( const shared_ptr< Session > session )
{
    const string filename = session->get_request( )->get_path_parameter( "filename" );
    ifstream stream( "./public/" + filename, ifstream::in );

    if ( not stream.is_open( ) )
    {
        session->close( NOT_FOUND );
        return;
    }

    const string body( ( istreambuf_iterator< char >( stream ) ), istreambuf_iterator< char >( ) );
    session->close( OK, body, { { "Content-Length", ::to_string( body.length( ) ) } } );
}

void chat_upgrade_handler( const shared_ptr< Session > session )
{
    const auto request = session->get_request( );

    if ( request->get_header( "upgrade" ) not_eq "websocket" )
    {
        session->close( BAD_REQUEST );
        return;
    }

    const multimap< string, string > headers { { "Upgrade", "websocket" }, { "Connection", "Upgrade" } };

    session->upgrade( SWITCHING_PROTOCOLS, headers, [ ]( const shared_ptr< WebSocket > socket )
    {
        socket->set_message_handler( [ ]( const shared_ptr< WebSocket > source, const shared_ptr< WebSocketMessage > message )
        {
            source->send( message );
        } );
    } );
}

function< void ( const shared_ptr< Session > ) > make_ping_handler( const string& reply )
{
    return [ reply ]( const shared_ptr< Session > session )
    {
        session->close( OK, reply );
    };
}

void not_found_handler( const shared_ptr< Session > session )
{
    session->close( NOT_FOUND, "nothing here" );
}

class ItemController
{
    public:
        void update( const shared_ptr< Session > session )
        {
            session->close( OK );
        }

        void remove( const shared_ptr< Session > session )
        {
            session->close( NO_CONTENT );
        }
};

#ifdef LEGACY_RESTBED_4
void upload_json( const shared_ptr< Session > session )
{
    session->close( CREATED, "json" );
}

void upload_form( const shared_ptr< Session > session )
{
    session->close( CREATED, "form" );
}
#endif

int main( const int, const char** )
{
    ItemController controller;

    auto index = make_shared< Resource >( );
    index->set_path( "/" );
    index->set_method_handler( "GET", [ ]( const shared_ptr< Session > session )
    {
        session->close( OK, "index" );
    } );

    auto health = make_shared< Resource >( );
    health->set_path( "/health" );
    health->set_method_handler( "GET", [ ]( const shared_ptr< Session > session )
    {
        session->close( OK, "ok" );
    } );

    auto items = make_shared< Resource >( );
    items->set_paths( { "/items", "/catalog/items" } );
    items->set_method_handler( "GET", list_items );
    items->set_method_handler( "POST", &create_item );

    auto item = make_shared< Resource >( );
    item->set_path( "/items/{id: [0-9]+}" );
    item->set_method_handler( "GET", get_item );
    item->set_method_handler( "PUT", bind( &ItemController::update, &controller, placeholders::_1 ) );
    item->set_method_handler( "DELETE", std::bind( &ItemController::remove, &controller, std::placeholders::_1 ) );
    item->set_method_handler( kPatch, patch_item );

    auto order_line = make_shared< Resource >( );
    order_line->set_path( "/orders/{order_id: [a-f0-9\\-]+}/lines/{line: .*}" );
    order_line->set_method_handler( "GET", get_order_line );

    auto cache = make_shared< Resource >( );
    cache->set_path( "/cache" );
    cache->set_method_handler( "PURGE", purge_cache );

    auto ping = make_shared< Resource >( );
    ping->set_path( "/ping" );
    const auto ping_handler = make_ping_handler( "pong" );
    ping->set_method_handler( "GET", ping_handler );

    auto legacy = make_shared< Resource >( );
    legacy->set_path( "/legacy/.*" );
    legacy->set_method_handler( "GET", legacy_catch_all );

    auto assets = make_shared< Resource >( );
    assets->set_path( "/static/{filename: [a-z0-9_\\-]+\\.(html|css|js)}" );
    assets->set_method_handler( "GET", serve_static );

    auto chat = make_shared< Resource >( );
    chat->set_path( "/ws/chat" );
    chat->set_method_handler( "GET", chat_upgrade_handler );

    auto draft = make_shared< Resource >( );
    draft->set_path( "/drafts" );
    draft->set_method_handler( "GET", list_items );

#ifdef LEGACY_RESTBED_4
    auto uploads = make_shared< Resource >( );
    uploads->set_path( "/uploads" );
    uploads->set_method_handler( "POST", { { "Content-Type", "application/json" } }, upload_json );
    uploads->set_method_handler( "POST", { { "Content-Type", "multipart/form-data.*" } }, upload_form );
#endif

    auto settings = make_shared< Settings >( );
    settings->set_port( 1984 );
    settings->set_root( "/api/v1" );
    settings->set_case_insensitive_uris( true );
    settings->set_default_header( "Connection", "close" );

    Service service;
    service.publish( index );
    service.publish( health );
    service.publish( items );
    service.publish( item );
    service.publish( order_line );
    service.publish( cache );
    service.publish( ping );
    service.publish( legacy );
    service.publish( assets );
    service.publish( chat );
#ifdef LEGACY_RESTBED_4
    service.publish( uploads );
#endif

    demo::register_user_routes( service );

    service.set_not_found_handler( not_found_handler );
    service.start( settings );

    return EXIT_SUCCESS;
}
