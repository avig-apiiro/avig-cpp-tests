/*
 * Cutelyst 5.2.0 - out-of-line action bodies for controllers.h.
 *
 * No route is defined in this file: the routes come only from the C_ATTR(...) lines in controllers.h.
 * Expected endpoints (repeated from controllers.h; METHOD path -> handler):
 *   ANY  /                                      -> Root::index
 *   ANY  /...                                   -> Root::defaultPage
 *   ANY  /about                                 -> Root::about
 *   ANY  /chat/ws  [WEBSOCKET]                  -> Root::ws
 *   ANY  /user/accounts                         -> UserAccounts::index
 *   ANY  /user/accounts/profile/{arg}           -> UserAccounts::show
 *   ANY  /search/...                            -> UserAccounts::search
 *   ANY  /old-users , ANY /user/accounts/members -> UserAccounts::legacy
 *   GET|HEAD /user/accounts/item/{arg}          -> UserAccounts::item_GET
 *   PUT  /user/accounts/item/{arg}              -> UserAccounts::item_PUT
 *   DELETE /user/accounts/item/{arg}            -> UserAccounts::item_DELETE
 *   ANY  /user/accounts/health                  -> UserAccounts::health
 *   ANY  /user/accounts/stats                   -> UserAccounts::stats
 *   ANY  /api/v1/books                          -> Api::V1::Books::index
 *   ANY  /api/v1/books/list                     -> Api::V1::Books::list
 *   ANY  /api/v1/books/id/{capture}/view        -> Api::V1::Books::view
 *   POST /api/v1/books/id/{capture}/edit        -> Api::V1::Books::edit_POST
 *   PUT  /api/v1/books/id/{capture}/edit        -> Api::V1::Books::edit_PUT
 *   ANY  /api/v1/books/id/{capture}/files/...   -> Api::V1::Books::files
 *   ANY  /api/v1/books/id/{capture}/reviews/{capture}/show -> Api::V1::Books::reviewShow
 *   ANY  /api/v1/authors                        -> Authors::index
 *   ANY  /api/v1/authors/feed.xml               -> Authors::feed
 *   ANY  /authorsFeed                           -> Authors::authorsFeed
 *   ANY  /api/v1/books/by-author/{arg}          -> Authors::booksBy
 *   GET  /api/v1/authors/{arg}                  -> Authors::byId (method check inside the body)
 */
#include "controllers.h"

#include <Cutelyst/Context>
#include <Cutelyst/Request>
#include <Cutelyst/Response>

#include <QJsonArray>
#include <QJsonObject>

using namespace Qt::StringLiterals;

Root::Root(QObject *parent)
    : Controller(parent)
{
}

Root::~Root() = default;

void Root::index(Context *c)
{
    c->response()->setBody(u"Welcome"_s);
}

void Root::defaultPage(Context *c)
{
    c->response()->setStatus(Response::NotFound);
    c->response()->setBody(u"Page not found"_s);
}

void Root::about(Context *c)
{
    c->setStash(u"template"_s, u"about.html"_s);
}

void Root::ws(Context *c)
{
    Response *response = c->response();
    if (!response->webSocketHandshake()) {
        response->webSocketClose(Response::CloseCodeProtocolError, u"expected websocket"_s);
        return;
    }
    Request *req = c->request();
    connect(req, &Request::webSocketTextMessage, c, [response](const QString &msg) {
        response->webSocketTextMessage(msg);
    });
}

bool Root::Auto(Context *c)
{
    return c->request()->header("X-Blocked").isEmpty();
}

UserAccounts::UserAccounts(QObject *parent)
    : Controller(parent)
{
}

void UserAccounts::index(Context *c)
{
    c->response()->setJsonObjectBody({{u"users"_s, QJsonArray{}}});
}

void UserAccounts::show(Context *c, const QString &id)
{
    c->response()->setJsonObjectBody({{u"id"_s, id}});
}

void UserAccounts::search(Context *c, const QStringList &terms)
{
    c->response()->setBody(terms.join(u' '));
}

void UserAccounts::legacy(Context *c)
{
    c->response()->redirect(c->uriForAction(u"/user/accounts/index"_s));
}

void UserAccounts::item(Context *c, const QString &id)
{
    c->setStash(u"user_id"_s, id);
}

void UserAccounts::item_GET(Context *c, const QString &id)
{
    c->response()->setJsonObjectBody({{u"id"_s, id}});
}

void UserAccounts::item_PUT(Context *c, const QString &id)
{
    Q_UNUSED(id)
    c->response()->setStatus(Response::NoContent);
}

void UserAccounts::item_DELETE(Context *c, const QString &id)
{
    Q_UNUSED(id)
    c->response()->setStatus(Response::NoContent);
}

void UserAccounts::internal(Context *c)
{
    c->setStash(u"internal"_s, true);
}

void UserAccounts::health(Context *c)
{
    c->response()->setBody(u"ok"_s);
}

void UserAccounts::ping(Context *c)
{
    c->response()->setBody(u"pong"_s);
}

void UserAccounts::stats(Context *c)
{
    c->forward(u"/user/accounts/helper");
}

void UserAccounts::helper(Context *c)
{
    c->response()->setBody(u"stats"_s);
}

namespace Api::V1 {

Books::Books(QObject *parent)
    : Controller(parent)
{
}

void Books::index(Context *c)
{
    c->response()->setJsonArrayBody({});
}

void Books::base(Context *c)
{
    c->setStash(u"db"_s, u"books"_s);
}

void Books::list(Context *c)
{
    c->response()->setJsonArrayBody({});
}

void Books::object(Context *c, const QString &bookId)
{
    c->setStash(u"book_id"_s, bookId);
}

void Books::view(Context *c)
{
    c->response()->setJsonObjectBody({{u"id"_s, c->stash(u"book_id"_s).toString()}});
}

void Books::edit(Context *c)
{
    Q_UNUSED(c)
}

void Books::edit_POST(Context *c)
{
    c->response()->setStatus(Response::Created);
}

void Books::edit_PUT(Context *c)
{
    c->response()->setStatus(Response::NoContent);
}

void Books::files(Context *c, const QStringList &path)
{
    c->response()->setBody(path.join(u'/'));
}

void Books::review(Context *c, const QString &reviewId)
{
    c->setStash(u"review_id"_s, reviewId);
}

void Books::reviewShow(Context *c)
{
    c->response()->setJsonObjectBody({{u"review"_s, c->stash(u"review_id"_s).toString()}});
}

} // namespace Api::V1

Authors::Authors(QObject *parent)
    : Controller(parent)
{
}

void Authors::index(Context *c)
{
    c->response()->setJsonArrayBody({});
}

void Authors::feed(Context *c)
{
    c->response()->setContentType("application/rss+xml"_ba);
}

void Authors::authorsFeed(Context *c)
{
    c->detach(actionFor(u"feed"));
}

void Authors::booksBy(Context *c, const QString &author)
{
    c->response()->setJsonObjectBody({{u"author"_s, author}});
}

void Authors::byId(Context *c, const QString &authorId)
{
    if (!c->request()->isGet()) {
        c->response()->setStatus(Response::MethodNotAllowed);
        return;
    }
    c->response()->setJsonObjectBody({{u"id"_s, authorId}});
}
