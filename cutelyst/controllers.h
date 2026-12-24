/*
 * Cutelyst 5.2.0 (also valid for Cutelyst 4.x) - controller declarations.
 *
 * Cutelyst dispatch is HTTP-method agnostic: a plain action answers ANY method.
 * Only :ActionClass(REST) splits by method (dispatches to <name>_<METHOD>).
 * "{arg}" = one positional path segment (from :Args(N) / :AutoArgs / :CaptureArgs(N));
 * "..."  = any number of trailing segments (no :Args, or :Args without a number, or a QStringList param).
 *
 * Expected endpoints:
 *   --- Root (C_NAMESPACE("") -> namespace "")
 *   ANY  /                                    -> Root::index
 *   ANY  /...           (catch-all, 404 page) -> Root::defaultPage
 *   ANY  /about                               -> Root::about
 *   ANY  /chat/ws        [WEBSOCKET]          -> Root::ws          (websocket only visible in the body: webSocketHandshake())
 *   (Root::Auto, Root::End : private, no route)
 *
 *   --- UserAccounts (no C_NAMESPACE -> namespace derived from class name "user/accounts")
 *   ANY  /user/accounts                       -> UserAccounts::index
 *   ANY  /user/accounts/profile/{arg}         -> UserAccounts::show
 *   ANY  /search/...                          -> UserAccounts::search   (:Global ignores the namespace)
 *   ANY  /old-users                           -> UserAccounts::legacy   (two :Path attributes = two routes)
 *   ANY  /user/accounts/members               -> UserAccounts::legacy
 *   GET  /user/accounts/item/{arg}            -> UserAccounts::item_GET     (REST; HEAD also -> item_GET)
 *   PUT  /user/accounts/item/{arg}            -> UserAccounts::item_PUT
 *   DELETE /user/accounts/item/{arg}          -> UserAccounts::item_DELETE
 *   (OPTIONS -> automatic Allow header; any other method -> 405)       (UserAccounts::item runs first for every method)
 *   ANY  /user/accounts/health                -> UserAccounts::health   (public Q_SLOTS + C_ATTR)
 *   ANY  /user/accounts/stats                 -> UserAccounts::stats    (protected: still public to the dispatcher)
 *   (UserAccounts::ping: slot without C_ATTR -> no route; ::internal :Private -> no route; ::helper in private: -> no route)
 *
 *   --- Api::V1::Books (C++ namespace Api::V1, no C_NAMESPACE -> namespace "api/v1/books")
 *   ANY  /api/v1/books                                 -> Api::V1::Books::index
 *   ANY  /api/v1/books/list                            -> Api::V1::Books::list        (Chained; empty PathPart falls back to the action name)
 *   ANY  /api/v1/books/id/{capture}/view               -> Api::V1::Books::view        (Chained, no PathPart -> action name)
 *   POST /api/v1/books/id/{capture}/edit               -> Api::V1::Books::edit_POST   (Chained + REST)
 *   PUT  /api/v1/books/id/{capture}/edit               -> Api::V1::Books::edit_PUT
 *   ANY  /api/v1/books/id/{capture}/files/...          -> Api::V1::Books::files       (Chained end point without Args = unlimited)
 *   ANY  /api/v1/books/id/{capture}/reviews/{capture}/show -> Api::V1::Books::reviewShow
 *   (Books::base, Books::object, Books::review : chain links with CaptureArgs, no route of their own)
 *
 *   --- Authors (C_NAMESPACE("/api/v1/authors") -> leading '/' stripped -> "api/v1/authors")
 *   ANY  /api/v1/authors                      -> Authors::index
 *   ANY  /api/v1/authors/feed.xml             -> Authors::feed
 *   ANY  /authorsFeed                         -> Authors::authorsFeed   (:Global = "/" + method name, case kept)
 *   ANY  /api/v1/books/by-author/{arg}        -> Authors::booksBy       (chained onto Books::base in another controller)
 *   GET  /api/v1/authors/{arg}                -> Authors::byId          (handler itself rejects non-GET via isGet())
 */
#pragma once

#include <Cutelyst/Controller>

using namespace Cutelyst;

class Root : public Controller
{
    Q_OBJECT
    C_NAMESPACE("")
public:
    explicit Root(QObject *parent = nullptr);
    ~Root() override;

    C_ATTR(index, :Path :Args(0))
    void index(Context *c);

    C_ATTR(defaultPage, :Path)
    void defaultPage(Context *c);

    C_ATTR(about, :Local :Args(0))
    void about(Context *c);

    C_ATTR(ws,
           :Path("chat/ws")
           :AutoArgs)
    void ws(Context *c);

private:
    C_ATTR(Auto, )
    bool Auto(Context *c);

    C_ATTR(End, :ActionClass("RenderView"))
    void End(Context *c) { Q_UNUSED(c); }
};

class UserAccounts : public Controller
{
    Q_OBJECT
public:
    explicit UserAccounts(QObject *parent = nullptr);

    C_ATTR(index, :Path :Args(0))
    void index(Context *c);

    C_ATTR(show, :Path('profile') :AutoArgs)
    void show(Context *c, const QString &id);

    C_ATTR(search, :Global :Args)
    void search(Context *c, const QStringList &terms);

    C_ATTR(legacy, :Path('/old-users') :Path('members') :Args(0))
    void legacy(Context *c);

    C_ATTR(item, :Path('item') :AutoArgs :ActionClass(REST))
    void item(Context *c, const QString &id);

    C_ATTR(item_GET, :Private)
    void item_GET(Context *c, const QString &id);

    C_ATTR(item_PUT, :Private)
    void item_PUT(Context *c, const QString &id);

    C_ATTR(item_DELETE, :Private)
    void item_DELETE(Context *c, const QString &id);

    C_ATTR(internal, :Local :Private)
    void internal(Context *c);

public Q_SLOTS:
    C_ATTR(health, :Local :Args(0))
    void health(Context *c);

    void ping(Context *c);

protected:
    C_ATTR(stats, :Local :Args(0))
    void stats(Context *c);

private:
    C_ATTR(helper, :Local :Args(0))
    void helper(Context *c);
};

namespace Api {
namespace V1 {

class Books : public Controller
{
    Q_OBJECT
public:
    explicit Books(QObject *parent = nullptr);

    C_ATTR(index, :Path :Args(0))
    void index(Context *c);

    C_ATTR(base, :Chained("/") :PathPart("api/v1/books") :CaptureArgs(0))
    void base(Context *c);

    C_ATTR(list, :Chained("base") :PathPart('') :Args(0))
    void list(Context *c);

    C_ATTR(object, :Chained("base") :PathPart("id") :AutoCaptureArgs)
    void object(Context *c, const QString &bookId);

    C_ATTR(view, :Chained("object") :Args(0))
    void view(Context *c);

    C_ATTR(edit, :Chained('object') :PathPart('edit') :Args(0) :ActionClass(REST))
    void edit(Context *c);

    C_ATTR(edit_POST, :Private)
    void edit_POST(Context *c);

    C_ATTR(edit_PUT, :Private)
    void edit_PUT(Context *c);

    C_ATTR(files, :Chained("object") :PathPart("files"))
    void files(Context *c, const QStringList &path);

    C_ATTR(review, :Chained("object") :PathPart("reviews") :CaptureArgs(1))
    void review(Context *c, const QString &reviewId);

    C_ATTR(reviewShow, :Chained("review") :PathPart("show") :AutoArgs)
    void reviewShow(Context *c);
};

} // namespace V1
} // namespace Api

class Authors : public Controller
{
    C_NAMESPACE("/api/v1/authors")
    Q_OBJECT
public:
    explicit Authors(QObject *parent = nullptr);

    C_ATTR(index, :Path :Args(0))
    void index(Context *c);

    C_ATTR(feed, :Path("feed.xml") :Args(0))
    void feed(Context *c);

    C_ATTR(authorsFeed, :Global :Args(0))
    void authorsFeed(Context *c);

    C_ATTR(booksBy, :Chained("/api/v1/books/base") :PathPart("by-author") :AutoArgs)
    void booksBy(Context *c, const QString &author);

    C_ATTR(byId, :Path :AutoArgs)
    void byId(Context *c, const QString &authorId);
};
