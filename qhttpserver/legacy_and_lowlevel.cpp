// Two less common shapes:
//   Part A: Qt 6.4 - 6.7 QHttpServer API (Technical Preview era). route() was variadic: route(path, [methods,] handler),
//           returned bool, had no context-object overloads; afterRequest() instead of addAfterRequestHandler();
//           setMissingHandler(std::function<void(const QHttpServerRequest&, QHttpServerResponder&&)>).
//           (checked against qt/qthttpserver branch 6.7, qhttpserver.h)
//   Part B: Qt 6.8+ QAbstractHttpServer subclass with a hand-written handleRequest(): NO routing table, the paths are
//           plain string comparisons on request.url().path() and methods are compared against request.method().
//
// Expected endpoints:
//   Part A (Qt 6.4-6.7):
//     ANY    /legacy                 -> lambda
//     GET    /legacy/user/<int>      -> lambda (explicit <arg>)
//     POST   /legacy/items           -> LegacyApi::createItem via lambda capturing api
//     GET    /legacy/files/<path>    -> STATIC FILES via QUrl catch-all + QHttpServerResponse::fromFile
//     (afterRequest hook, missing handler: not endpoints)
//   Part B (hand-written dispatch, no router):
//     GET    /status                 -> TinyServer::handleRequest branch
//     POST   /reload                 -> TinyServer::handleRequest branch
//     ANY    /v2/<anything>          -> TinyServer::handleRequest, delegates to a standalone QHttpServerRouter
//     GET    /v2/version             -> v2Router rule (lambda)

#include <QtCore/QtGlobal>
#include <QtHttpServer/QAbstractHttpServer>
#include <QtHttpServer/QHttpServer>
#include <QtHttpServer/QHttpServerRequest>
#include <QtHttpServer/QHttpServerResponder>
#include <QtHttpServer/QHttpServerResponse>
#include <QtHttpServer/QHttpServerRouter>
#include <QtHttpServer/QHttpServerRouterRule>

#if QT_VERSION < QT_VERSION_CHECK(6, 8, 0)

class LegacyApi
{
public:
    QHttpServerResponse createItem(const QHttpServerRequest &request) const
    {
        return QHttpServerResponse(request.body(), QHttpServerResponse::StatusCode::Created);
    }
};

void registerLegacyRoutes(QHttpServer &server, const LegacyApi &api)
{
    server.route("/legacy", []() {
        return "legacy root";
    });

    server.route("/legacy/user/<arg>", QHttpServerRequest::Method::Get, [](qint64 id) {
        return QString::number(id);
    });

    server.route("/legacy/items", QHttpServerRequest::Method::Post, [&api](const QHttpServerRequest &request) {
        return api.createItem(request);
    });

    server.route("/legacy/files/", QHttpServerRequest::Method::Get, [](const QUrl &rest) {
        return QHttpServerResponse::fromFile(QStringLiteral(":/www/") + rest.path());
    });

    server.afterRequest([](QHttpServerResponse &&resp, const QHttpServerRequest &) {
        resp.addHeader("X-Legacy", "1");
        return std::move(resp);
    });

    server.setMissingHandler([](const QHttpServerRequest &, QHttpServerResponder &&responder) {
        responder.write(QHttpServerResponder::StatusCode::NotFound);
    });
}

#else

class TinyServer : public QAbstractHttpServer
{
public:
    TinyServer() : v2Router(this)
    {
        auto versionView = []() {};
        v2Router.addRule<decltype(versionView)>(std::make_unique<QHttpServerRouterRule>(
                QStringLiteral("/v2/version"), QHttpServerRequest::Method::Get, this,
                [](const QRegularExpressionMatch &, const QHttpServerRequest &, QHttpServerResponder &responder) {
                    responder.write(QByteArray("2.0"), "text/plain");
                }));
    }

protected:
    bool handleRequest(const QHttpServerRequest &request, QHttpServerResponder &responder) override
    {
        const QString path = request.url().path();
        if (path == QLatin1String("/status") && request.method() == QHttpServerRequest::Method::Get) {
            responder.write(QByteArray("up"), "text/plain");
            return true;
        }
        if (path == QLatin1String("/reload") && request.method() == QHttpServerRequest::Method::Post) {
            responder.write(QHttpServerResponder::StatusCode::Accepted);
            return true;
        }
        if (path.startsWith(QLatin1String("/v2/"))) {
            return v2Router.handleRequest(request, responder);
        }
        return false;
    }

    void missingHandler(const QHttpServerRequest &, QHttpServerResponder &responder) override
    {
        responder.write(QHttpServerResponder::StatusCode::NotFound);
    }

private:
    QHttpServerRouter v2Router;
};

#endif
