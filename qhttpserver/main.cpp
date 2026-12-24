// Qt HTTP Server, Qt 6.8+ API (checked against Qt 6.12.1 headers / docs, qt/qthttpserver tag v6.12.1).
// Build: find_package(Qt6 REQUIRED COMPONENTS HttpServer) + target_link_libraries(app PRIVATE Qt6::HttpServer)
//
// Expected endpoints (ANY = QHttpServerRequest::Method::AnyKnown = GET|PUT|DELETE|POST|HEAD|OPTIONS|PATCH|CONNECT|TRACE):
//   ANY     /                              -> lambda (inline)
//   GET     /health                        -> healthCheck (free function pointer)
//   POST    /echo                          -> lambda with (QHttpServerRequest, QHttpServerResponder&&)
//   GET|HEAD /ping                         -> lambda (Methods flag combination)
//   ANY     /query/<int>                   -> lambda; "/query/" has NO <arg> but the handler has a qint32 param,
//                                             so the router APPENDS "(regex)" -> effective path /query/{id}
//   GET     /query/<int>/log/<float>       -> lambda; explicit <arg> + one appended arg (trailing "/")
//   GET     /showpage/<int>                -> lambda with context object `&server`
//   GET     /items/<uuid>                  -> lambda, custom converter for QUuid (router()->addConverter)
//   DELETE  /admin/cache                   -> AdminRule (custom QHttpServerRouterRule subclass via route<AdminRule>)
//   GET     /raw/<string>/<uint>           -> router()->addRule<ViewHandler>(make_unique<QHttpServerRouterRule>(...))
//   GET     /assets/<rest-of-path>         -> STATIC FILES: QUrl trailing arg + QHttpServerResponse::fromFile (no static-mount API)
//   POST    /upload                        -> streaming handler (std::shared_ptr<QHttpServerRequestBodyStream>), Qt 6.11+
//   (users controller, see api_controller.cpp, prefix "/api/v1/users"):
//   GET     /api/v1/users                  -> UsersController::list        (member function pointer)
//   GET     /api/v1/users/<int>            -> UsersController::get
//   POST    /api/v1/users                  -> UsersController::create
//   PUT     /api/v1/users/<int>            -> UsersController::update
//   DELETE  /api/v1/users/<int>            -> UsersController::remove
//   PATCH   /api/v1/users/<int>/avatar     -> lambda calling controller (captured `this`)
//   WEBSOCKET /ws/chat                     -> addWebSocketUpgradeVerifier lambda (path compared by hand) + newWebSocketConnection
//   (not endpoints) setMissingHandler -> 404 fallback; addAfterRequestHandler -> response post-processing

#include <QtCore/QCoreApplication>
#include <QtCore/QFile>
#include <QtCore/QJsonObject>
#include <QtCore/QUuid>
#include <QtHttpServer/QHttpServer>
#include <QtHttpServer/QHttpServerRequest>
#include <QtHttpServer/QHttpServerResponder>
#include <QtHttpServer/QHttpServerResponse>
#include <QtHttpServer/QHttpServerRouter>
#include <QtHttpServer/QHttpServerRouterRule>
#include <QtHttpServer/QHttpServerWebSocketUpgradeResponse>
#include <QtHttpServer/QHttpServerRequestBodyStream>
#include <QtNetwork/QTcpServer>
#include <QtWebSockets/QWebSocket>

#include "api_controller.h"

using namespace Qt::StringLiterals;

static QHttpServerResponse healthCheck()
{
    return QHttpServerResponse(QJsonObject{{"status", "ok"}});
}

class AdminRule : public QHttpServerRouterRule
{
public:
    using QHttpServerRouterRule::QHttpServerRouterRule;

protected:
    bool matches(const QHttpServerRequest &request, QRegularExpressionMatch *match) const override
    {
        if (request.value("x-admin-token") != "secret") {
            return false;
        }
        return QHttpServerRouterRule::matches(request, match);
    }
};

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    QHttpServer server;

    // 1. route(pathPattern, handler) -> method defaults to AnyKnown
    server.route("/", []() {
        return "Hello world";
    });

    // 2. route(pathPattern, method, handler) with a free function pointer
    server.route("/health", QHttpServerRequest::Method::Get, &healthCheck);

    // 3. responder-style handler: must return void, writes the response itself
    server.route("/echo", QHttpServerRequest::Method::Post,
                 [](const QHttpServerRequest &request, QHttpServerResponder &&responder) {
                     responder.write(request.body(), "text/plain"_ba);
                 });

    // 4. Methods is a QFlags: several methods in one rule
    server.route("/ping", QHttpServerRequest::Method::Get | QHttpServerRequest::Method::Head,
                 []() { return QHttpServerResponse(QHttpServerResponder::StatusCode::NoContent); });

    // 5. trailing "/" + typed parameter: argument regex is appended -> /query/<int>
    server.route("/query/", [](qint32 id, const QHttpServerRequest &request) {
        return u"%1 query %2"_s.arg(request.url().host()).arg(id);
    });

    // 6. explicit <arg> placeholder, plus one appended because of the trailing "/" -> /query/<int>/log/<float>
    server.route("/query/<arg>/log/", QHttpServerRequest::Method::Get,
                 [](qint32 id, float threshold) {
                     return u"%1 above %2"_s.arg(id).arg(threshold);
                 });

    // 7. route(pathPattern, method, context, slot): context object controls the rule lifetime
    server.route("/showpage/<arg>", QHttpServerRequest::Method::Get, &server, [](int page) {
        return u"page %1"_s.arg(page);
    });

    // 8. custom converter: changes the regex used for <arg> of that C++ type
    server.router()->addConverter<QUuid>(u"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    server.route("/items/<arg>", QHttpServerRequest::Method::Get, [](const QUuid &id) {
        return id.toString(QUuid::WithoutBraces);
    });

    // 9. custom rule class through the Rule template argument
    AdminRule *adminRule = server.route<AdminRule>("/admin/cache", QHttpServerRequest::Method::Delete,
                                                   []() { return QHttpServerResponse(QHttpServerResponder::StatusCode::Accepted); });
    Q_UNUSED(adminRule);

    // 10. low-level: build the rule yourself and add it to the router.
    //     ViewHandler (template arg) only supplies the parameter types used to turn each <arg> into a regex.
    auto rawView = [](const QString &name, quint32 count) {
        Q_UNUSED(name);
        Q_UNUSED(count);
    };
    server.router()->addRule<decltype(rawView)>(std::make_unique<QHttpServerRouterRule>(
            "/raw/<arg>/<arg>", QHttpServerRequest::Method::Get, &server,
            [rawView](const QRegularExpressionMatch &match, const QHttpServerRequest &,
                      QHttpServerResponder &responder) {
                QHttpServerRouterRule::bindCaptured(rawView, match)();
                responder.write(QHttpServerResponder::StatusCode::Ok);
            }));

    // 11. STATIC FILES: there is no mount/serveDirectory API; a trailing QUrl arg captures the rest of the path (".*")
    server.route("/assets/<arg>", QHttpServerRequest::Method::Get, [](const QUrl &url) {
        return QHttpServerResponse::fromFile(u":/assets/"_s + url.path());
    });

    // 12. streaming request body (Qt 6.11+): body stream is the second-to-last argument
    server.route("/upload", QHttpServerRequest::Method::Post,
                 [](const QHttpServerRequest &, const std::shared_ptr<QHttpServerRequestBodyStream> &body,
                    QHttpServerResponder &&responder) {
                     auto responderPtr = std::make_shared<QHttpServerResponder>(std::move(responder));
                     QObject::connect(body.get(), &QHttpServerRequestBodyStream::finished, [responderPtr]() {
                         responderPtr->write(QHttpServerResponder::StatusCode::Ok);
                     });
                 });

    // 13. class-based controller registering its own routes (other translation unit)
    UsersController users;
    users.registerRoutes(server, u"/api/v1/users"_s);

    // 14. fallback for unmatched requests (default: 404)
    server.setMissingHandler(&server, [](const QHttpServerRequest &request, QHttpServerResponder &responder) {
        Q_UNUSED(request);
        responder.write(QHttpServerResponder::StatusCode::NotFound);
    });

    // 15. after-request hook (only for handlers that return QHttpServerResponse / QFuture<QHttpServerResponse>)
    server.addAfterRequestHandler(&server, [](const QHttpServerRequest &, QHttpServerResponse &resp) {
        auto h = resp.headers();
        h.append(QHttpHeaders::WellKnownHeader::Server, "Qt HTTP Server");
        resp.setHeaders(std::move(h));
    });

    // 16. WEBSOCKET: no route table entry; the path is compared by hand inside the verifier
    server.addWebSocketUpgradeVerifier(&server, [](const QHttpServerRequest &request) {
        if (request.url().path() == u"/ws/chat"_s) {
            return QHttpServerWebSocketUpgradeResponse::accept();
        }
        return QHttpServerWebSocketUpgradeResponse::passToNext();
    });
    QObject::connect(&server, &QHttpServer::newWebSocketConnection, &server, [&server]() {
        std::unique_ptr<QWebSocket> socket = server.nextPendingWebSocketConnection();
        QWebSocket *ws = socket.release();
        QObject::connect(ws, &QWebSocket::textMessageReceived, ws, [ws](const QString &msg) {
            ws->sendTextMessage(msg);
        });
    });

    auto tcpServer = std::make_unique<QTcpServer>();
    if (!tcpServer->listen(QHostAddress::Any, 8080) || !server.bind(tcpServer.get())) {
        return -1;
    }
    tcpServer.release();
    return app.exec();
}
