// Qt HTTP Server, Qt 6.8+ API (Qt 6.12.1).
// Routes are registered by a helper that receives the server by reference and a prefix string built by the caller
// (main.cpp passes u"/api/v1/users"_s). The full path is only known by combining this file with the call site.
//
// Expected endpoints (with prefix = "/api/v1/users"):
//   GET    /api/v1/users              -> UsersController::list        (route(path, method, context, &Class::method))
//   GET    /api/v1/users/<int>        -> UsersController::get
//   POST   /api/v1/users              -> UsersController::create
//   PUT    /api/v1/users/<int>        -> UsersController::update
//   DELETE /api/v1/users/<int>        -> UsersController::remove      (responder-style member: returns void)
//   PATCH  /api/v1/users/<int>/avatar -> lambda capturing this -> UsersController::setAvatar

#include "api_controller.h"

#include <QtCore/QJsonArray>
#include <QtCore/QJsonObject>
#include <QtHttpServer/QHttpServerResponder>

UsersController::UsersController(QObject *parent) : QObject(parent) {}

void UsersController::registerRoutes(QHttpServer &server, const QString &prefix)
{
    const QString item = prefix + u"/<arg>";

    server.route(prefix, QHttpServerRequest::Method::Get, this, &UsersController::list);
    server.route(item, QHttpServerRequest::Method::Get, this, &UsersController::get);
    server.route(prefix, QHttpServerRequest::Method::Post, this, &UsersController::create);
    server.route(item, QHttpServerRequest::Method::Put, this, &UsersController::update);
    server.route(QString("%1/<arg>").arg(prefix), QHttpServerRequest::Method::Delete, this, &UsersController::remove);

    server.route(item + u"/avatar", QHttpServerRequest::Method::Patch, this,
                 [this](qint64 id, const QHttpServerRequest &request) {
                     return setAvatar(id, request.body());
                 });
}

QHttpServerResponse UsersController::list(const QHttpServerRequest &request)
{
    Q_UNUSED(request);
    return QHttpServerResponse(QJsonArray{});
}

QHttpServerResponse UsersController::get(qint64 id)
{
    return QHttpServerResponse(QJsonObject{{"id", id}});
}

QHttpServerResponse UsersController::create(const QHttpServerRequest &request)
{
    Q_UNUSED(request);
    return QHttpServerResponse(QHttpServerResponder::StatusCode::Created);
}

QHttpServerResponse UsersController::update(qint64 id, const QHttpServerRequest &request)
{
    Q_UNUSED(request);
    return QHttpServerResponse(QJsonObject{{"id", id}});
}

void UsersController::remove(qint64 id, QHttpServerResponder &responder)
{
    Q_UNUSED(id);
    responder.write(QHttpServerResponder::StatusCode::NoContent);
}

QHttpServerResponse UsersController::setAvatar(qint64 id, const QByteArray &image)
{
    Q_UNUSED(image);
    return QHttpServerResponse(QJsonObject{{"id", id}});
}
