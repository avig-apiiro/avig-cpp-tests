// Qt HTTP Server, Qt 6.8+ API (Qt 6.12.1).
// Declares a "controller" class. QHttpServer has NO controller base class / macro; a controller is just a QObject whose
// member functions are passed to QHttpServer::route() as member-function pointers (see api_controller.cpp).
//
// Expected endpoints (registered in api_controller.cpp, prefix passed in from main.cpp = "/api/v1/users"):
//   GET    /api/v1/users              -> UsersController::list
//   GET    /api/v1/users/<int>        -> UsersController::get
//   POST   /api/v1/users              -> UsersController::create
//   PUT    /api/v1/users/<int>        -> UsersController::update
//   DELETE /api/v1/users/<int>        -> UsersController::remove
//   PATCH  /api/v1/users/<int>/avatar -> lambda -> UsersController::setAvatar

#pragma once

#include <QtCore/QObject>
#include <QtHttpServer/QHttpServer>
#include <QtHttpServer/QHttpServerRequest>
#include <QtHttpServer/QHttpServerResponse>

class UsersController : public QObject
{
    Q_OBJECT

public:
    explicit UsersController(QObject *parent = nullptr);

    void registerRoutes(QHttpServer &server, const QString &prefix);

    QHttpServerResponse list(const QHttpServerRequest &request);
    QHttpServerResponse get(qint64 id);
    QHttpServerResponse create(const QHttpServerRequest &request);
    QHttpServerResponse update(qint64 id, const QHttpServerRequest &request);
    void remove(qint64 id, QHttpServerResponder &responder);
    QHttpServerResponse setAvatar(qint64 id, const QByteArray &image);
};
