// TreeFrog Framework v2.12.1 - controllers/chatendpoint.h
//
// WebSocket endpoints. The URL is NOT configured anywhere: on an HTTP request with "Upgrade: websocket"
// the server takes the FIRST path segment, lowercases it, appends "endpoint" and looks that key up among
// T_DEFINE_CONTROLLER registrations (TAbstractWebSocket::searchEndpoint). routes.cfg is not consulted.
//
// Expected endpoints:
//   WS GET /chat     (also /chat/<anything>; only the first segment counts) -> ChatEndpoint
//                    handlers: onOpen / onTextReceived / onBinaryReceived / onClose
//   WS GET /monitor  (also /monitor/<anything>)                             -> MonitorEndpoint
//   (ApplicationEndpoint: disabled name "application" -> never reachable)
#pragma once
#include "applicationendpoint.h"
#include <TWebSocketEndpoint>


class T_CONTROLLER_EXPORT ChatEndpoint : public ApplicationEndpoint {
    Q_OBJECT
public:
    ChatEndpoint();
    ChatEndpoint(const ChatEndpoint &other);

protected:
    bool onOpen(const TSession &httpSession) override;
    void onClose(int closeCode) override;
    void onTextReceived(const QString &text) override;
    void onBinaryReceived(const QByteArray &binary) override;
    int keepAliveInterval() const override { return 300; }
};


class T_CONTROLLER_EXPORT MonitorEndpoint : public TWebSocketEndpoint {
    Q_OBJECT
public:
    MonitorEndpoint() : TWebSocketEndpoint() { }

protected:
    void onTextReceived(const QString &text) override;
};
