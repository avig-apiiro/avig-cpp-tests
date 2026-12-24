// TreeFrog Framework v2.12.1 - controllers/chatendpoint.cpp
//
// Expected endpoints:
//   WS GET /chat     -> ChatEndpoint    (onOpen, onTextReceived, onBinaryReceived, onClose)
//   WS GET /monitor  -> MonitorEndpoint (onTextReceived)
// Not endpoints: subscribe/publish/sendText topic strings ("chatroom") are pub/sub topics, not URLs.
#include "chatendpoint.h"

static const QString TOPIC_NAME = QStringLiteral("chatroom");


ChatEndpoint::ChatEndpoint() :
    ApplicationEndpoint()
{ }


ChatEndpoint::ChatEndpoint(const ChatEndpoint &) :
    ApplicationEndpoint()
{ }


bool ChatEndpoint::onOpen(const TSession &)
{
    subscribe(TOPIC_NAME);
    publish(TOPIC_NAME, QStringLiteral(" [ New person joined ]\n"));
    return true;
}


void ChatEndpoint::onClose(int)
{
    unsubscribe(TOPIC_NAME);
    publish(TOPIC_NAME, QStringLiteral(" [ A person left ]\n"));
}


void ChatEndpoint::onTextReceived(const QString &text)
{
    publish(TOPIC_NAME, text);
}


void ChatEndpoint::onBinaryReceived(const QByteArray &)
{ }


void MonitorEndpoint::onTextReceived(const QString &text)
{
    sendText(QStringLiteral("echo: ") + text);
}


// Don't remove below this line
T_DEFINE_CONTROLLER(ChatEndpoint)
T_DEFINE_CONTROLLER(MonitorEndpoint)
