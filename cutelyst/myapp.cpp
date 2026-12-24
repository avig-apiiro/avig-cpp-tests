/*
 * Cutelyst 5.2.0 - application class, controller registration, static files, embedded server.
 *
 * This file defines no action routes itself. It decides WHICH controllers are live: a controller class only
 * contributes routes if an instance is created with the Application as parent (or passed to
 * registerController) - normally inside Application::init().
 *
 * Expected endpoints contributed here:
 *   GET  /static/...     [STATIC]  StaticSimple plugin, include path ./root, dirs {"static"} (before dispatch)
 *   GET  /*.css|*.js|... [STATIC]  StaticSimple also serves any path that looks like a file name (setServeDirsOnly(false))
 *   GET  /assets/...     [STATIC]  server static_map "/assets=/srv/myapp/public" (myapp.ini or setStaticMap below)
 *   (all action routes: see controllers.h; Root, UserAccounts, Api::V1::Books, Authors registered below)
 */
#include "controllers.h"

#include <Cutelyst/Application>
#include <Cutelyst/Plugins/Session/Session>
#include <Cutelyst/Plugins/StaticSimple/StaticSimple>
#include <Cutelyst/Server/server.h>

#include <QCoreApplication>

using namespace Cutelyst;
using namespace Qt::StringLiterals;

class MyApp : public Application
{
    Q_OBJECT
    CUTELYST_APPLICATION(IID "org.example.MyApp")
public:
    Q_INVOKABLE explicit MyApp(QObject *parent = nullptr)
        : Application(parent)
    {
    }

    bool init() override
    {
        new Root(this);
        new UserAccounts(this);
        new Api::V1::Books(this);

        registerController(new Authors(this));

        auto staticSimple = new StaticSimple(this);
        staticSimple->setIncludePaths({pathTo(u"root"_s)});
        staticSimple->setDirs({u"static"_s});

        new Session(this);

        return true;
    }
};

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);

    Cutelyst::Server server;
    server.setHttpSocket({u":3000"_s});
    server.setStaticMap({u"/assets=/srv/myapp/public"_s});
    server.setIni({u"myapp.ini"_s});

    return server.exec(new MyApp);
}

#include "myapp.moc"
