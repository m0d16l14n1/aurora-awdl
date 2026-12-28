// SPDX-License-Identifier: GPL-2.0-only
// aurora-awdl-ui: the AWDL window, popup and panel icon. One process for each user: a second start
// hands its arguments to the first and ends.
#include "core.h"
#include "shell.h"

#include <QDir>
#include <QElapsedTimer>
#include <QEvent>
#include <QFile>
#include <QGuiApplication>
#include <QIcon>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalServer>
#include <QLocalSocket>
#include <QQmlApplicationEngine>
#include <QQuickWindow>
#include <QSGRendererInterface>
#include <QStandardPaths>
#include <QTimer>
#include <csignal>
#include <cstdio>

#ifdef Q_OS_WIN
#include <windows.h>
#elif defined(__GLIBC__)
#include <malloc.h>
#endif

using namespace Qt::StringLiterals;

namespace {
constexpr auto kHelp = R"(Usage: aurora-awdl-ui [OPTION]... [FILE]...
Share files with iPhones, iPads and Macs nearby.

  FILE...            choose these files; then pick a device
  --send-clipboard   choose what is on the clipboard
  --send-to ID       send the files to this device
  --background       no window, only the panel icon and requests
  --popup            open the popup at the panel
  --settings         open the settings
  --quit             end the running program
  --demo[=SCENE]     made-up devices, no service (main offer busy empty off starting error)
  --dark, --light    not as the desktop is
  --help, --version
)";

// The panel has Plasma's own widget: then there is no second icon
bool plasmaWidget()
{
    if (!qEnvironmentVariable("XDG_CURRENT_DESKTOP").split(u':').contains("KDE"_L1))
        return false;
    if (QStandardPaths::locate(QStandardPaths::GenericDataLocation, u"plasma/plasmoids/org.aurora.awdl/metadata.json"_s).isEmpty())
        return false;
    QFile panel(QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation) + "/plasma-org.kde.plasma.desktop-appletsrc"_L1);
    return panel.open(QIODevice::ReadOnly) && panel.readAll().contains("org.aurora.awdl");
}

// The command shares the clipboard and the display: the one that is installed beside us
QJsonArray helperCommand()
{
#ifdef Q_OS_LINUX
    const QString own = qEnvironmentVariable("AURORA_AWDL_SESSION");
    const QString path = own.isEmpty() ? QCoreApplication::applicationDirPath() + "/aurora-awdl"_L1 : own;
    if (QFile::exists(path))
        return {path, u"session"_s};
#endif
    return {};
}

QString serverName()
{
#ifdef Q_OS_WIN
    DWORD session = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    return u"org.aurora.Awdl.ui.%1.%2"_s.arg(session).arg(qEnvironmentVariable("USERNAME"));
#else
    const QString dir = QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation);
    return dir.isEmpty() ? u"org.aurora.Awdl.ui"_s : dir + "/org.aurora.Awdl.ui"_L1;
#endif
}

bool handOver(const QJsonObject &args)
{
    QLocalSocket socket;
    socket.connectToServer(serverName());
    if (!socket.waitForConnected(500))
        return false;
#ifdef Q_OS_WIN
    AllowSetForegroundWindow(ASFW_ANY); // the click was for us; the other one opens the window
#endif
    socket.write(QJsonDocument(args).toJson(QJsonDocument::Compact) + '\n');
    return socket.waitForBytesWritten(2000) && socket.waitForReadyRead(5000);
}

// AURORA_AWDL_TIMES=1: when the program started, was asked for something, and had it on the screen
class Times : public QObject {
public:
    explicit Times(QObject *parent) : QObject(parent) { clock.start(); parent->installEventFilter(this); }
    void say(const char *what) const { std::fprintf(stderr, "time %s %lld ms\n", what, clock.elapsed()); std::fflush(stderr); }
    bool eventFilter(QObject *object, QEvent *event) override
    {
        if (event->type() == QEvent::Show) {
            if (auto *window = qobject_cast<QQuickWindow *>(object)) {
                say(window->flags().testFlag(Qt::FramelessWindowHint) ? "popup shown" : "window shown");
                connect(window, &QQuickWindow::frameSwapped, this, [this] { say("drawn"); }, Qt::SingleShotConnection);
            }
        }
        return false;
    }

private:
    QElapsedTimer clock;
};

// Pictures of the interface, for its makers: --shot=FILE [--size=WxH] [--dark|--light]
void shoot(const QString &path, const QSize &size, int after)
{
    QTimer::singleShot(400, qApp, [size] {
        for (QWindow *w : QGuiApplication::topLevelWindows()) {
            if (w->isVisible() && size.isValid())
                w->resize(size);
        }
    });
    QTimer::singleShot(after, qApp, [path] {
        for (QWindow *w : QGuiApplication::topLevelWindows()) {
            if (auto *quick = qobject_cast<QQuickWindow *>(w); quick && quick->isVisible()) {
                const QImage image = quick->grabWindow();
                const char *result = image.isNull() ? "NOTHING DRAWN" : image.save(path) ? "saved" : "NOT SAVED";
                std::fprintf(stderr, "%dx%d %s (%s, graphics %d, on screen %d)\n", w->width(), w->height(), result,
                             qPrintable(QQuickWindow::sceneGraphBackend()), int(quick->rendererInterface()->graphicsApi()), w->isExposed());
                return QCoreApplication::exit(0);
            }
        }
        std::fprintf(stderr, "no window\n");
        QCoreApplication::exit(1);
    });
}
}

int main(int argc, char **argv)
{
#ifdef __GLIBC__
    // The graphics driver starts a dozen threads, and each would take a heap of its own in 2 MB pages
    mallopt(M_ARENA_MAX, 1);
#endif
#ifndef Q_OS_WIN
    // The helper can end while something is written to it: no reason for the window to go, too
    std::signal(SIGPIPE, SIG_IGN);
#endif
    QStringList words;
    for (int i = 1; i < argc; i++)
        words.append(QString::fromLocal8Bit(argv[i]));
    const auto option = [&words](QLatin1StringView name) -> QString {
        for (const QString &w : words) {
            if (w == name)
                return u""_s;
            if (w.startsWith(name) && w.size() > name.size() && w[name.size()] == u'=')
                return w.mid(name.size() + 1);
        }
        return {};
    };
    if (words.contains("--help"_L1) || words.contains("-h"_L1)) {
        std::fputs(kHelp, stdout);
        return 0;
    }
    if (words.contains("--version"_L1)) {
        std::puts("aurora-awdl-ui " AWDL_VERSION);
        return 0;
    }

#ifdef Q_OS_WIN
    // Looks the same, is there six times sooner than with Direct3D and takes 60 MB less
    if (!qEnvironmentVariableIsSet("QT_QUICK_BACKEND") && !qEnvironmentVariableIsSet("QSG_RHI_BACKEND"))
        qputenv("QT_QUICK_BACKEND", "software");
#else
    // Flat colours and text: the threaded loop costs memory and gives nothing here
    if (!qEnvironmentVariableIsSet("QSG_RENDER_LOOP"))
        qputenv("QSG_RENDER_LOOP", "basic");
#endif
    QGuiApplication app(argc, argv);
    const Times *times = qEnvironmentVariableIsSet("AURORA_AWDL_TIMES") ? new Times(&app) : nullptr;
    app.setApplicationName(u"AWDL"_s);
    app.setApplicationVersion(QStringLiteral(AWDL_VERSION));
    app.setDesktopFileName(u"org.aurora.Awdl"_s);
    app.setQuitOnLastWindowClosed(false);
    app.setWindowIcon(QIcon(u":/org.aurora.Awdl.svg"_s));

    // Qt's own reading of the command line, right on Windows too
    words = app.arguments().mid(1);
    const QString token = qEnvironmentVariable("XDG_ACTIVATION_TOKEN");
    qunsetenv("XDG_ACTIVATION_TOKEN"); // it is for our window, not for what we start
    const QJsonObject args{{"argv"_L1, QJsonArray::fromStringList(words)}, {"cwd"_L1, QDir::currentPath()}, {"token"_L1, token}};

    const QString demo = option("--demo"_L1), shot = option("--shot"_L1);
    QLocalServer server;
    if (demo.isNull() && !words.contains("--alone"_L1)) {
        if (handOver(args))
            return 0;
        // Nothing to end; and "--failed ID FILES…" (docs/ui.md) is only for one that saw that transfer
        if (words.contains("--quit"_L1) || words.value(0) == "--failed"_L1)
            return 0;
        server.setSocketOptions(QLocalServer::UserAccessOption);
        if (!server.listen(serverName())) {
            QLocalServer::removeServer(serverName()); // from one that crashed: nobody answered above
            server.listen(serverName());
        }
    }

    if (words.contains("--dark"_L1) || words.contains("--light"_L1))
        Shell::setDark(words.contains("--dark"_L1));
    const QJsonArray helper = demo.isNull() || qEnvironmentVariableIsSet("AURORA_AWDL_SESSION") ? helperCommand() : QJsonArray();
    QJsonObject options{
        {"role"_L1, "app"_L1},
        {"helper"_L1, !helper.isEmpty()},
        {"helper_command"_L1, helper},
        {"tray"_L1, !plasmaWidget()},
        {"desk"_L1, demo.isNull()},
    };
    if (!demo.isNull()) {
        options.insert("backend"_L1, "demo"_L1);
        options.insert("scene"_L1, demo);
    }
    Core::setup(options);
    Shell::setKeep(!shot.isNull());

    QQuickWindow::setDefaultAlphaBuffer(true);
    QQmlApplicationEngine engine;
    QObject::connect(&engine, &QQmlApplicationEngine::objectCreationFailed, &app, [] { QCoreApplication::exit(1); }, Qt::QueuedConnection);
    engine.loadFromModule("org.aurora.awdl", "Main");
    if (times)
        times->say("ready");

    QObject::connect(&server, &QLocalServer::newConnection, &app, [&server, times] {
        if (times)
            times->say("asked");
        while (QLocalSocket *socket = server.nextPendingConnection()) {
            QObject::connect(socket, &QLocalSocket::disconnected, socket, &QObject::deleteLater);
            QObject::connect(socket, &QLocalSocket::readyRead, socket, [socket] {
                if (!socket->canReadLine())
                    return;
                const QJsonObject args = QJsonDocument::fromJson(socket->readLine()).object();
                Core::instance()->call(u"args"_s, args.toVariantMap());
                socket->write("ok\n");
                socket->flush();
                socket->disconnectFromServer();
            });
        }
    });
    Core::instance()->call(u"args"_s, args.toVariantMap());

    if (!shot.isEmpty()) {
        const QStringList size = option("--size"_L1).split(u'x');
        const QString after = option("--after"_L1);
        shoot(shot, size.size() == 2 ? QSize(size[0].toInt(), size[1].toInt()) : QSize(), after.isEmpty() ? 1500 : after.toInt());
    }
    const int code = app.exec();
    engine.clearSingletons();
    delete Core::instance();
    return code;
}
