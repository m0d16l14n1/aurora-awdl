// SPDX-License-Identifier: GPL-2.0-only
#include "shell.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QGuiApplication>
#include <QOperatingSystemVersion>
#include <QQmlEngine>
#include <QScreen>
#include <QSettings>
#include <QStandardPaths>
#include <QStyleHints>
#include <QWindow>
#include <QtQml/qqml.h>

#ifdef Q_OS_WIN
#include <windows.h>
#include <dwmapi.h>
#elif defined(__GLIBC__)
#include <malloc.h>
#endif

using namespace Qt::StringLiterals;

namespace {
#ifdef Q_OS_WIN
constexpr auto kRun = R"(HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run)";

// Windows 11 draws Mica behind a window, acrylic behind a popup, and the round corners
void dress(QWindow *window, bool popup, BOOL dark)
{
    const HWND hwnd = reinterpret_cast<HWND>(window->winId());
    DwmSetWindowAttribute(hwnd, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &dark, sizeof dark);
    const int corners = 2 /* DWMWCP_ROUND */, backdrop = popup ? 3 /* acrylic */ : 2 /* Mica */;
    DwmSetWindowAttribute(hwnd, 33 /* DWMWA_WINDOW_CORNER_PREFERENCE */, &corners, sizeof corners);
    const MARGINS all{-1, -1, -1, -1};
    DwmExtendFrameIntoClientArea(hwnd, &all);
    DwmSetWindowAttribute(hwnd, 38 /* DWMWA_SYSTEMBACKDROP_TYPE */, &backdrop, sizeof backdrop);
}
#else
// The installation starts the program for everybody (/etc/xdg/autostart); a file of the same name
// at home overrules it
QString autostartFile()
{
    return QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation) + "/autostart/org.aurora.Awdl-autostart.desktop"_L1;
}
bool systemAutostart()
{
    return QFile::exists(u"/etc/xdg/autostart/org.aurora.Awdl-autostart.desktop"_s);
}
#endif
}

bool Shell::s_keep = false;
QVariant Shell::s_dark = QVariant::fromValue(nullptr);

bool Shell::autostart() const
{
#ifdef Q_OS_WIN
    return QSettings(QString::fromLatin1(kRun), QSettings::NativeFormat).contains("AWDL"_L1);
#else
    QFile file(autostartFile());
    if (!file.open(QIODevice::ReadOnly))
        return systemAutostart();
    return !file.readAll().contains("\nHidden=true");
#endif
}

void Shell::setAutostart(bool on)
{
#ifdef Q_OS_WIN
    QSettings run(QString::fromLatin1(kRun), QSettings::NativeFormat);
    if (on)
        run.setValue("AWDL"_L1, u"\"%1\" --background"_s.arg(QDir::toNativeSeparators(QCoreApplication::applicationFilePath())));
    else
        run.remove("AWDL"_L1);
#else
    const QString path = autostartFile();
    if (on == systemAutostart()) {
        QFile::remove(path);
    } else {
        QDir().mkpath(QFileInfo(path).path());
        QFile file(path);
        if (file.open(QIODevice::WriteOnly))
            file.write("[Desktop Entry]\nType=Application\nName=AWDL\nExec=aurora-awdl-ui --background\n" + QByteArray(on ? "" : "Hidden=true\n"));
    }
#endif
    Q_EMIT autostartChanged();
}

bool Shell::glass() const
{
    if (const QByteArray asked = qgetenv("AURORA_AWDL_GLASS"); !asked.isEmpty()) // for tests
        return asked != "0";
#ifdef Q_OS_WIN
    static const bool yes = [] {
        BOOL composed = FALSE;
        HIGHCONTRASTW contrast{sizeof contrast, 0, nullptr};
        SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof contrast, &contrast, 0);
        DwmIsCompositionEnabled(&composed);
        const QSettings personal(uR"(HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize)"_s, QSettings::NativeFormat);
        return composed && !(contrast.dwFlags & HCF_HIGHCONTRASTON) && personal.value("EnableTransparency"_L1, 1).toInt()
            && QOperatingSystemVersion::current() >= QOperatingSystemVersion(QOperatingSystemVersion::Windows, 10, 0, 22621);
    }();
    return yes;
#else
    return false;
#endif
}

bool Shell::still() const
{
#ifdef Q_OS_WIN
    BOOL moves = TRUE;
    SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &moves, 0);
    return !moves;
#else
    // Plasma's "Animation speed: instant"
    const QString file = QStandardPaths::locate(QStandardPaths::GenericConfigLocation, u"kdeglobals"_s);
    return !file.isEmpty() && QSettings(file, QSettings::IniFormat).value("KDE/AnimationDurationFactor"_L1, 1.0).toDouble() == 0;
#endif
}

bool Shell::roundPopups() const
{
    return !glass();
}

QString Shell::popup() const
{
    if (!QGuiApplication::platformName().startsWith("wayland"_L1))
        return u"plain"_s;
    // GNOME has no layers. Its panel shows our icon with an extension; a click opens the window then.
    if (qEnvironmentVariable("XDG_CURRENT_DESKTOP").contains("GNOME"_L1))
        return u"none"_s;
    const auto *engine = qmlEngine(this);
    for (const QString &path : engine ? engine->importPathList() : QStringList()) {
        if (QFile::exists(path + "/org/kde/layershell/qmldir"_L1))
            return u"layer"_s;
    }
    return u"none"_s;
}

void Shell::show(QWindow *window, const QString &kind, const QString &token, bool activate)
{
    if (!window)
        return;
    if (!token.isEmpty())
        qputenv("XDG_ACTIVATION_TOKEN", token.toUtf8());
#ifdef Q_OS_WIN
    window->setProperty("_q_showWithoutActivating", !activate);
    window->create();
    if (glass())
        dress(window, kind == "popup"_L1, s_dark.isNull() ? QGuiApplication::styleHints()->colorScheme() == Qt::ColorScheme::Dark : s_dark.toBool());
#else
    Q_UNUSED(kind)
#endif
    if (window->visibility() == QWindow::Minimized)
        window->showNormal();
    else
        window->show();
    if (activate) {
        window->raise();
        window->requestActivate();
    }
}

void Shell::place(QWindow *window, int x, int y)
{
    const bool known = x >= 0 && y >= 0;
    QScreen *screen = known ? QGuiApplication::screenAt({x, y}) : nullptr;
    if (!screen)
        screen = QGuiApplication::primaryScreen();
    if (!screen)
        return;
    window->setScreen(screen);
    const QRect room = screen->availableGeometry().adjusted(12, 12, -12, -12);
#ifdef Q_OS_WIN
    const bool low = !known || y > room.center().y();
#else
    const bool low = known && y > room.center().y();
#endif
    const int left = known ? x - window->width() / 2 : room.right();
    window->setPosition(qBound(room.left(), left, qMax(room.left(), room.right() - window->width() + 1)),
                        low ? room.bottom() - window->height() + 1 : room.top());
}

void Shell::trim()
{
    if (auto *engine = qmlEngine(this)) {
        engine->collectGarbage();
        engine->trimComponentCache();
    }
#ifdef Q_OS_WIN
    SetProcessWorkingSetSize(GetCurrentProcess(), SIZE_T(-1), SIZE_T(-1));
#elif defined(__GLIBC__)
    malloc_trim(0);
#endif
}
