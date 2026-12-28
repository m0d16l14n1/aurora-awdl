// SPDX-License-Identifier: GPL-2.0-only
#include "core.h"
#include "icons.h"

#include <QClipboard>
#include <QDateTime>
#include <QDesktopServices>
#include <QFileInfo>
#include <QGuiApplication>
#include <QImageReader>
#include <QJsonDocument>
#include <QLocale>
#include <QMimeData>
#include <QProcess>
#include <QQmlEngine>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QThreadPool>
#include <QUrl>

using namespace Qt::StringLiterals;

namespace {
QJsonObject s_options{{"role"_L1, "widget"_L1}};
Core *s_core = nullptr;
}

void Core::setup(const QJsonObject &options)
{
    s_options = options;
}

Core *Core::instance()
{
    // Without a parent: Plasma may use several QML engines, and all share this one
    if (!s_core)
        s_core = new Core(s_options);
    return s_core;
}

Core *Core::create(QQmlEngine *engine, QJSEngine *)
{
    Icons::install(engine);
    QJSEngine::setObjectOwnership(instance(), QJSEngine::CppOwnership);
    return s_core;
}

Core::Core(const QJsonObject &options)
    : m_widget(options.value("role"_L1) == "widget"_L1)
    , m_main{{"page"_L1, "wait"_L1}, {"title"_L1, QString()}, {"line"_L1, QString()}, {"name"_L1, QString()}, {"mode"_L1, "off"_L1},
             {"on"_L1, false}, {"usable"_L1, false}, {"timed"_L1, false}, {"helper"_L1, false}, {"running"_L1, 0},
             {"requests"_L1, 0}, {"finished"_L1, 0}}
    , m_pending{{"count"_L1, 0}}
    , m_clip{{"there"_L1, false}}
    , m_display{{"state"_L1, "off"_L1}}
    , m_contacts{{"list"_L1, QVariantList()}}
    , m_peers(new RowModel({"name", "kind", "line", "tone", "hint", "out", "in", "ready"}, this))
    , m_offers(new RowModel({"sender", "what", "line", "kind", "picture", "trusted", "fileKind", "note"}, this))
    , m_transfers(new RowModel({"title", "line", "tone", "incoming", "active", "part", "kind", "picture", "saved", "again"}, this))
    , m_trusted(new RowModel({"name", "kind", "line"}, this))
{
    QJsonObject o = options;
    // For trying it out, in the widget too: "demo", "session", or the path of a socket. The tests press every
    // button, so they never get the service of this computer
    const bool testing = QCoreApplication::applicationName() == "qmltestrunner"_L1;
    const QString backend = qEnvironmentVariable("AURORA_AWDL_BACKEND", testing ? u"demo"_s : QString());
    if (!backend.isEmpty() && !o.contains("backend"_L1)) {
        o.insert("backend"_L1, backend);
        o.insert("scene"_L1, qEnvironmentVariable("AURORA_AWDL_SCENE", testing ? u"offer"_s : QString()));
    }
    o.insert("portal"_L1, QGuiApplication::platformName() != "offscreen"_L1); // pictures and tests are on no desktop
    o.insert("clock12"_L1, QLocale().timeFormat(QLocale::ShortFormat).contains("AP"_L1, Qt::CaseInsensitive));
    const QByteArray json = QJsonDocument(o).toJson(QJsonDocument::Compact);
    m_core = awdl_core_new(json.constData(), size_t(json.size()), [](void *user, const char *text, size_t len) {
        // On the core's thread. Read it here, so that the interface's thread only shows it
        auto *self = static_cast<Core *>(user);
        const QJsonObject event = QJsonDocument::fromJson(QByteArray::fromRawData(text, qsizetype(len))).object();
        QMetaObject::invokeMethod(self, [self, event] { self->event(event); }, Qt::QueuedConnection);
    }, this);
}

Core::~Core()
{
    QThreadPool::globalInstance()->waitForDone();
    awdl_core_free(m_core);
    s_core = nullptr;
}

void Core::call(const QString &name, const QVariantMap &args)
{
    // QUrls (dropped or chosen files) become their text
    const QByteArray n = name.toUtf8(), a = QJsonDocument(QJsonObject::fromVariantMap(args)).toJson(QJsonDocument::Compact);
    awdl_core_call(m_core, n.constData(), size_t(n.size()), a.constData(), size_t(a.size()));
}

void Core::event(const QJsonObject &e)
{
    const QString kind = e["t"_L1].toString(), name = e["name"_L1].toString();
    const auto text = [&](QLatin1StringView key) { return e[key].toString(); };
    if (kind == "part"_L1) {
        const struct { QLatin1StringView name; QVariantMap &map; void (Core::*changed)(); } parts[] = {
            {"main"_L1, m_main, &Core::mainChanged}, {"pending"_L1, m_pending, &Core::pendingChanged},
            {"clip"_L1, m_clip, &Core::clipChanged}, {"display"_L1, m_display, &Core::displayChanged},
            {"contacts"_L1, m_contacts, &Core::contactsChanged}, {"tray"_L1, m_tray, &Core::trayChanged}};
        for (const auto &part : parts) {
            if (part.name == name) {
                part.map = e["v"_L1].toObject().toVariantMap();
                Q_EMIT (this->*part.changed)();
            }
        }
    } else if (kind == "list"_L1) {
        RowModel *model = name == "peers"_L1 ? m_peers : name == "offers"_L1 ? m_offers : name == "transfers"_L1 ? m_transfers : m_trusted;
        model->set(e["rows"_L1].toArray());
    } else if (kind == "toast"_L1) {
        Q_EMIT toast(text("text"_L1), e["button"_L1].toObject().toVariantMap());
    } else if (kind == "window"_L1) {
        Q_EMIT window(text("page"_L1), e["x"_L1].toVariant(), e["y"_L1].toVariant(), text("token"_L1));
    } else if (kind == "choose"_L1) {
        Q_EMIT choose(e["folder"_L1].toBool(), text("title"_L1), text("accept"_L1));
    } else if (kind == "chosen"_L1) {
        Q_EMIT chosen();
    } else if (kind == "open"_L1) {
        if (const QString token = text("token"_L1); !token.isEmpty())
            qputenv("XDG_ACTIVATION_TOKEN", token.toUtf8());
        QDesktopServices::openUrl(QUrl(text("url"_L1), QUrl::StrictMode));
    } else if (kind == "copy"_L1) {
        copy(e);
    } else if (kind == "paste"_L1) {
        paste();
    } else if (kind == "pair"_L1) {
        Q_EMIT pair(name, text("digits"_L1));
    } else if (kind == "pair_end"_L1) {
        Q_EMIT pairEnd();
    } else if (kind == "notify"_L1) {
        Q_EMIT notify(e.toVariantMap());
    } else if (kind == "unnotify"_L1) {
        Q_EMIT unnotify(text("key"_L1));
    } else if (kind == "launch"_L1) {
        launch(e["args"_L1].toVariant().toStringList());
    } else if (kind == "quit"_L1) {
        Q_EMIT quit();
    }
}

void Core::copy(const QJsonObject &what)
{
    auto *mime = new QMimeData;
    QList<QUrl> urls;
    if (what.contains("text"_L1)) {
        mime->setText(what["text"_L1].toString());
    } else {
        for (const auto &path : what["paths"_L1].toArray())
            urls.append(QUrl::fromLocalFile(path.toString()));
        mime->setUrls(urls);
    }
    QGuiApplication::clipboard()->setMimeData(mime);
    const quint64 serial = ++m_copies;
    if (urls.size() != 1)
        return;
    // One picture can also be pasted as such. To read a photo takes a while: beside the interface
    const QString path = urls[0].toLocalFile();
    QThreadPool::globalInstance()->start([this, serial, urls, path] {
        if (QImageReader::imageFormat(path).isEmpty() || QFileInfo(path).size() > 64'000'000)
            return;
        const QImage image = QImageReader(path).read();
        if (!image.isNull())
            QMetaObject::invokeMethod(this, [this, serial, urls, image] {
                if (serial != m_copies || !QGuiApplication::clipboard()->ownsClipboard())
                    return; // something newer was copied since
                auto *both = new QMimeData;
                both->setUrls(urls);
                both->setImageData(image);
                QGuiApplication::clipboard()->setMimeData(both);
            });
    });
}

void Core::paste()
{
    const QMimeData *mime = QGuiApplication::clipboard()->mimeData();
    if (!mime)
        return;
    QStringList files;
    for (const QUrl &url : mime->urls()) {
        if (url.isLocalFile())
            files.append(url.toString(QUrl::FullyEncoded));
    }
    if (!files.isEmpty())
        return call("pick"_L1, {{"files"_L1, files}});
    if (mime->hasImage() && !mime->hasText()) {
        QTemporaryDir dir(QStandardPaths::writableLocation(QStandardPaths::TempLocation) + "/aurora-awdl-XXXXXX"_L1);
        const QString path = dir.filePath(QDateTime::currentDateTime().toString(u"'Clipboard-'yyyyMMdd-HHmmss'.png'"));
        if (dir.isValid() && qvariant_cast<QImage>(mime->imageData()).save(path)) {
            dir.setAutoRemove(false); // the core removes it once it was sent
            return call("pick"_L1, {{"files"_L1, QStringList{path}}, {"cleanup"_L1, dir.path()}});
        }
    }
    if (const QString text = mime->text(); !text.trimmed().isEmpty())
        return call("pick"_L1, {{"text"_L1, text}});
    Q_EMIT toast(tr("There is nothing on the clipboard to send"), {});
}

void Core::launch(const QStringList &args)
{
    QProcess::startDetached("aurora-awdl-ui"_L1, args);
}
