// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "awdl_core.h"
#include "rowmodel.h"
#include <QJsonObject>
#include <QObject>
#include <QVariantMap>
#include <QtQml/qqmlregistration.h>

#if defined(AWDL_BUILDING)
#define AWDL_EXPORT Q_DECL_EXPORT
#elif defined(AWDL_SHARED)
#define AWDL_EXPORT Q_DECL_IMPORT
#else
#define AWDL_EXPORT
#endif

class QJSEngine;
class QQmlEngine;

// The Rust core for QML: `Awdl.main.title`, `Awdl.peers`, `Awdl.call("send", {id: key})`. What the
// calls and events are is in docs/ui.md.
class AWDL_EXPORT Core : public QObject {
    Q_OBJECT
    QML_NAMED_ELEMENT(Awdl)
    QML_SINGLETON
    Q_PROPERTY(QVariantMap main MEMBER m_main NOTIFY mainChanged)
    Q_PROPERTY(QVariantMap pending MEMBER m_pending NOTIFY pendingChanged)
    Q_PROPERTY(QVariantMap clip MEMBER m_clip NOTIFY clipChanged)
    Q_PROPERTY(QVariantMap display MEMBER m_display NOTIFY displayChanged)
    Q_PROPERTY(QVariantMap contacts MEMBER m_contacts NOTIFY contactsChanged)
    Q_PROPERTY(QVariantMap tray MEMBER m_tray NOTIFY trayChanged)
    Q_PROPERTY(RowModel *peers MEMBER m_peers CONSTANT)
    Q_PROPERTY(RowModel *offers MEMBER m_offers CONSTANT)
    Q_PROPERTY(RowModel *transfers MEMBER m_transfers CONSTANT)
    Q_PROPERTY(RowModel *trusted MEMBER m_trusted CONSTANT)
    Q_PROPERTY(bool widget READ isWidget CONSTANT)
    Q_PROPERTY(bool windows READ isWindows CONSTANT)

public:
    // The program sets its options before the first use; without them this is the panel widget
    static void setup(const QJsonObject &options);
    static Core *instance();
    static Core *create(QQmlEngine *engine, QJSEngine *);
    ~Core() override;

    bool isWidget() const { return m_widget; }
    static constexpr bool isWindows()
    {
#ifdef Q_OS_WIN
        return true;
#else
        return false;
#endif
    }

    Q_INVOKABLE void call(const QString &name, const QVariantMap &args = {});
    // What is on the clipboard waits for a device: files, a picture, a link or text
    Q_INVOKABLE void paste();
    // From the widget: the program's window. A click there may bring it to the front
    Q_INVOKABLE void launch(const QStringList &args);

Q_SIGNALS:
    void mainChanged();
    void pendingChanged();
    void clipChanged();
    void displayChanged();
    void contactsChanged();
    void trayChanged();
    void toast(const QString &text, const QVariantMap &button);
    void window(const QString &page, const QVariant &x, const QVariant &y, const QString &token);
    void choose(bool folder, const QString &title, const QString &accept);
    void chosen();
    void pair(const QString &name, const QString &digits);
    void pairEnd();
    void notify(const QVariantMap &note);
    void unnotify(const QString &key);
    void quit();

private:
    explicit Core(const QJsonObject &options);
    void event(const QJsonObject &event);
    void copy(const QJsonObject &what);

    AwdlCore *m_core = nullptr;
    bool m_widget;
    quint64 m_copies = 0;
    QVariantMap m_main, m_pending, m_clip, m_display, m_contacts, m_tray;
    RowModel *m_peers, *m_offers, *m_transfers, *m_trusted;
};
