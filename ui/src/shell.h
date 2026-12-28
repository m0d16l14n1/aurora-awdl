// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "core.h"
#include <QObject>
#include <QVariant>
#include <QWindow>
#include <QtQml/qqmlregistration.h>

// What differs between the desktops: how a window looks, comes to the front, and where a popup goes
class AWDL_EXPORT Shell : public QObject {
    Q_OBJECT
    QML_ELEMENT
    QML_SINGLETON
    Q_PROPERTY(bool autostart READ autostart WRITE setAutostart NOTIFY autostartChanged)
    Q_PROPERTY(bool glass READ glass CONSTANT)           // the system draws the windows' background
    Q_PROPERTY(bool roundPopups READ roundPopups CONSTANT) // we draw a popup's corners
    Q_PROPERTY(QString popup READ popup CONSTANT)        // "plain", "layer", or "none": use the window
    Q_PROPERTY(bool keep READ keep CONSTANT)             // for pictures: a popup stays open
    Q_PROPERTY(bool still READ still CONSTANT)           // the desktop wants no animations
    Q_PROPERTY(QVariant dark READ dark CONSTANT)         // true or false if it was asked for, else null

public:
    using QObject::QObject;
    bool autostart() const;
    void setAutostart(bool on);
    bool glass() const;
    bool roundPopups() const;
    QString popup() const;
    bool still() const;
    bool keep() const { return s_keep; }
    static void setKeep(bool keep) { s_keep = keep; }
    QVariant dark() const { return s_dark; }
    static void setDark(bool dark) { s_dark = dark; }

    // kind: "window" or "popup". `token` is the desktop's permission to take the focus.
    Q_INVOKABLE void show(QWindow *window, const QString &kind, const QString &token, bool activate);
    // A popup at the panel's icon (x, y), or where the clock usually is
    Q_INVOKABLE void place(QWindow *window, int x, int y);
    Q_INVOKABLE void trim();

Q_SIGNALS:
    void autostartChanged();

private:
    static bool s_keep;
    static QVariant s_dark;
};
