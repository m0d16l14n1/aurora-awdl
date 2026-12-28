// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <QQuickImageProvider>

// The program's own small pictures, in any colour: "image://awdl/phone/#ffffff"
class Icons : public QQuickImageProvider {
public:
    static void install(QQmlEngine *engine);
    static QPixmap draw(const QString &name, const QColor &color, int size);
    QPixmap requestPixmap(const QString &id, QSize *size, const QSize &wanted) override;

private:
    Icons() : QQuickImageProvider(QQmlImageProviderBase::Pixmap) {}
};

// A photo cut to the asked size with round corners, without effects, which need a graphics chip:
// "image://awdl-photo/CORNER/ADDRESS", the corner as a part of the width, the address
class Photos : public QQuickImageProvider {
public:
    Photos() : QQuickImageProvider(QQmlImageProviderBase::Image) {}
    QImage requestImage(const QString &id, QSize *size, const QSize &wanted) override; // in a thread of Qt's
};
