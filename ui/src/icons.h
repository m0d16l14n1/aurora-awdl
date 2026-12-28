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
