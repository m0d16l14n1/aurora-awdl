// SPDX-License-Identifier: GPL-2.0-only
#include "icons.h"

#include <QBuffer>
#include <QFile>
#include <QHash>
#include <QImageReader>
#include <QPainter>
#include <QPainterPath>
#include <QQmlEngine>
#include <QSvgRenderer>
#include <QUrl>

using namespace Qt::StringLiterals;

namespace {
// On a grid of 24, drawn with a line of 1.7. "o" is for what is filled instead.
const QHash<QString, QByteArray> &shapes()
{
    static const QHash<QString, QByteArray> all{
        {u"phone"_s, R"(<rect x="7" y="2.5" width="10" height="19" rx="2.6"/><path d="M10.8 18.4h2.4"/>)"},
        {u"tablet"_s, R"(<rect x="4.5" y="2.5" width="15" height="19" rx="2.4"/><path d="M10.6 18.4h2.8"/>)"},
        {u"laptop"_s, R"(<rect x="4.4" y="4.7" width="15.2" height="10.8" rx="1.9"/><path d="M2.3 19.2h19.4"/>)"},
        {u"desktop"_s, R"(<rect x="2.8" y="3.6" width="18.4" height="12.4" rx="2.1"/><path d="M12 16v4.4M8 20.4h8"/>)"},
        {u"computer"_s, R"(<rect x="2.8" y="3.6" width="18.4" height="12.4" rx="2.1"/><path d="M12 16v4.4M8 20.4h8"/>)"},
        {u"other"_s, R"(<circle cx="12" cy="12" r="8.6"/><circle cx="12" cy="12" r="3"/>)"},
        // The program: two devices near each other, and what they share. "mark-off": they share nothing
        {u"mark"_s, R"(<circle cx="9.1" cy="14.9" r="6.4"/><circle cx="14.9" cy="9.1" r="6.4"/><path class="o" d="M8.53 8.53a6.4 6.4 0 0 1 6.94 6.94a6.4 6.4 0 0 1-6.94-6.94z"/>)"},
        {u"mark-off"_s, R"(<circle cx="9.1" cy="14.9" r="6.4"/><circle cx="14.9" cy="9.1" r="6.4"/>)"},
        {u"everyone"_s, R"(<circle cx="9" cy="7.8" r="3.9"/><path d="M2.2 20.4c.2-4.2 3-6.7 6.8-6.7s6.6 2.5 6.8 6.7M15.6 4.2a3.9 3.9 0 0 1 0 7.2M18.2 14.4c2.2.9 3.5 3 3.6 6"/>)"},
        {u"nobody"_s, R"(<circle cx="12" cy="12" r="8.4"/><path d="M6.1 6.1l11.8 11.8"/>)"},
        {u"known"_s, R"(<circle cx="10" cy="7.8" r="3.9"/><path d="M3 20.4c.2-4.2 3.1-6.7 7-6.7 1.2 0 2.3.2 3.2.7M14.8 18.4l2.1 2.1 4.2-4.6"/>)"},
        {u"settings"_s, R"(<path d="M3.5 7.2h8.7M17.6 7.2h2.9M3.5 16.8h2.9M11.8 16.8h8.7"/><circle cx="14.9" cy="7.2" r="2.5"/><circle cx="9.1" cy="16.8" r="2.5"/>)"},
        {u"plus"_s, R"(<path d="M12 5v14M5 12h14"/>)"},
        {u"close"_s, R"(<path d="M6.2 6.2l11.6 11.6M17.8 6.2L6.2 17.8"/>)"},
        {u"check"_s, R"(<path d="M4.8 12.7l4.6 4.6 9.8-10.2"/>)"},
        {u"clipboard"_s, R"(<path d="M8.6 4.7H7.2a2.2 2.2 0 0 0-2.2 2.2v11.9A2.2 2.2 0 0 0 7.2 21h9.6a2.2 2.2 0 0 0 2.2-2.2V6.9a2.2 2.2 0 0 0-2.2-2.2h-1.4"/><rect x="8.6" y="2.8" width="6.8" height="3.8" rx="1.2"/>)"},
        {u"copy"_s, R"(<rect x="8.6" y="8.6" width="12" height="12" rx="2.3"/><path d="M15.4 5.7a2.3 2.3 0 0 0-2.3-2.3H5.7a2.3 2.3 0 0 0-2.3 2.3v7.4a2.3 2.3 0 0 0 2.3 2.3"/>)"},
        {u"folder"_s, R"(<path d="M3.2 7a2 2 0 0 1 2-2h3.9l2.3 2.6h7.4a2 2 0 0 1 2 2v7.6a2 2 0 0 1-2 2H5.2a2 2 0 0 1-2-2z"/>)"},
        {u"file"_s, R"(<path d="M7.2 2.8h6.6l4.8 4.8v11.4a2.2 2.2 0 0 1-2.2 2.2H7.2A2.2 2.2 0 0 1 5 19V5a2.2 2.2 0 0 1 2.2-2.2zM13.4 3v5h5"/>)"},
        {u"photo"_s, R"(<rect x="3.2" y="4.4" width="17.6" height="15.2" rx="2.4"/><circle cx="8.7" cy="9.8" r="1.6"/><path d="M4 17.4l4.9-4.3 3.4 2.9 3.6-3.7 4.4 4.2"/>)"},
        {u"video"_s, R"(<rect x="2.8" y="5.8" width="12.8" height="12.4" rx="2.4"/><path d="M15.6 10.6l5.6-3.2v9.2l-5.6-3.2"/>)"},
        {u"audio"_s, R"(<circle cx="6.6" cy="17.6" r="2.7"/><circle cx="16.8" cy="15.6" r="2.7"/><path d="M9.3 17.6V6.3l10.2-2.1v11.4"/>)"},
        {u"archive"_s, R"(<rect x="3.2" y="4" width="17.6" height="4.8" rx="1.4"/><path d="M4.8 8.8v9a2.2 2.2 0 0 0 2.2 2.2h10a2.2 2.2 0 0 0 2.2-2.2v-9M10 12.8h4"/>)"},
        {u"link"_s, R"(<path d="M10 14.2a4.1 4.1 0 0 0 5.8 0l3.2-3.2a4.1 4.1 0 0 0-5.8-5.8l-1.1 1.1M14 9.8a4.1 4.1 0 0 0-5.8 0L5 13a4.1 4.1 0 0 0 5.8 5.8l1.1-1.1"/>)"},
        {u"text"_s, R"(<path d="M4.6 6.4h14.8M4.6 12h14.8M4.6 17.6h8.6"/>)"},
        {u"up"_s, R"(<path d="M12 19.4V4.8M5.8 11L12 4.8l6.2 6.2"/>)"},
        {u"down"_s, R"(<path d="M12 4.6v14.6M5.8 13l6.2 6.2 6.2-6.2"/>)"},
        {u"retry"_s, R"(<path d="M19.6 12.2a7.6 7.6 0 1 1-2.3-5.6l2.3 2.3M19.8 4v5h-5"/>)"},
        {u"back"_s, R"(<path d="M14.8 4.8L7.6 12l7.2 7.2"/>)"},
        {u"open"_s, R"(<path d="M13.4 4.4h6.2v6.2M19.4 4.6l-8.8 8.8M18 14.2v3.4a2.2 2.2 0 0 1-2.2 2.2H6.4a2.2 2.2 0 0 1-2.2-2.2V8.2A2.2 2.2 0 0 1 6.4 6h3.4"/>)"},
        {u"trash"_s, R"(<path d="M4.2 6.6h15.6M9 6.4V4.2h6v2.2M6.2 6.8l.8 12a2.2 2.2 0 0 0 2.2 2h5.6a2.2 2.2 0 0 0 2.2-2l.8-12"/>)"},
        {u"power"_s, R"(<path d="M12 3.2v8.4M7 6a8 8 0 1 0 10 0"/>)"},
        {u"problem"_s, R"(<path d="M12 8.6v4.6M10.2 4.2L2.9 17a2.1 2.1 0 0 0 1.8 3.1h14.6a2.1 2.1 0 0 0 1.8-3.1L13.8 4.2a2.1 2.1 0 0 0-3.6 0z"/><circle class="o" cx="12" cy="16.4" r="1.1"/>)"},
    };
    return all;
}
}

void Icons::install(QQmlEngine *engine)
{
    if (!engine->imageProvider("awdl"_L1))
        engine->addImageProvider("awdl"_L1, new Icons);
    if (!engine->imageProvider("awdl-photo"_L1))
        engine->addImageProvider("awdl-photo"_L1, new Photos);
}

QPixmap Icons::draw(const QString &name, const QColor &color, int size)
{
    const QByteArray c = color.name(QColor::HexRgb).toLatin1();
    QByteArray shape = shapes().value(name, shapes().value(u"file"_s));
    shape.replace(R"(class="o")", R"(stroke="none" fill=")" + c + '"');
    QSvgRenderer svg(R"(<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><g fill="none" stroke=")" + c
                     + R"(" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">)" + shape + "</g></svg>");
    QPixmap pixmap(size, size);
    pixmap.fill(Qt::transparent);
    QPainter painter(&pixmap);
    painter.setOpacity(color.alphaF());
    svg.render(&painter);
    return pixmap;
}

QPixmap Icons::requestPixmap(const QString &id, QSize *size, const QSize &wanted)
{
    const int n = wanted.width() > 0 ? wanted.width() : 24;
    if (size)
        *size = {n, n};
    return draw(id.section(u'/', 0, 0), QColor(id.section(u'/', 1)), n);
}

QImage Photos::requestImage(const QString &id, QSize *size, const QSize &wanted)
{
    const QUrl from(QUrl::fromPercentEncoding(id.section(u'/', 1).toUtf8()));
    QFile file(from.toLocalFile());
    QBuffer data;
    if (from.scheme() == "data"_L1)
        data.setData(QByteArray::fromBase64(from.path().section(u',', 1).toLatin1()));
    QImageReader reader(from.isLocalFile() ? static_cast<QIODevice *>(&file) : &data);
    reader.setAutoTransform(true);
    const bool turned = reader.transformation() & QImageIOHandler::TransformationRotate90;
    const QSize whole = turned ? reader.size().transposed() : reader.size();
    if (!wanted.isEmpty() && !whole.isEmpty()) { // a JPEG is read faster when it only has to be small
        const QSize scaled = whole.scaled(wanted, Qt::KeepAspectRatioByExpanding);
        reader.setScaledSize(turned ? scaled.transposed() : scaled);
    }
    const QImage photo = reader.read();
    if (photo.isNull())
        return {};
    QImage out(wanted.isEmpty() ? photo.size() : wanted, QImage::Format_ARGB32_Premultiplied);
    out.fill(Qt::transparent);
    const QSizeF full = QSizeF(photo.size()).scaled(out.size(), Qt::KeepAspectRatioByExpanding);
    const qreal corner = id.section(u'/', 0, 0).toDouble() * out.width(), zoom = full.width() / photo.width();
    QBrush brush(photo);
    brush.setTransform(QTransform::fromTranslate((out.width() - full.width()) / 2, (out.height() - full.height()) / 2).scale(zoom, zoom));
    QPainter painter(&out);
    painter.setRenderHints(QPainter::Antialiasing | QPainter::SmoothPixmapTransform);
    QPainterPath shape;
    shape.addRoundedRect(out.rect(), corner, corner);
    painter.fillPath(shape, brush);
    if (size)
        *size = out.size();
    return out;
}
