// SPDX-License-Identifier: GPL-2.0-only
import QtQuick

Image {
    property string name
    property color color: Theme.text
    property real size: 20

    width: size
    height: size
    source: name ? `image://awdl/${name}/${color}` : ""
    sourceSize.width: Math.round(size * Screen.devicePixelRatio)
    sourceSize.height: Math.round(size * Screen.devicePixelRatio)
    Accessible.ignored: true
}
