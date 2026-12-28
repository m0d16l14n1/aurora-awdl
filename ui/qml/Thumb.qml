// SPDX-License-Identifier: GPL-2.0-only
import QtQuick

// A picture of a file, or the sign for its kind
Item {
    id: thumb
    property string kind: "file"
    property url picture
    property color ink: Theme.soft
    property real corner: 8
    readonly property bool pictured: image.status === Image.Ready

    implicitWidth: 38
    implicitHeight: 38

    Rectangle {
        anchors.fill: parent
        radius: thumb.corner
        color: Theme.raised
        visible: !thumb.pictured
        Icon {
            anchors.centerIn: parent
            name: thumb.kind
            color: thumb.ink
            size: thumb.width * 0.55
        }
    }
    Image {
        id: image
        anchors.fill: parent
        source: String(thumb.picture) ? `image://awdl-photo/${thumb.corner / Math.max(1, thumb.width)}/${encodeURIComponent(thumb.picture)}` : ""
        asynchronous: true
        sourceSize: Qt.size(Math.round(thumb.width * Screen.devicePixelRatio), Math.round(thumb.height * Screen.devicePixelRatio))
    }
}
