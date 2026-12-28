// SPDX-License-Identifier: GPL-2.0-only
import QtQuick
import QtQuick.Effects

// A picture of a file, or the sign for its kind
Item {
    id: thumb
    property string kind: "file"
    property url picture
    property color ink: Theme.soft
    property real corner: 8
    readonly property bool pictured: image.status === Image.Ready
    // Drawn without a graphics chip there are no effects: the picture has square corners then
    readonly property bool plain: GraphicsInfo.api === GraphicsInfo.Software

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
        source: thumb.picture
        asynchronous: true
        fillMode: Image.PreserveAspectCrop
        sourceSize.width: Math.round(thumb.width * 2 * Screen.devicePixelRatio)
        autoTransform: true
        visible: thumb.plain
        layer.enabled: thumb.pictured && !thumb.plain
    }
    Rectangle {
        id: mask
        anchors.fill: parent
        radius: thumb.corner
        visible: false
        layer.enabled: thumb.pictured && !thumb.plain
    }
    Loader {
        anchors.fill: parent
        active: thumb.pictured && !thumb.plain
        sourceComponent: MultiEffect {
            source: image
            maskEnabled: true
            maskSource: mask
            maskThresholdMin: 0.5
            maskSpreadAtMin: 1
        }
    }
}
