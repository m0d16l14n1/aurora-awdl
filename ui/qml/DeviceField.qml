// SPDX-License-Identifier: GPL-2.0-only
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Shapes

// The devices nearby, with rings around this computer like those on water
Item {
    id: field
    property bool moving: true // false while nobody can see it
    readonly property int count: Awdl.peers.count
    readonly property int fits: Math.max(1, Math.floor((width - 8) / 104))
    readonly property int rows: Math.max(1, Math.ceil(count / fits))
    readonly property int columns: Math.max(1, Math.ceil(count / rows)) // 5 are 3 and 2, not 4 and 1
    readonly property real tileWidth: Math.min(124, (width - 8) / columns)
    readonly property real tileHeight: 126
    readonly property real below: count > 0 ? 0 : words.y + words.height + 8 // the rings are below the words

    implicitHeight: count > 0 ? rows * tileHeight + 16 : 262
    clip: true

    Repeater {
        model: 4
        Shape {
            id: ring
            required property int index
            readonly property real reach: field.count > 0 ? Math.max(field.width, field.height) * 0.62 : (field.height - field.below) / 2 - 4
            readonly property real r: reach * (0.34 + index * 0.22)
            readonly property real calm: field.count > 0 ? 0.08 - index * 0.015 : 0.24 - index * 0.045 // names stand on them
            property real light: calm
            anchors.fill: parent
            preferredRendererType: Shape.CurveRenderer
            ShapePath {
                strokeWidth: 2
                strokeColor: Theme.tint(Theme.modeColor(Awdl.main.mode), ring.light)
                fillColor: "transparent"
                PathAngleArc {
                    centerX: field.width / 2
                    centerY: (field.height + field.below) / 2
                    radiusX: ring.r
                    radiusY: ring.r
                    startAngle: 0
                    sweepAngle: 360
                }
            }
            // While nobody is there, the rings light up one after the other: it is looking
            SequentialAnimation on light {
                running: field.moving && field.visible && field.count === 0 && !Shell.still
                loops: Animation.Infinite
                alwaysRunToEnd: true
                onStopped: ring.light = Qt.binding(() => ring.calm)
                PauseAnimation { duration: ring.index * 220 }
                NumberAnimation { to: 0.7 - ring.index * 0.1; duration: 380; easing.type: Easing.OutQuad }
                NumberAnimation { to: ring.calm; duration: 1100; easing.type: Easing.InOutQuad }
                PauseAnimation { duration: 1300 - ring.index * 220 }
            }
        }
    }
    Icon {
        visible: field.count === 0
        anchors.horizontalCenter: parent.horizontalCenter
        y: (field.height + field.below - height) / 2
        size: 30
        name: "mark"
        color: Theme.modeColor(Awdl.main.mode)
    }

    Repeater {
        model: Awdl.peers
        DeviceTile {
            id: tile
            required property int index
            readonly property int row: Math.floor(index / field.columns)
            readonly property int inRow: row < field.rows - 1 ? field.columns : field.count - row * field.columns
            width: field.tileWidth
            height: field.tileHeight
            x: field.width / 2 + (index % field.columns - inRow / 2) * width
            y: Math.max(8, (field.height - field.rows * height) / 2) + row * height
            // Only once it is there: a new one appears in its place
            property bool settled: false
            Behavior on x { enabled: tile.settled; NumberAnimation { duration: Theme.calm; easing.type: Easing.OutCubic } }
            Behavior on y { enabled: tile.settled; NumberAnimation { duration: Theme.calm; easing.type: Easing.OutCubic } }
            NumberAnimation on opacity { from: 0; to: 1; duration: Theme.calm }
            NumberAnimation on scale { from: 0.75; to: 1; duration: Theme.calm; easing.type: Easing.OutBack; onFinished: tile.settled = true }
        }
    }

    Column {
        id: words
        visible: field.count === 0
        anchors.horizontalCenter: parent.horizontalCenter
        y: Math.max(14, (field.height - height) * 0.16)
        width: Math.min(parent.width - 56, 290)
        spacing: 5
        Label {
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            text: qsTr("Looking for devices…")
            font.weight: Font.DemiBold
        }
        Label {
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
            elide: Text.ElideNone
            color: Theme.soft
            font.pixelSize: Theme.small
            text: qsTr("Unlock the iPhone, iPad or Mac and set it to receive from Everyone.")
        }
    }
}
