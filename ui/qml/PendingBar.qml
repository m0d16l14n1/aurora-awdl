// SPDX-License-Identifier: GPL-2.0-only
pragma ComponentBehavior: Bound
import QtQuick

// What was chosen and waits for a device
Rectangle {
    id: bar
    readonly property var pictures: Awdl.pending.pictures ?? []

    implicitHeight: 62
    radius: Theme.radius
    color: Theme.accent

    Item {
        id: stack
        x: 12
        width: 40 + Math.max(0, bar.pictures.length - 1) * 9
        height: 40
        anchors.verticalCenter: parent.verticalCenter
        Thumb {
            visible: bar.pictures.length === 0
            width: 40
            height: 40
            kind: Awdl.pending.kind ?? "file"
            ink: Theme.text
        }
        Repeater {
            model: bar.pictures
            Thumb {
                required property string modelData
                required property int index
                width: 40
                height: 40
                x: index * 9
                z: -index
                rotation: index * 5
                kind: "photo"
                picture: modelData
            }
        }
    }
    Column {
        anchors.left: stack.right
        anchors.leftMargin: 12
        anchors.right: drop.left
        anchors.verticalCenter: parent.verticalCenter
        Label {
            width: parent.width
            text: Awdl.peers.count > 0 ? qsTr("Choose a device") : qsTr("Waiting for a device")
            color: Theme.accentText
            font.weight: Font.DemiBold
        }
        Label {
            width: parent.width
            text: [Awdl.pending.title, Awdl.pending.line].filter(Boolean).join(" · ")
            color: Theme.accentText
            opacity: 0.85
            font.pixelSize: Theme.small
        }
    }
    Btn {
        id: drop
        anchors.right: parent.right
        anchors.rightMargin: 10
        anchors.verticalCenter: parent.verticalCenter
        look: "quiet"
        tint: Theme.accentText
        picture: "close"
        hint: qsTr("Don’t send")
        onClicked: Awdl.call("unpick")
    }
}
