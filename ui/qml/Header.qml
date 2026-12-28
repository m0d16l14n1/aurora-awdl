// SPDX-License-Identifier: GPL-2.0-only
import QtQuick

// The sign, what is so in two lines, and the switch
Item {
    id: header
    readonly property bool ready: Awdl.main.page === "ready"
    readonly property color ink: ready ? Theme.modeColor(Awdl.main.mode) : Theme.faint

    implicitHeight: Math.max(sign.height, words.height)

    Rectangle {
        id: sign
        width: 42
        height: 42
        radius: 21
        anchors.verticalCenter: parent.verticalCenter
        color: Theme.tint(header.ink, 0.16)
        Behavior on color { ColorAnimation { duration: Theme.calm } }
        Icon {
            anchors.centerIn: parent
            name: Awdl.main.on && Awdl.main.mode !== "off" ? "mark" : "mark-off"
            size: 25
            color: header.ink
        }
    }
    Column {
        id: words
        anchors.left: sign.right
        anchors.leftMargin: 12
        anchors.right: power.left
        anchors.rightMargin: 12
        anchors.verticalCenter: parent.verticalCenter
        spacing: 1
        Label {
            width: parent.width
            text: header.ready ? Awdl.main.title : "AWDL"
            font.weight: Font.DemiBold
        }
        Label {
            width: parent.width
            visible: text !== ""
            text: header.ready ? Awdl.main.line : Awdl.main.name
            color: Theme.soft
            font.pixelSize: Theme.small
            wrapMode: Text.WordWrap
            maximumLineCount: 2
        }
    }
    Toggle {
        id: power
        anchors.right: parent.right
        anchors.verticalCenter: parent.verticalCenter
        text: "AWDL"
        on: Awdl.main.on
        enabled: Awdl.main.usable
        onAsked: on => Awdl.call("power", {on})
    }
}
