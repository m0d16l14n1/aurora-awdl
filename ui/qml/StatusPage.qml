// SPDX-License-Identifier: GPL-2.0-only
import QtQuick

// Instead of the devices: AWDL is off, is starting, or cannot
Column {
    id: status
    property bool moving: true
    readonly property string page: Awdl.main.page
    spacing: 8

    Item {
        width: 96
        height: 96
        anchors.horizontalCenter: parent.horizontalCenter
        Repeater {
            model: status.page === "wait" ? 2 : 0
            Rectangle {
                id: wave
                required property int index
                anchors.centerIn: parent
                width: 84
                height: 84
                radius: 42
                color: "transparent"
                border.width: 2
                border.color: Theme.accent
                opacity: 0
                SequentialAnimation {
                    running: status.moving && status.visible && !Shell.still
                    loops: Animation.Infinite
                    PauseAnimation { duration: wave.index * 900 }
                    ParallelAnimation {
                        NumberAnimation { target: wave; property: "scale"; from: 0.8; to: 1.35; duration: 1800; easing.type: Easing.OutQuad }
                        NumberAnimation { target: wave; property: "opacity"; from: 0.6; to: 0; duration: 1800; easing.type: Easing.OutQuad }
                    }
                    PauseAnimation { duration: 900 - wave.index * 900 }
                }
            }
        }
        Rectangle {
            anchors.centerIn: parent
            width: 76
            height: 76
            radius: 38
            color: Theme.card
            border.width: 1
            border.color: Theme.line
            Icon {
                anchors.centerIn: parent
                size: 38
                name: ["problem", "retry", "refused"].includes(status.page) ? "problem" : status.page === "off" ? "mark-off" : "mark"
                color: status.page === "wait" ? Theme.accent : status.page === "off" ? Theme.faint : Theme.warn
            }
        }
    }
    Label {
        width: parent.width
        horizontalAlignment: Text.AlignHCenter
        text: Awdl.main.title
        font.pixelSize: Theme.large
        font.weight: Font.DemiBold
        wrapMode: Text.WordWrap
    }
    Label {
        width: parent.width
        horizontalAlignment: Text.AlignHCenter
        visible: text !== ""
        text: Awdl.main.line
        color: Theme.soft
        wrapMode: Text.WordWrap
        elide: Text.ElideNone
        lineHeight: 1.15
    }
    Item {
        width: 1
        height: 6
        visible: button.visible
    }
    Btn {
        id: button
        anchors.horizontalCenter: parent.horizontalCenter
        visible: ["off", "retry", "refused"].includes(status.page)
        enabled: Awdl.main.usable || status.page === "refused"
        look: "primary"
        text: status.page === "off" ? qsTr("Turn on") : status.page === "refused" ? qsTr("Allow…") : qsTr("Try again")
        onClicked: status.page === "refused" ? Awdl.call("allow") : Awdl.call("power", {on: true})
    }
}
