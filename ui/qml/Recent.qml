// SPDX-License-Identifier: GPL-2.0-only
import QtQuick

// What went to and fro
Column {
    id: recent
    property bool compact: false
    spacing: 6

    Item {
        width: parent.width
        height: 26
        Label {
            x: 4
            anchors.verticalCenter: parent.verticalCenter
            text: qsTr("Recent")
            color: Theme.soft
            font.pixelSize: Theme.small
            font.weight: Font.DemiBold
        }
        Btn {
            visible: Awdl.main.finished > 0
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            implicitHeight: 26
            leftPadding: 8
            look: "quiet"
            text: qsTr("Clear")
            font.pixelSize: Theme.small
            onClicked: Awdl.call("clear")
        }
    }
    Rectangle {
        width: parent.width
        height: rows.height + 6
        radius: Theme.radius
        color: Theme.card
        border.width: 1
        border.color: Theme.line
        Column {
            id: rows
            x: 1
            y: 3
            width: parent.width - 2
            Repeater {
                model: Awdl.transfers
                TransferRow {
                    width: rows.width
                    compact: recent.compact
                }
            }
        }
    }
}
