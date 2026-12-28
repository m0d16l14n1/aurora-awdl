// SPDX-License-Identifier: GPL-2.0-only
import QtQuick

// What it is on the left, what can be done on the right
Item {
    id: row
    property string title
    property string line
    property string picture
    default property alias tools: tools.data

    width: parent?.width ?? 0
    implicitHeight: Math.max(54, words.height + 22)

    Rectangle { // between two rows
        visible: row.y > 0
        x: 14
        width: parent.width - 28
        height: 1
        color: Theme.line
    }
    Icon {
        id: icon
        visible: row.picture !== ""
        name: row.picture
        x: 14
        size: 22
        color: Theme.soft
        anchors.verticalCenter: parent.verticalCenter
    }
    Column {
        id: words
        anchors.left: parent.left
        anchors.leftMargin: icon.visible ? 48 : 14
        anchors.right: tools.left
        anchors.rightMargin: 12
        anchors.verticalCenter: parent.verticalCenter
        spacing: 1
        Label {
            width: parent.width
            text: row.title
            font.weight: Font.Medium
        }
        Label {
            visible: text !== ""
            width: parent.width
            text: row.line
            color: Theme.soft
            font.pixelSize: Theme.small
            wrapMode: Text.WordWrap
            elide: Text.ElideNone
        }
    }
    Row {
        id: tools
        anchors.right: parent.right
        anchors.rightMargin: 12
        anchors.verticalCenter: parent.verticalCenter
        spacing: 6
    }
}
