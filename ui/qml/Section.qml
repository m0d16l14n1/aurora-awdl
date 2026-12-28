// SPDX-License-Identifier: GPL-2.0-only
import QtQuick

// A heading over a card of rows
Column {
    id: section
    property string title
    property string line
    default property alias rows: rows.data
    spacing: 6

    Label {
        x: 4
        text: section.title
        color: Theme.soft
        font.pixelSize: Theme.small
        font.weight: Font.DemiBold
    }
    Rectangle {
        width: parent.width
        height: rows.height
        radius: Theme.radius
        color: Theme.card
        border.width: 1
        border.color: Theme.line
        Column {
            id: rows
            width: parent.width
        }
    }
    Label {
        visible: text !== ""
        x: 4
        width: parent.width - 8
        text: section.line
        color: Theme.soft
        font.pixelSize: Theme.small
        wrapMode: Text.WordWrap
        elide: Text.ElideNone
    }
}
