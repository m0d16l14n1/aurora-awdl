// SPDX-License-Identifier: GPL-2.0-only
import QtQuick

// What a popup shows, with its own edge and corners
Rectangle {
    id: body
    property bool shown: false
    property real most: 640 // no higher than the screen has room for
    signal settings()

    implicitWidth: panel.implicitWidth
    implicitHeight: Math.min(most, Math.max(380, panel.implicitHeight))
    radius: Shell.roundPopups ? 14 : 0
    color: Shell.glass ? Theme.veil : Theme.window
    border.width: Shell.glass ? 0 : 1
    border.color: Theme.line

    PanelView {
        id: panel
        anchors.fill: parent
        place: "popup"
        shown: body.shown
        onSettings: body.settings()
    }
}
