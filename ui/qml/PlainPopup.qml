// SPDX-License-Identifier: GPL-2.0-only
import QtQuick

// The popup on Windows and X11: a window without a frame, at the clock or where the click was
Window {
    id: popup
    property int clickX: -1
    property int clickY: -1
    signal settings()

    flags: Qt.Tool | Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint | Qt.NoDropShadowWindowHint
    color: "transparent"
    title: "AWDL"
    width: 384
    height: 380
    function place() { Shell.place(popup, clickX, clickY); }
    // After what is inside has found its size, not in the middle of that: some platforms draw at
    // once when a window changes
    function fit() {
        popup.width = body.implicitWidth;
        popup.height = body.implicitHeight;
        place();
    }

    PopupBody {
        id: body
        anchors.fill: parent
        shown: popup.visible
        most: Math.min(640, popup.Screen.desktopAvailableHeight - 24)
        onImplicitWidthChanged: Qt.callLater(popup.fit)
        onImplicitHeightChanged: Qt.callLater(popup.fit)
        onSettings: popup.settings()
    }
    Shortcut { sequence: "Escape"; enabled: Awdl.pending.count === 0; onActivated: popup.hide() }
}
