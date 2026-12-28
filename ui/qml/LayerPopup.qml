// SPDX-License-Identifier: GPL-2.0-only
import QtQuick
import org.kde.layershell as LayerShell

// The popup on Wayland, where a window cannot say where it wants to be, but a layer can. Loaded
// only if the desktop and the installation have that (Shell.popup).
Window {
    id: popup
    property int clickX: -1
    property int clickY: -1
    signal settings()

    // The corner of the click: a panel can be on any side
    readonly property bool low: clickY >= 0 && clickY > Screen.virtualY + Screen.height / 2
    readonly property bool left: clickX >= 0 && clickX < Screen.virtualX + Screen.width / 3
    function place() {}

    LayerShell.Window.scope: "aurora-awdl-popup"
    LayerShell.Window.layer: LayerShell.Window.LayerTop
    LayerShell.Window.anchors: (low ? LayerShell.Window.AnchorBottom : LayerShell.Window.AnchorTop)
                             | (left ? LayerShell.Window.AnchorLeft : LayerShell.Window.AnchorRight)
    LayerShell.Window.margins.top: 8
    LayerShell.Window.margins.bottom: 8
    LayerShell.Window.margins.left: 8
    LayerShell.Window.margins.right: 8
    LayerShell.Window.keyboardInteractivity: LayerShell.Window.KeyboardInteractivityOnDemand
    LayerShell.Window.wantsToBeOnActiveScreen: true

    color: "transparent"
    title: "AWDL"
    width: 384
    height: 380
    // After what is inside has found its size, not in the middle of that
    function fit() {
        popup.width = body.implicitWidth;
        popup.height = body.implicitHeight;
    }

    PopupBody {
        id: body
        anchors.fill: parent
        shown: popup.visible
        most: Math.min(640, popup.Screen.height - 80)
        onImplicitWidthChanged: Qt.callLater(popup.fit)
        onImplicitHeightChanged: Qt.callLater(popup.fit)
        onSettings: popup.settings()
    }
    Shortcut { sequence: "Escape"; enabled: Awdl.pending.count === 0; onActivated: popup.hide() }
}
