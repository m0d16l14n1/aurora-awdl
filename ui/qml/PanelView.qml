// SPDX-License-Identifier: GPL-2.0-only
import QtQuick
import QtQuick.Templates as T

// The program itself: who may send, who is there, what asks, what goes. The window, the popup at
// the panel and Plasma's widget all show this.
Item {
    id: view
    property bool shown: false        // somebody sees it: only then it looks for devices and moves
    property string place: "window"   // "window", "popup" or "widget"
    readonly property bool compact: place !== "window"
    readonly property bool ready: Awdl.main.page === "ready"
    readonly property bool wide: width >= 760 && Awdl.transfers.count > 0
    readonly property real gap: compact ? 14 : 18
    signal settings()

    implicitWidth: 384
    implicitHeight: flick.y + bottom.height + (ready ? content.height : status.height + 48)

    function look(on: bool) { Awdl.call("view", {name: place, on}); }
    onShownChanged: look(shown)
    Component.onCompleted: if (shown) look(true)
    Component.onDestruction: if (shown) look(false)

    Header {
        id: header
        x: view.gap
        y: view.gap
        width: parent.width - 2 * view.gap
    }
    ModePicker {
        id: modes
        visible: view.ready
        anchors.horizontalCenter: parent.horizontalCenter
        y: header.y + header.height + 14
        width: Math.min(parent.width - 2 * view.gap, 560)
    }

    Flickable {
        id: flick
        y: view.ready ? modes.y + modes.height + 12 : header.y + header.height + 12
        width: parent.width
        height: Math.max(0, parent.height - bottom.height - y)
        visible: view.ready
        contentHeight: content.height
        boundsBehavior: Flickable.StopAtBounds
        clip: true
        T.ScrollBar.vertical: Scroll {}

        Item {
            id: content
            width: flick.width
            height: view.wide ? Math.max(offers.height + field.height, recent.height + 8)
                              : offers.height + field.height + (recent.visible ? recent.height + 8 : 0)
            readonly property real side: view.wide ? Math.round(width * 0.54) : width

            Column {
                id: offers
                x: view.gap
                width: content.side - 2 * view.gap
                spacing: 10
                Repeater {
                    model: Awdl.offers
                    OfferCard { width: offers.width }
                }
            }
            DeviceField {
                id: field
                y: offers.height
                width: content.side
                // In a window it takes the room that nothing else needs
                height: Math.max(implicitHeight, view.compact ? 0 : flick.height - offers.height
                                 - (recent.visible && !view.wide ? recent.height + 8 : 0))
                moving: view.shown
            }
            Recent {
                id: recent
                visible: Awdl.transfers.count > 0
                compact: view.width < 420
                x: view.wide ? content.side : view.gap
                y: view.wide ? 0 : field.y + field.height
                width: parent.width - x - view.gap
            }
        }
    }
    // There is more above or below
    Rectangle {
        y: flick.y
        width: parent.width
        height: 1
        color: Theme.line
        visible: flick.visible && flick.contentY > 1
    }
    Rectangle {
        y: flick.y + flick.height - 1
        width: parent.width
        height: 1
        color: Theme.line
        visible: flick.visible && flick.contentHeight - flick.contentY > flick.height + 1
    }
    StatusPage {
        id: status
        visible: !view.ready
        moving: view.shown
        width: Math.min(parent.width - 56, 380)
        anchors.horizontalCenter: parent.horizontalCenter
        y: flick.y + Math.max(8, (flick.height - height) / 2 - 8)
    }

    // Files dropped beside the devices wait until one is chosen
    DropArea {
        id: drop
        anchors.fill: parent
        z: -1
        enabled: view.ready
        keys: ["text/uri-list"]
        onDropped: event => {
            event.acceptProposedAction();
            Awdl.call("pick", {files: event.urls.map(String), add: true});
        }
    }
    Rectangle {
        anchors.fill: parent
        anchors.margins: 5
        visible: drop.containsDrag
        radius: Theme.radius
        color: Theme.tint(Theme.accent, 0.08)
        border.width: 2
        border.color: Theme.accent
    }

    Item {
        id: bottom
        width: parent.width
        height: view.ready ? (pending.shown ? 62 : buttons.height) + 2 * view.gap - 6 : buttons.height + 2 * view.gap - 6
        anchors.bottom: parent.bottom

        PendingBar {
            id: pending
            readonly property bool shown: view.ready && Awdl.pending.count > 0
            x: view.gap
            width: parent.width - 2 * view.gap
            anchors.verticalCenter: parent.verticalCenter
            opacity: shown ? 1 : 0
            visible: opacity > 0
            scale: shown ? 1 : 0.97
            Behavior on opacity { NumberAnimation { duration: Theme.quick } }
            Behavior on scale { NumberAnimation { duration: Theme.calm; easing.type: Easing.OutCubic } }
        }
        Item {
            id: buttons
            visible: !pending.shown
            x: view.gap
            width: parent.width - 2 * view.gap
            height: gear.implicitHeight
            anchors.verticalCenter: parent.verticalCenter
            Row {
                visible: view.ready
                spacing: 8
                Btn {
                    text: qsTr("Choose files")
                    picture: "plus"
                    onClicked: Awdl.call("choose", {})
                }
                Btn {
                    text: qsTr("Paste")
                    picture: "clipboard"
                    hint: qsTr("Send what is on the clipboard")
                    onClicked: Awdl.paste()
                }
            }
            Btn {
                id: gear
                anchors.right: parent.right
                look: "quiet"
                picture: "settings"
                hint: qsTr("Settings")
                onClicked: view.settings()
            }
        }
    }

    Toast {
        id: toast
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.bottom: bottom.top
        anchors.bottomMargin: 4
    }
    Connections {
        target: Awdl
        enabled: view.shown
        function onToast(text, button) { toast.show(text, button); }
    }
    Shortcut { sequences: [StandardKey.Paste]; enabled: view.shown && view.ready; onActivated: Awdl.paste() }
    Shortcut { sequences: [StandardKey.Open]; enabled: view.shown && view.ready; onActivated: Awdl.call("choose", {}) }
    Shortcut { sequences: [StandardKey.Preferences, "Ctrl+,"]; enabled: view.shown; onActivated: view.settings() }
    Shortcut {
        sequence: "Escape"
        enabled: view.shown && Awdl.pending.count > 0
        onActivated: Awdl.call("unpick")
    }
}
