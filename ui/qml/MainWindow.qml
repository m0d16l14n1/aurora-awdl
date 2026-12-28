// SPDX-License-Identifier: GPL-2.0-only
import QtQuick

Window {
    id: window
    property string page: "main" // or "settings"
    readonly property bool seen: visible && visibility !== Window.Minimized

    function pairAsk(name: string, digits: string) { pair.ask(name, digits); }
    function pairEnd() { pair.page = ""; }

    width: 440
    height: 680
    minimumWidth: 372
    minimumHeight: 480
    title: "AWDL"
    color: Shell.glass ? "transparent" : Theme.window

    Item {
        id: pages
        anchors.fill: parent
        clip: true
        property real at: window.page === "settings" ? 1 : 0
        Behavior on at { NumberAnimation { duration: Theme.calm; easing.type: Easing.OutCubic } }

        PanelView {
            width: parent.width
            height: parent.height
            x: -pages.at * width * 0.25
            opacity: 1 - pages.at
            visible: opacity > 0
            enabled: window.page === "main"
            shown: window.seen && window.page === "main"
            onSettings: window.page = "settings"
        }
        Loader {
            width: parent.width
            height: parent.height
            x: (1 - pages.at) * width * 0.25
            opacity: pages.at
            visible: opacity > 0
            enabled: window.page === "settings"
            active: window.page === "settings" || pages.at > 0
            sourceComponent: SettingsPage {
                shown: window.active && window.page === "settings" && !pair.visible
                onBack: window.page = "main"
                onPairMac: pair.begin()
                // Its own messages: the main page does not show any while it is away
                Toast {
                    id: toast
                    anchors.horizontalCenter: parent.horizontalCenter
                    anchors.bottom: parent.bottom
                    anchors.bottomMargin: 18
                }
                Connections {
                    target: Awdl
                    enabled: window.page === "settings"
                    function onToast(text, button) { toast.show(text, button); }
                }
                // Closing the window keeps this page, but then nobody is looking at it
                readonly property bool looked: window.seen && window.page === "settings"
                function look(on: bool) { Awdl.call("view", {name: "settings", on: on, quiet: true}); }
                onLookedChanged: look(looked)
                Component.onCompleted: if (looked) look(true)
                Component.onDestruction: look(false)
            }
        }
    }
    PairDialog {
        id: pair
        anchors.fill: parent
    }
    Shortcut { sequences: [StandardKey.Close]; onActivated: window.close() }
    Shortcut { sequences: [StandardKey.Quit]; onActivated: Awdl.call("tray", {id: "quit"}) }
}
