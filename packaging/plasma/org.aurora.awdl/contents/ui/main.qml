/*
 * SPDX-License-Identifier: GPL-2.0-only
 * AWDL in Plasma's panel. What it shows is the program's own view, from the module that
 * aurora-awdl-ui installs; only the icon and the size are Plasma's.
 */

pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts

import org.kde.kirigami as Kirigami
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.plasmoid

import org.aurora.awdl as Aurora

PlasmoidItem {
    id: root

    readonly property var main: Aurora.Awdl.main
    readonly property bool ready: main.page === "ready"

    Plasmoid.icon: "org.aurora.Awdl-symbolic"
    Plasmoid.status: main.requests > 0 ? PlasmaCore.Types.NeedsAttentionStatus : PlasmaCore.Types.ActiveStatus
    toolTipMainText: "AWDL"
    toolTipTextFormat: Text.PlainText
    toolTipSubText: main.requests === 1 ? "1 request is waiting"
        : main.requests > 1 ? `${main.requests} requests are waiting`
        : main.running > 0 ? "Sending or receiving" : main.title
    switchWidth: Kirigami.Units.gridUnit * 14
    switchHeight: Kirigami.Units.gridUnit * 14

    // A panel can be dark while the programs are light
    Binding {
        target: Aurora.Theme
        property: "darkPanel"
        value: Kirigami.ColorUtils.brightnessForColor(Kirigami.Theme.backgroundColor) === Kirigami.ColorUtils.Dark
    }

    Connections {
        target: Aurora.Awdl
        function onChoose(folder, title, accept) { // the desktop's portal has no dialog
            chooser.setSource(Qt.resolvedUrl("choose.qml"), {title, acceptLabel: accept});
        }
        function onChosen() { root.expanded = true; } // now a device
    }
    Loader {
        id: chooser
        onLoaded: item.open()
        Connections {
            target: chooser.item
            function onFinished() { chooser.source = ""; }
        }
    }

    compactRepresentation: MouseArea {
        id: compact
        property bool wasOpen: false
        hoverEnabled: true
        acceptedButtons: Qt.LeftButton | Qt.MiddleButton
        onPressed: wasOpen = root.expanded
        onClicked: mouse => {
            if (mouse.button === Qt.MiddleButton)
                Aurora.Awdl.call("power", {on: !root.main.on});
            else
                root.expanded = !wasOpen;
        }

        Aurora.Icon {
            id: sign
            anchors.centerIn: parent
            size: Math.min(parent.width, parent.height)
            name: !root.ready || root.main.mode === "off" ? "mark-off" : "mark"
            color: !root.ready || root.main.mode === "off" ? Kirigami.Theme.textColor : Aurora.Theme.modeColor(root.main.mode)
            opacity: root.ready ? 1 : 0.45
            // While something goes to or fro
            SequentialAnimation on opacity {
                running: root.main.running > 0
                loops: Animation.Infinite
                onStopped: sign.opacity = Qt.binding(() => root.ready ? 1 : 0.45)
                NumberAnimation { to: 0.4; duration: 700; easing.type: Easing.InOutSine }
                NumberAnimation { to: 1; duration: 700; easing.type: Easing.InOutSine }
            }
        }
        Rectangle {
            visible: root.main.requests > 0
            width: Math.max(6, sign.width * 0.36)
            height: width
            radius: width / 2
            anchors.right: sign.right
            anchors.top: sign.top
            color: Aurora.Theme.warn
            border.width: 1
            border.color: Kirigami.Theme.backgroundColor
        }
        // Files dragged to the icon: open, so that they can be dropped on a device
        DropArea {
            anchors.fill: parent
            keys: ["text/uri-list"]
            onEntered: root.expanded = true
            onDropped: event => Aurora.Awdl.call("pick", {files: event.urls.map(String), add: true})
        }
    }

    fullRepresentation: Aurora.PanelView {
        place: "widget"
        shown: root.expanded || !root.compactRepresentationItem?.visible
        Layout.minimumWidth: 340
        Layout.minimumHeight: 380
        Layout.preferredWidth: implicitWidth
        Layout.preferredHeight: Math.max(400, Math.min(660, implicitHeight))
        onSettings: {
            root.expanded = false;
            Aurora.Awdl.launch(["--settings"]);
        }
    }
}
