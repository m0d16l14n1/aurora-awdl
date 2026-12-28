// SPDX-License-Identifier: GPL-2.0-only
pragma ComponentBehavior: Bound
import QtQml
import Qt.labs.platform as P
import org.aurora.awdl

// The icon by the clock on Windows. On Linux the core has its own (ui/core/src/desk.rs).
P.SystemTrayIcon {
    id: icon
    readonly property var tray: Awdl.tray
    readonly property string state: tray.icon ?? "off"
    property string last // the notification that is being shown

    visible: true
    tooltip: tray.tip ? `AWDL: ${tray.tip}` : "AWDL"
    icon.source: `image://awdl/${state === "off" ? "mark-off" : "mark"}/${state === "attention" ? "#f59e0b" : state === "known" ? "#1cb882"
        : state === "everyone" || state === "busy" ? "#3b92f6" : "#8d98a8"}`
    onActivated: reason => {
        if (reason !== P.SystemTrayIcon.Context)
            Awdl.call("tray", {id: `activate:${Math.round(geometry.x + geometry.width / 2)}:${Math.round(geometry.y)}`});
    }
    onMessageClicked: Awdl.call("notice", {key: last, action: ""})

    function say(note: var) {
        last = note.key;
        showMessage(note.title, note.body, P.SystemTrayIcon.NoIcon);
    }

    menu: P.Menu {
        id: menu
        property Instantiator entries: Instantiator {
            model: icon.tray.menu ?? []
            delegate: P.MenuItem {
                required property var modelData
                separator: !modelData.id
                text: (modelData.label ?? "").replace(/&/g, "&&")
                enabled: modelData.enabled ?? true
                checkable: modelData.check !== undefined
                checked: modelData.check ?? false
                onTriggered: Awdl.call("tray", {id: modelData.id})
            }
            onObjectAdded: (index, object) => menu.insertItem(index, object)
            onObjectRemoved: (index, object) => menu.removeItem(object)
        }
    }
}
