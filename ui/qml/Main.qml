// SPDX-License-Identifier: GPL-2.0-only
import QtQml
import QtQuick

// The program: makes its windows when they are wanted and gives them up some time after
QtObject {
    id: app
    property Window window: null
    property Window popup: null
    property var tray: null
    property var chooser: null
    readonly property bool focused: (window?.active ?? false) || (popup?.active ?? false)
    onFocusedChanged: Awdl.call("focus", {on: focused})

    function make(file: string, properties: var): var {
        const component = Qt.createComponent(Qt.resolvedUrl(file));
        const made = component.status === Component.Ready ? component.createObject(app, properties ?? {}) : null;
        if (!made) console.warn(file, component.errorString());
        return made;
    }

    function openWindow(page: string, token: string) {
        popup?.hide();
        if (!window) {
            window = make("MainWindow.qml");
        }
        window.page = page === "settings" ? page : "main";
        Shell.show(window, "window", token, true);
    }

    function openPopup(x: var, y: var, token: string, activate: bool) {
        if (Shell.popup === "none") return openWindow("main", token);
        if (!popup) {
            popup = make(Shell.popup === "layer" ? "LayerPopup.qml" : "PlainPopup.qml");
            if (!popup) return openWindow("main", token);
            popup.settings.connect(() => openWindow("settings", ""));
        } else if (activate && (popup.active || Date.now() - closedAt < 250)) {
            // The second click on the icon; the first part of it already took the focus away. One that
            // opened by itself for a request never had the focus: the click is for looking at it.
            return popup.hide();
        }
        if (activate) openedAt = Date.now();
        popup.clickX = x ?? -1;
        popup.clickY = y ?? -1;
        popup.place();
        Shell.show(popup, "popup", token, activate);
    }
    property real openedAt: 0
    property real closedAt: 0

    function choose(folder: bool, title: string, accept: string) {
        chooser?.destroy();
        chooser = make(folder ? "FolderChooser.qml" : "Chooser.qml", {title, acceptLabel: accept});
        if (!chooser) return;
        if (window?.visible) chooser.parentWindow = window;
        chooser.finished.connect(() => { chooser.destroy(); chooser = null; });
        chooser.open();
    }

    property Connections core: Connections {
        target: Awdl
        function onWindow(page, x, y, token) {
            if (page === "popup") app.openPopup(x, y, token, true);
            else app.openWindow(page, token);
        }
        function onChoose(folder, title, accept) { app.choose(folder, title, accept); }
        function onChosen() {
            if (!app.window?.visible) app.openPopup(app.popup?.clickX, app.popup?.clickY, "", true);
        }
        function onPair(name, digits) {
            app.openWindow("settings", "");
            app.window.pairAsk(name, digits);
        }
        function onPairEnd() { app.window?.pairEnd(); }
        function onQuit() { Qt.quit(); }
        // Only on Windows: on Linux the desktop shows them
        function onNotify(note) {
            if (note.urgent) app.openPopup(undefined, undefined, "", false);
            else app.tray?.say(note);
        }
        function onUnnotify(key) {
            if (app.popup?.visible && !app.popup.active && Awdl.offers.count === 0) app.popup.hide();
        }
    }
    property Connections popupState: Connections {
        target: app.popup
        function onActiveChanged() {
            if (app.popup.active || Shell.keep) return;
            if (Awdl.windows && app.popup.visible && Date.now() - app.openedAt < 400) {
                // Nobody clicks elsewhere that fast: another program came to the front by itself
                app.popup.requestActivate();
            } else {
                app.closedAt = Date.now();
                app.popup.hide();
            }
        }
        function onVisibleChanged() { app.rest.restart(); }
    }
    property Connections windowState: Connections {
        target: app.window
        function onVisibleChanged() { app.rest.restart(); }
    }
    // Nobody has looked for a while: the memory of the windows is of better use elsewhere
    property Timer rest: Timer {
        interval: 45000
        onTriggered: {
            if (app.chooser) return restart(); // its dialog belongs to one of them
            if (app.window && !app.window.visible) { app.window.destroy(); app.window = null; }
            if (app.popup && !app.popup.visible) { app.popup.destroy(); app.popup = null; }
            if (!app.window && !app.popup) app.trim.start();
        }
    }
    // destroy() only deletes them after this turn of the event loop
    property Timer trim: Timer {
        interval: 500
        onTriggered: if (!app.window && !app.popup) Shell.trim()
    }

    Component.onCompleted: if (Awdl.windows) tray = make("WinTray.qml")
}
