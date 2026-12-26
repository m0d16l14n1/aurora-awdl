/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Native KDE Plasma 6 system tray popup for Aurora AWDL.
 */

pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts

import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.extras as PlasmaExtras
import org.kde.plasma.plasma5support as Plasma5Support
import org.kde.plasma.plasmoid

PlasmoidItem {
    id: root

    property var st: ({
        available: false,
        enabled: false,
        status: "unavailable",
        receive_mode: "off",
        receiving: false,
        name: "AWDL",
        trusted_count: 0,
        peers: [],
        offers: [],
        transfers: []
    })

    readonly property bool isOn: Boolean(st.enabled)
    // What was asked for: on, also while AWDL is still starting or trying again
    readonly property bool wanted: Boolean(st.wanted ?? st.enabled)
    readonly property string receiveMode: String(st.receive_mode || "off")
    // "until 14:32, then Known Devices Only", or "" where receiving has no time limit
    readonly property string timeLimit: !st.until ? "" : "until "
        + new Date(st.until * 1000).toLocaleTimeString(Qt.locale(), Locale.ShortFormat) + ", then "
        + ({ contacts: "Known Devices Only", everyone: "Everyone" }[st.lasting_mode] || "Off")
    readonly property bool hasOffers: (st.offers && st.offers.length > 0)
    readonly property var active: (st.transfers || []).filter(t => ["waiting", "sending", "receiving"].includes(t.state))
    readonly property bool hasActiveSend: active.some(t => t.direction === "out")
    readonly property bool hasActiveRecv: active.some(t => t.direction === "in")

    readonly property string visualState: {
        if (hasOffers) return "attention";
        if (!isOn) return "off";
        if (hasActiveSend || hasActiveRecv) return "transfer";
        if (receiveMode === "contacts") return "contacts";
        if (receiveMode === "everyone") return "everyone";
        return "on";
    }

    Plasmoid.status: (isOn || hasOffers) ? PlasmaCore.Types.ActiveStatus : PlasmaCore.Types.ActiveStatus
    toolTipMainText: "AWDL"
    toolTipTextFormat: Text.PlainText
    toolTipSubText: {
        if (!st.available) return st.detail || "Service unavailable";
        if (hasOffers) return st.offers.length + " incoming request(s)";
        if (!isOn) return !wanted ? "Off" : st.status === "starting" ? "Starting…" : st.detail || "Off";
        if (hasActiveSend && hasActiveRecv) return "Sending & Receiving";
        if (hasActiveSend) return "Sending…";
        if (hasActiveRecv) return "Receiving…";
        if (receiveMode === "contacts") return "On · Known Devices Only (" + (st.trusted_count || 0) + ")";
        if (receiveMode === "everyone") return ("On · Everyone " + timeLimit).trim();
        return "On · Receiving Off";
    }

    Plasma5Support.DataSource {
        id: execSource
        engine: "executable"
        connectedSources: []
        onNewData: (sourceName, data) => {
            const out = (data["stdout"] || "").trim();
            disconnectSource(sourceName);
            if (out.startsWith("{")) {
                try {
                    const parsed = JSON.parse(out);
                    if (parsed && parsed.error === undefined) {
                        root.st = parsed;
                    }
                } catch (e) {}
            }
        }
    }

    // Commands go through a shell: every word is quoted, since some come from devices nearby
    function command(words) {
        return ["/usr/bin/aurora-awdl-applet-ctl"].concat(words)
            .map(w => "'" + String(w).replace(/'/g, "'\\''") + "'").join(" ");
    }

    function runCtl(...words) {
        execSource.connectSource(command(words));
    }

    function size(n) {
        const units = ["B", "KB", "MB", "GB"];
        let i = 0;
        for (; n >= 1000 && i < 3; i++) n /= 1000;
        return n.toFixed(i ? 1 : 0) + " " + units[i];
    }

    // "photo.jpg" or "3 items"; a request has {name: ...} for each file, a transfer only the names
    function whatFiles(files) {
        const names = (files || []).map(f => typeof f === "string" ? f : f.name || "");
        return names.length === 1 && names[0] ? names[0] : names.length > 1 ? names.length + " items" : "Files";
    }

    function howFar(t) {
        if (t.state === "waiting") return "Waiting for them to accept…";
        const verb = t.direction === "in" ? "Receiving" : "Sending";
        if (t.total) return verb + " · " + size(t.done || 0) + " of " + size(t.total);
        return t.done ? verb + " · " + size(t.done) : verb + "…";
    }

    // One `aurora-awdl-applet-ctl wait` at a time: it ends when there is something new to show, so
    // nothing runs while nothing happens. While the popup is open it also looks for devices, and
    // progress in bytes counts as new.
    property string waiting: ""
    property int waitSerial: 0

    function watch() {
        const old = waiting;
        waitSerial += 1;
        waiting = command(["wait", st.rev || "none", expanded ? "open" : "closed", waitSerial]);
        if (old !== "") waitSource.disconnectSource(old);
        waitSource.connectSource(waiting);
    }

    Plasma5Support.DataSource {
        id: waitSource
        engine: "executable"
        connectedSources: []
        onNewData: (sourceName, data) => {
            if (sourceName !== root.waiting) return;
            root.waiting = "";
            disconnectSource(sourceName);
            let ok = false;
            try {
                const parsed = JSON.parse((data["stdout"] || "").trim());
                if (parsed && parsed.error === undefined) {
                    root.st = parsed;
                    ok = true;
                }
            } catch (e) {}
            // A pause after a failure, or a broken installation would start processes without end
            rewatch.interval = ok ? 50 : 10000;
            rewatch.restart();
        }
    }

    Timer {
        id: rewatch
        interval: 50
        running: true
        onTriggered: root.watch()
    }

    onExpandedChanged: watch()

    compactRepresentation: MouseArea {
        id: compactRoot
        Layout.minimumWidth: Kirigami.Units.iconSizes.small
        Layout.minimumHeight: Kirigami.Units.iconSizes.small
        hoverEnabled: true
        acceptedButtons: Qt.LeftButton | Qt.MiddleButton
        onClicked: mouse => {
            if (mouse.button === Qt.MiddleButton) {
                root.runCtl("set-enabled", root.wanted ? "0" : "1");
            } else {
                root.expanded = !root.expanded;
            }
        }

        Canvas {
            id: trayCanvas
            anchors.centerIn: parent
            width: Math.min(parent.width, parent.height)
            height: width
            property string stateKey: root.visualState
            property color textCol: Kirigami.Theme.textColor
            onStateKeyChanged: requestPaint()
            onTextColChanged: requestPaint()
            onWidthChanged: requestPaint()

            onPaint: {
                const ctx = getContext("2d");
                ctx.reset();
                const s = width;
                const cx = s * 0.5;
                const cy = s * 0.56;
                const lw = Math.max(1.5, s * 0.095);
                ctx.lineCap = "round";
                ctx.lineWidth = lw;

                const stKey = root.visualState;
                let outerCol = Qt.rgba(textCol.r, textCol.g, textCol.b, 0.92);
                let innerCol = outerCol;
                let dotCol = outerCol;
                if (stKey === "off") {
                    outerCol = Qt.rgba(textCol.r, textCol.g, textCol.b, 0.36);
                    innerCol = outerCol;
                    dotCol = outerCol;
                } else if (stKey === "everyone") {
                    outerCol = "#60a5fa";
                    innerCol = "#60a5fa";
                    dotCol = "#60a5fa";
                } else if (stKey === "contacts") {
                    outerCol = "#34d399";
                    innerCol = "#34d399";
                    dotCol = "#34d399";
                } else if (stKey === "transfer") {
                    outerCol = "#60a5fa";
                    innerCol = "#34d399";
                    dotCol = "#60a5fa";
                }

                // Outer arc
                ctx.strokeStyle = outerCol;
                ctx.beginPath();
                ctx.arc(cx, cy, s * 0.36, Math.PI * 1.15, Math.PI * 1.85);
                ctx.stroke();

                // Inner arc
                ctx.strokeStyle = innerCol;
                ctx.beginPath();
                ctx.arc(cx, cy, s * 0.21, Math.PI * 1.18, Math.PI * 1.82);
                ctx.stroke();

                // Center transfer stem / dot
                ctx.fillStyle = dotCol;
                ctx.beginPath();
                ctx.arc(cx, cy + s * 0.04, s * 0.08, 0, Math.PI * 2);
                ctx.fill();

                if (stKey === "off") {
                    ctx.strokeStyle = Qt.rgba(textCol.r, textCol.g, textCol.b, 0.65);
                    ctx.beginPath();
                    ctx.moveTo(s * 0.18, s * 0.18);
                    ctx.lineTo(s * 0.82, s * 0.82);
                    ctx.stroke();
                } else if (stKey === "attention") {
                    ctx.fillStyle = "#f59e0b";
                    ctx.beginPath();
                    ctx.arc(s * 0.78, s * 0.22, s * 0.15, 0, Math.PI * 2);
                    ctx.fill();
                }
            }
        }
    }

    fullRepresentation: PlasmaExtras.Representation {
        Layout.minimumWidth: Kirigami.Units.gridUnit * 20
        Layout.minimumHeight: Kirigami.Units.gridUnit * 16
        Layout.preferredWidth: Kirigami.Units.gridUnit * 22
        Layout.preferredHeight: Kirigami.Units.gridUnit * 20
        collapseMarginsHint: true

        header: PlasmaExtras.PlasmoidHeading {
            contentItem: RowLayout {
                spacing: Kirigami.Units.smallSpacing
                PlasmaComponents3.Switch {
                    checked: root.wanted
                    enabled: Boolean(root.st.available) || root.wanted
                    text: root.wanted ? "AWDL" : "AWDL Off"
                    onToggled: root.runCtl("set-enabled", checked ? "1" : "0")
                }
                Item { Layout.fillWidth: true }
                PlasmaComponents3.ToolButton {
                    icon.name: "edit-paste-symbolic"
                    enabled: root.isOn
                    PlasmaComponents3.ToolTip.text: "Send Clipboard (files, photo, URL, or text)"
                    PlasmaComponents3.ToolTip.visible: hovered
                    onClicked: {
                        root.expanded = false;
                        root.runCtl("send-clipboard");
                    }
                }
                PlasmaComponents3.ToolButton {
                    icon.name: "window-new-symbolic"
                    PlasmaComponents3.ToolTip.text: "Open AWDL Window"
                    PlasmaComponents3.ToolTip.visible: hovered
                    onClicked: {
                        root.expanded = false;
                        root.runCtl("open-app");
                    }
                }
            }
        }

        PlasmaComponents3.ScrollView {
            id: scroll
            anchors.fill: parent
            contentWidth: availableWidth

            ColumnLayout {
                x: Kirigami.Units.smallSpacing * 2
                width: scroll.availableWidth - 2 * x
                spacing: Kirigami.Units.smallSpacing

                // Receiving mode segmented row
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 4
                    visible: root.isOn
                    Repeater {
                        model: [
                            { id: "off", label: "Off" },
                            { id: "contacts", label: "Known" },
                            { id: "everyone", label: "Everyone" }
                        ]
                        delegate: PlasmaComponents3.Button {
                            required property var modelData
                            Layout.fillWidth: true
                            text: modelData.label
                            checkable: true
                            autoExclusive: true  // a click on the chosen one leaves it chosen
                            checked: root.receiveMode === modelData.id
                            onClicked: root.runCtl("set-mode", modelData.id)
                        }
                    }
                }

                PlasmaComponents3.CheckBox {
                    Layout.fillWidth: true
                    visible: root.isOn && root.receiveMode === "everyone"
                    checked: root.timeLimit !== ""
                    text: root.timeLimit !== "" ? "Only " + root.timeLimit : "Only for 10 minutes"
                    onToggled: root.runCtl("set-mode", "everyone", checked ? 600 : 0)
                }

                // Incoming offers
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 4
                    visible: root.hasOffers
                    Repeater {
                        model: root.st.offers || []
                        delegate: Rectangle {
                            required property var modelData
                            Layout.fillWidth: true
                            implicitHeight: offerCol.implicitHeight + 14
                            radius: Kirigami.Units.smallSpacing
                            color: Qt.rgba(Kirigami.Theme.highlightColor.r,
                                           Kirigami.Theme.highlightColor.g,
                                           Kirigami.Theme.highlightColor.b, 0.16)
                            ColumnLayout {
                                id: offerCol
                                anchors.fill: parent
                                anchors.margins: 7
                                spacing: 4
                                PlasmaComponents3.Label {
                                    Layout.fillWidth: true
                                    font.bold: true
                                    elide: Text.ElideRight
                                    textFormat: Text.PlainText
                                    text: (modelData.sender || "Nearby device") + " wants to share"
                                }
                                PlasmaComponents3.Label {
                                    Layout.fillWidth: true
                                    elide: Text.ElideMiddle
                                    textFormat: Text.PlainText
                                    text: root.whatFiles(modelData.files) + (modelData.total ? " · " + root.size(modelData.total) : "")
                                }
                                RowLayout {
                                    Layout.fillWidth: true
                                    spacing: 4
                                    PlasmaComponents3.Button {
                                        text: "Decline"
                                        onClicked: root.runCtl("answer", modelData.id, "decline")
                                    }
                                    Item { Layout.fillWidth: true }
                                    PlasmaComponents3.Button {
                                        text: "Accept"
                                        onClicked: root.runCtl("answer", modelData.id, "accept")
                                    }
                                    PlasmaComponents3.Button {
                                        text: "Trust"
                                        highlighted: true
                                        visible: !modelData.trusted
                                        onClicked: root.runCtl("answer", modelData.id, "trust")
                                    }
                                }
                            }
                        }
                    }
                }

                // What is on its way. The rows stay while the numbers in them change, or a click that
                // began on one Cancel button would end on the next
                Repeater {
                    model: root.active.length
                    delegate: ColumnLayout {
                        id: xferRow
                        required property int index
                        readonly property var t: root.active[index] || ({})
                        Layout.fillWidth: true
                        spacing: 2
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: Kirigami.Units.smallSpacing
                            Kirigami.Icon {
                                Layout.preferredWidth: Kirigami.Units.iconSizes.small
                                Layout.preferredHeight: Kirigami.Units.iconSizes.small
                                source: xferRow.t.direction === "in" ? "folder-download-symbolic" : "document-send-symbolic"
                            }
                            ColumnLayout {
                                Layout.fillWidth: true
                                spacing: 0
                                PlasmaComponents3.Label {
                                    Layout.fillWidth: true
                                    elide: Text.ElideMiddle
                                    textFormat: Text.PlainText
                                    text: root.whatFiles(xferRow.t.files) + (xferRow.t.direction === "in" ? " from " : " to ") + (xferRow.t.peer || "")
                                }
                                PlasmaComponents3.Label {
                                    Layout.fillWidth: true
                                    elide: Text.ElideRight
                                    opacity: 0.7
                                    font.pointSize: Kirigami.Theme.smallFont.pointSize
                                    text: root.howFar(xferRow.t)
                                }
                            }
                            PlasmaComponents3.ToolButton {
                                property string aimed: ""
                                icon.name: "dialog-cancel-symbolic"
                                PlasmaComponents3.ToolTip.text: "Cancel"
                                PlasmaComponents3.ToolTip.visible: hovered
                                onPressed: aimed = xferRow.t.id || ""
                                onClicked: if (aimed !== "" && aimed === xferRow.t.id) root.runCtl("cancel", aimed)
                            }
                        }
                        PlasmaComponents3.ProgressBar {
                            Layout.fillWidth: true
                            from: 0; to: 1
                            indeterminate: !xferRow.t.total || xferRow.t.state === "waiting"
                            value: xferRow.t.total ? (xferRow.t.done || 0) / xferRow.t.total : 0
                        }
                    }
                }

                PlasmaComponents3.Label {
                    visible: !root.st.available || (root.wanted && !root.isOn)
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    opacity: 0.75
                    textFormat: Text.PlainText
                    text: root.st.detail || "AWDL service is not running."
                }

                PlasmaComponents3.Label {
                    visible: root.isOn
                    text: "Nearby Devices"
                    font.bold: true
                    opacity: 0.75
                    font.pointSize: Kirigami.Theme.smallFont.pointSize
                }

                PlasmaExtras.PlaceholderMessage {
                    Layout.fillWidth: true
                    Layout.topMargin: Kirigami.Units.largeSpacing
                    visible: root.isOn && peerList.count === 0
                    iconName: "network-wireless-symbolic"
                    text: "Looking for nearby devices…"
                    explanation: "On iPhone or iPad, set AirDrop to Everyone for 10 Minutes to receive."
                }

                Repeater {
                    id: peerList
                    model: root.isOn ? (root.st.peers || []).length : 0
                    delegate: PlasmaComponents3.ItemDelegate {
                        id: peerRow
                        required property int index
                        readonly property var peer: (root.st.peers || [])[index] || ({})
                        property string aimed: ""
                        Layout.fillWidth: true

                        onPressed: aimed = peer.id || ""
                        onClicked: {
                            if (aimed === "" || aimed !== peer.id) return;
                            root.expanded = false;
                            root.runCtl("send-to", aimed);
                        }

                        contentItem: RowLayout {
                            spacing: Kirigami.Units.smallSpacing
                            Kirigami.Icon {
                                Layout.preferredWidth: Kirigami.Units.iconSizes.medium
                                Layout.preferredHeight: Kirigami.Units.iconSizes.medium
                                source: peerRow.peer.kind === "phone" ? "smartphone"
                                      : peerRow.peer.kind === "tablet" ? "tablet"
                                      : "computer-laptop"
                            }
                            ColumnLayout {
                                Layout.fillWidth: true
                                spacing: 1
                                PlasmaComponents3.Label {
                                    Layout.fillWidth: true
                                    elide: Text.ElideRight
                                    textFormat: Text.PlainText
                                    text: peerRow.peer.name || "Apple device"
                                }
                                PlasmaComponents3.Label {
                                    Layout.fillWidth: true
                                    elide: Text.ElideRight
                                    opacity: 0.7
                                    font.pointSize: Kirigami.Theme.smallFont.pointSize
                                    textFormat: Text.PlainText
                                    text: peerRow.peer.model || "Click to send files"
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
