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
    readonly property string receiveMode: String(st.receive_mode || "off")
    readonly property bool hasOffers: (st.offers && st.offers.length > 0)
    readonly property bool hasActiveSend: {
        if (!st.transfers) return false;
        for (let i = 0; i < st.transfers.length; i++) {
            const t = st.transfers[i];
            if (t.direction === "out" && (t.state === "waiting" || t.state === "sending")) return true;
        }
        return false;
    }
    readonly property bool hasActiveRecv: {
        if (!st.transfers) return false;
        for (let i = 0; i < st.transfers.length; i++) {
            const t = st.transfers[i];
            if (t.direction === "in" && t.state === "receiving") return true;
        }
        return false;
    }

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
        if (!isOn) return "Off";
        if (hasActiveSend && hasActiveRecv) return "Sending & Receiving";
        if (hasActiveSend) return "Sending…";
        if (hasActiveRecv) return "Receiving…";
        if (receiveMode === "contacts") return "On · Known Devices Only (" + (st.trusted_count || 0) + ")";
        if (receiveMode === "everyone") return "On · Everyone";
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

    function peerTransfers(peerName) {
        let outT = null, inT = null;
        const list = st.transfers || [];
        for (let i = 0; i < list.length; i++) {
            const t = list[i];
            if (t.peer !== peerName) continue;
            if (t.direction === "out") {
                if (!outT || t.state === "sending" || t.state === "waiting") outT = t;
            } else {
                if (!inT || t.state === "receiving") inT = t;
            }
        }
        return { outT: outT, inT: inT };
    }

    // One `aurora-awdl-applet-ctl wait` at a time: it ends when there is something new to show, so
    // nothing runs while nothing happens. Progress in bytes only counts while the popup is open.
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

    onExpandedChanged: {
        if (isOn) runCtl("browse", expanded ? "1" : "0");
        watch();
    }

    compactRepresentation: MouseArea {
        id: compactRoot
        Layout.minimumWidth: Kirigami.Units.iconSizes.small
        Layout.minimumHeight: Kirigami.Units.iconSizes.small
        hoverEnabled: true
        acceptedButtons: Qt.LeftButton | Qt.MiddleButton
        onClicked: mouse => {
            if (mouse.button === Qt.MiddleButton) {
                root.runCtl("set-enabled", root.isOn ? "0" : "1");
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
                    checked: root.isOn
                    enabled: Boolean(root.st.available)
                    text: root.isOn ? "AWDL" : "AWDL Off"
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

        ColumnLayout {
            anchors.fill: parent
            anchors.margins: Kirigami.Units.smallSpacing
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
                        checked: root.receiveMode === modelData.id
                        onClicked: root.runCtl("set-mode", modelData.id)
                    }
                }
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

            PlasmaComponents3.Label {
                visible: !root.st.available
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

            PlasmaComponents3.ScrollView {
                Layout.fillWidth: true
                Layout.fillHeight: true
                visible: root.isOn

                ListView {
                    id: peerList
                    model: root.st.peers || []
                    spacing: 4
                    clip: true

                    PlasmaExtras.PlaceholderMessage {
                        anchors.centerIn: parent
                        width: parent.width - Kirigami.Units.largeSpacing * 2
                        visible: peerList.count === 0
                        iconName: "network-wireless-symbolic"
                        text: "Looking for nearby devices…"
                        explanation: "On iPhone or iPad, set AirDrop to Everyone for 10 Minutes to receive."
                    }

                    delegate: PlasmaComponents3.ItemDelegate {
                        required property var modelData
                        width: peerList.width
                        readonly property var xfers: root.peerTransfers(modelData.name || "")
                        readonly property bool outBusy: Boolean(xfers.outT && (xfers.outT.state === "sending" || xfers.outT.state === "waiting"))
                        readonly property bool inBusy: Boolean(xfers.inT && xfers.inT.state === "receiving")

                        onClicked: {
                            root.expanded = false;
                            root.runCtl("send-to", modelData.id);
                        }

                        contentItem: ColumnLayout {
                            spacing: 3
                            RowLayout {
                                Layout.fillWidth: true
                                spacing: Kirigami.Units.smallSpacing
                                Kirigami.Icon {
                                    Layout.preferredWidth: Kirigami.Units.iconSizes.medium
                                    Layout.preferredHeight: Kirigami.Units.iconSizes.medium
                                    source: modelData.kind === "phone" ? "smartphone"
                                          : modelData.kind === "tablet" ? "tablet"
                                          : "computer-laptop"
                                }
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 1
                                    PlasmaComponents3.Label {
                                        Layout.fillWidth: true
                                        elide: Text.ElideRight
                                        textFormat: Text.PlainText
                                        text: modelData.name || "Apple device"
                                    }
                                    PlasmaComponents3.Label {
                                        Layout.fillWidth: true
                                        elide: Text.ElideRight
                                        opacity: 0.7
                                        font.pointSize: Kirigami.Theme.smallFont.pointSize
                                        textFormat: Text.PlainText
                                        text: {
                                            let parts = [];
                                            if (outBusy) {
                                                const pct = xfers.outT.total ? Math.round(100 * (xfers.outT.done || 0) / xfers.outT.total) : 0;
                                                parts.push(xfers.outT.state === "waiting" ? "↑ Waiting…" : ("↑ " + pct + "%"));
                                            }
                                            if (inBusy) {
                                                const pct = xfers.inT.total ? Math.round(100 * (xfers.inT.done || 0) / xfers.inT.total) : 0;
                                                parts.push("↓ " + pct + "%");
                                            }
                                            return parts.length ? parts.join("  ·  ") : (modelData.model || "Click to send files");
                                        }
                                    }
                                }
                            }
                            PlasmaComponents3.ProgressBar {
                                Layout.fillWidth: true
                                visible: outBusy
                                from: 0; to: 1
                                indeterminate: outBusy && xfers.outT.state === "waiting"
                                value: (outBusy && xfers.outT.total) ? ((xfers.outT.done || 0) / xfers.outT.total) : 0
                            }
                            PlasmaComponents3.ProgressBar {
                                Layout.fillWidth: true
                                visible: inBusy
                                from: 0; to: 1
                                value: (inBusy && xfers.inT.total) ? ((xfers.inT.done || 0) / xfers.inT.total) : 0
                            }
                        }
                    }
                }
            }
        }
    }
}
