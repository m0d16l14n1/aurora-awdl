// SPDX-License-Identifier: GPL-2.0-only
import QtQuick

// Pairing a Mac for the clipboard: first the command for the Mac, then the number to compare
Item {
    id: dialog
    property string page: "" // "", "how" or "number"
    property string name
    property string digits
    readonly property string command: "curl -fsSL https://raw.githubusercontent.com/m0d16l14n1/aurora-awdl/main/mac/install.sh | bash"

    function begin() {
        page = "how";
        Awdl.call("helper", {do: "pair_open"});
    }
    function ask(name: string, digits: string) {
        dialog.name = name;
        dialog.digits = digits;
        page = "number";
    }
    function answer(yes: bool) {
        Awdl.call("helper", {do: "pair_answer", yes});
        page = yes ? "how" : "";
        if (!yes) Awdl.call("helper", {do: "pair_close"});
    }
    function close() {
        if (page === "number") return answer(false);
        page = "";
        Awdl.call("helper", {do: "pair_close"});
    }

    visible: page !== ""
    Shortcut { sequence: "Escape"; enabled: dialog.visible; onActivated: dialog.close() }
    Rectangle {
        anchors.fill: parent
        color: "#000000"
        opacity: 0.5
        MouseArea {
            anchors.fill: parent
            hoverEnabled: true
            onWheel: {}
        }
    }
    Rectangle {
        anchors.centerIn: parent
        width: Math.min(parent.width - 40, 420)
        height: body.height + 40
        radius: 16
        color: Theme.card
        border.width: 1
        border.color: Theme.line
        Column {
            id: body
            x: 20
            y: 20
            width: parent.width - 40
            spacing: 12
            Label {
                width: parent.width
                text: dialog.page === "number" ? qsTr("Pair with “%1”?").arg(dialog.name) : qsTr("Pair a Mac")
                font.pixelSize: Theme.large
                font.weight: Font.DemiBold
                wrapMode: Text.Wrap
                maximumLineCount: 2
            }
            Label {
                width: parent.width
                color: Theme.soft
                wrapMode: Text.WordWrap
                elide: Text.ElideNone
                text: dialog.page === "number" ? qsTr("Does the Mac show the same number?")
                    : qsTr("On the Mac, in the same network as this computer, open Terminal and run this. It installs the helper and finds this computer; then both show a number to compare.")
            }
            Label {
                visible: dialog.page === "number"
                anchors.horizontalCenter: parent.horizontalCenter
                text: dialog.digits.replace(/(...)(?=.)/g, "$1 ")
                font.pixelSize: Theme.unit * 2.6
                font.weight: Font.DemiBold
                font.features: {"tnum": 1}
                font.letterSpacing: 3
            }
            Rectangle {
                visible: dialog.page === "how"
                width: parent.width
                height: line.height + 20
                radius: 9
                color: Theme.raised
                Label {
                    id: line
                    x: 10
                    y: 10
                    width: parent.width - 20
                    text: dialog.command
                    wrapMode: Text.WrapAnywhere
                    elide: Text.ElideNone
                    font.family: "monospace"
                    font.pixelSize: Theme.small
                }
            }
            Row {
                anchors.right: parent.right
                spacing: 8
                Btn {
                    text: dialog.page === "number" ? qsTr("No") : qsTr("Close")
                    onClicked: dialog.close()
                }
                Btn {
                    look: "primary"
                    text: dialog.page === "number" ? qsTr("Yes, pair") : qsTr("Copy the command")
                    onClicked: dialog.page === "number" ? dialog.answer(true) : Awdl.call("copy_text", {text: dialog.command})
                }
            }
        }
    }
}
