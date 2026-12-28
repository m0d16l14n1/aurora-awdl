// SPDX-License-Identifier: GPL-2.0-only
import QtQuick

// One line at the bottom that goes away by itself
Rectangle {
    id: toast
    property string text
    property var button: null

    function show(text: string, button: var) {
        toast.text = text;
        toast.button = button && button.label ? button : null;
        timer.interval = 3500 + text.length * 30 + (toast.button ? 2000 : 0);
        timer.restart();
    }

    readonly property bool open: timer.running
    readonly property real room: parent.width - 60
    // Beside a long text the button would leave no room to read it
    readonly property bool below: button !== null && words.implicitWidth > 2 * (room - action.width - 12)
    width: Math.min(parent.width - 32, row.implicitWidth + 28)
    height: Math.max(40, (below ? row.height - 6 : words.height) + 20)
    radius: 11
    color: Theme.dark ? "#eef1f6" : "#23262e"
    opacity: open ? 1 : 0
    visible: opacity > 0
    transform: Translate { y: toast.open ? 0 : 12; Behavior on y { NumberAnimation { duration: Theme.calm; easing.type: Easing.OutCubic } } }
    Behavior on opacity { NumberAnimation { duration: Theme.calm } }
    Accessible.role: Accessible.Notification
    Accessible.name: text

    Timer { id: timer; running: false }
    HoverHandler { onHoveredChanged: if (toast.open) timer.restart() }
    Grid {
        id: row
        anchors.centerIn: parent
        anchors.verticalCenterOffset: toast.below ? 3 : 0
        columns: toast.below ? 1 : 2
        columnSpacing: 12
        rowSpacing: 4
        verticalItemAlignment: Grid.AlignVCenter
        horizontalItemAlignment: toast.below ? Grid.AlignRight : Grid.AlignLeft
        Label {
            id: words
            objectName: "words"
            width: Math.min(implicitWidth, toast.room - (toast.button && !toast.below ? action.width + 12 : 0))
            text: toast.text
            color: Theme.dark ? "#15171c" : "#ffffff"
            wrapMode: Text.Wrap
            maximumLineCount: toast.below ? 5 : 3
        }
        Btn {
            id: action
            visible: toast.button !== null
            look: "quiet"
            implicitHeight: 28
            leftPadding: 8
            tint: Theme.dark ? "#1a62c4" : "#8cc2ff"
            font.weight: Font.DemiBold
            text: toast.button?.label ?? ""
            onClicked: {
                Awdl.call("notice", {key: toast.button.key, action: toast.button.action});
                timer.stop();
            }
        }
    }
}
