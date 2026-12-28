// SPDX-License-Identifier: GPL-2.0-only
import QtQuick

// One transfer: what, with whom, how far, and what can be done with it now
Item {
    id: row
    required property string key
    required property string title
    required property string line
    required property string tone
    required property bool incoming
    required property bool active
    required property real part
    required property string kind
    required property string picture
    required property bool saved
    required property bool again
    property bool compact: false
    readonly property color ink: incoming ? Theme.good : Theme.everyone

    implicitHeight: Math.max(58, words.implicitHeight + 18)

    HoverHandler { id: hover }
    Rectangle {
        anchors.fill: parent
        anchors.margins: 2
        radius: 9
        color: Theme.text
        opacity: hover.hovered ? 0.045 : 0
    }

    Thumb {
        id: thumb
        x: 10
        anchors.verticalCenter: parent.verticalCenter
        kind: row.kind
        picture: row.picture
        ink: row.active ? row.ink : Theme.soft
        Rectangle { // which way it went
            width: 18
            height: 18
            radius: 9
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            anchors.margins: -5
            color: row.active ? row.ink : row.tone === "bad" ? Theme.bad : Theme.dark ? "#363b47" : "#e3e6ec"
            border.width: 2
            border.color: Theme.card
            Icon {
                anchors.centerIn: parent
                size: 11
                name: row.tone === "bad" ? "close" : row.incoming ? "down" : "up"
                color: row.active || row.tone === "bad" ? Theme.card : Theme.soft
            }
        }
    }
    Column {
        id: words
        anchors.left: thumb.right
        anchors.leftMargin: 14
        anchors.right: actions.left
        anchors.rightMargin: 8
        anchors.verticalCenter: parent.verticalCenter
        anchors.verticalCenterOffset: row.active ? -3 : 0
        spacing: 1
        Label {
            width: parent.width
            text: row.title
            font.weight: Font.Medium
            elide: Text.ElideMiddle
        }
        Label {
            id: lineLabel
            width: parent.width
            text: row.line
            color: row.tone === "bad" ? Theme.bad : Theme.soft
            font.pixelSize: Theme.small
            font.features: {"tnum": 1}
            // What went wrong has to be read to the end
            wrapMode: row.tone === "bad" ? Text.WordWrap : Text.NoWrap
            maximumLineCount: row.tone === "bad" ? 3 : 1
        }
    }
    Row {
        id: actions
        anchors.right: parent.right
        anchors.rightMargin: 8
        anchors.verticalCenter: parent.verticalCenter
        spacing: 2
        Btn {
            visible: row.saved && !row.compact
            look: "quiet"; picture: "copy"; hint: qsTr("Copy")
            onClicked: Awdl.call("copy", {id: row.key})
        }
        Btn {
            visible: row.saved
            look: "quiet"; picture: "folder"; hint: qsTr("Show in folder")
            onClicked: Awdl.call("folder", {id: row.key})
        }
        Btn {
            visible: row.saved
            text: qsTr("Open")
            onClicked: Awdl.call("open", {id: row.key})
        }
        Btn {
            visible: row.again
            text: qsTr("Try again")
            onClicked: Awdl.call("retry", {id: row.key})
        }
        Btn {
            visible: row.active
            look: "quiet"; picture: "close"; hint: qsTr("Cancel")
            onClicked: Awdl.call("cancel", {id: row.key})
        }
    }
    Hint { text: row.line; shown: hover.hovered && lineLabel.truncated }
    Rectangle {
        visible: row.active
        anchors.left: thumb.right
        anchors.leftMargin: 14
        anchors.right: parent.right
        anchors.rightMargin: 14
        anchors.bottom: parent.bottom
        anchors.bottomMargin: 6
        height: 3
        radius: 1.5
        color: Theme.tint(row.ink, 0.2)
        Rectangle {
            height: parent.height
            radius: 1.5
            color: row.ink
            width: parent.width * Math.max(0, row.part)
            Behavior on width { NumberAnimation { duration: 300 } }
        }
    }
}
