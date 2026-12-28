// SPDX-License-Identifier: GPL-2.0-only
import QtQuick

// Somebody would like to send something
Rectangle {
    id: card
    required property string key
    required property string sender
    required property string what
    required property string line
    required property string kind
    required property string picture
    required property bool trusted
    required property string fileKind
    required property string note

    implicitHeight: body.height + 28
    radius: Theme.radius
    color: Qt.tint(Theme.card, Theme.tint(Theme.accent, Theme.dark ? 0.12 : 0.08))
    border.width: 1
    border.color: Theme.tint(Theme.accent, 0.45)
    Accessible.role: Accessible.AlertMessage
    Accessible.name: `${sender}: ${what}`

    Column {
        id: body
        x: 14
        y: 14
        width: parent.width - 28
        spacing: 12
        Item {
            width: parent.width
            height: Math.max(thumb.height, words.height)
            Thumb {
                id: thumb
                width: card.picture ? 72 : 46
                height: width
                corner: 10
                kind: card.fileKind
                picture: card.picture
                ink: Theme.accent
            }
            Column {
                id: words
                anchors.left: thumb.right
                anchors.leftMargin: 12
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                spacing: 2
                Label {
                    width: parent.width
                    text: card.sender
                    font.weight: Font.DemiBold
                }
                Label {
                    width: parent.width
                    text: card.what
                    wrapMode: Text.Wrap
                    maximumLineCount: 2
                }
                Label {
                    width: parent.width
                    visible: text !== ""
                    text: card.line
                    color: Theme.soft
                    font.pixelSize: Theme.small
                }
                Label {
                    width: parent.width
                    visible: text !== ""
                    text: card.note
                    color: Theme.soft
                    font.pixelSize: Theme.small
                    wrapMode: Text.Wrap
                    maximumLineCount: 2
                }
            }
        }
        Row {
            anchors.right: parent.right
            spacing: 8
            Btn {
                text: qsTr("Decline")
                onClicked: Awdl.call("answer", {id: card.key, yes: false})
            }
            Btn {
                visible: !card.trusted
                text: qsTr("Accept & trust")
                hint: qsTr("Let %1 send without asking from now on").arg(card.sender)
                onClicked: Awdl.call("answer", {id: card.key, yes: true, trust: true})
            }
            Btn {
                look: "primary"
                text: qsTr("Accept")
                onClicked: Awdl.call("answer", {id: card.key, yes: true})
            }
        }
    }
}
