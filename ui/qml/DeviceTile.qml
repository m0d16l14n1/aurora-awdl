// SPDX-License-Identifier: GPL-2.0-only
import QtQuick
import QtQuick.Templates as T

// A device nearby. Click: send what waits, or choose files. Files can be dropped on it.
T.AbstractButton {
    id: tile
    required property string key
    required property string name
    required property string kind
    required property string line
    required property string tone
    required property string hint
    required property bool ready
    required property var model // "out" and "in" are words of the language

    readonly property real outPart: model.out
    readonly property real inPart: model.in
    readonly property bool busy: outPart >= 0 || inPart >= 0
    readonly property bool aimed: drop.containsDrag || (hovered && Awdl.pending.count > 0)
    property real circle: 68

    implicitWidth: 104
    implicitHeight: circle + 12 + nameLabel.height + lineLabel.height + 8
    hoverEnabled: true
    Accessible.name: qsTr("Send to %1").arg(name)
    Accessible.description: hint ? line + ". " + hint : line
    onClicked: Awdl.call("send", {id: key})
    Keys.onReturnPressed: click()

    contentItem: Item {
        Item {
            id: face
            width: tile.circle
            height: tile.circle
            anchors.horizontalCenter: parent.horizontalCenter
            y: 4
            scale: tile.down ? 0.95 : tile.aimed ? 1.07 : 1
            Behavior on scale { NumberAnimation { duration: Theme.quick; easing.type: Easing.OutCubic } }

            Rectangle {
                anchors.fill: parent
                anchors.margins: tile.busy ? (tile.outPart >= 0 && tile.inPart >= 0 ? 13 : 7) : 0
                radius: width / 2
                color: tile.aimed ? Theme.accent : tile.hovered ? Qt.tint(Theme.card, Theme.tint(Theme.accent, 0.16)) : Theme.card
                border.width: tile.visualFocus ? 2 : 1
                border.color: tile.visualFocus ? Theme.accent : Theme.line
                Behavior on color { ColorAnimation { duration: Theme.quick } }
                Behavior on anchors.margins { NumberAnimation { duration: Theme.calm; easing.type: Easing.OutCubic } }
                Icon {
                    anchors.centerIn: parent
                    name: tile.kind
                    size: tile.busy ? 26 : 30
                    color: tile.aimed ? Theme.accentText : Theme.text
                    opacity: tile.ready ? 1 : 0.45
                }
            }
            Ring {
                anchors.fill: parent
                outPart: tile.outPart
                inPart: tile.inPart
            }
        }
        Label {
            id: nameLabel
            anchors.top: face.bottom
            anchors.topMargin: 8
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            text: tile.name
            font.pixelSize: Theme.small
            font.weight: Font.Medium
            opacity: tile.ready ? 1 : 0.6
        }
        Label {
            id: lineLabel
            anchors.top: nameLabel.bottom
            anchors.topMargin: 1
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            text: tile.line || " "
            font.pixelSize: Math.round(Theme.unit * 0.84)
            font.features: {"tnum": 1}
            color: Theme.toneColor(tile.tone)
        }
    }
    background: null

    DropArea {
        id: drop
        anchors.fill: parent
        keys: ["text/uri-list"]
        onDropped: event => {
            event.acceptProposedAction();
            Awdl.call("send", {id: tile.key, files: event.urls.map(String)});
        }
    }
    Hint { text: tile.hint || tile.name; shown: tile.hovered && (tile.hint !== "" || nameLabel.truncated) }
}
