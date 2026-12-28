// SPDX-License-Identifier: GPL-2.0-only
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Templates as T

// Who may send to this computer. Everyone is for ten minutes, unless it is asked to stay.
Column {
    id: picker
    readonly property string mode: Awdl.main.mode
    spacing: 8

    component Choice: T.AbstractButton {
        id: choice
        required property string value
        required property string picture
        readonly property bool chosen: picker.mode === value
        readonly property color ink: chosen ? Theme.modeColor(value) : Theme.soft

        width: track.width / 3
        height: track.height
        hoverEnabled: true
        Accessible.role: Accessible.RadioButton
        Accessible.checked: chosen
        Accessible.name: text
        // Once more on Everyone: ten new minutes
        onClicked: if (!chosen || Awdl.main.timed) Awdl.call("mode", {mode: value, seconds: value === "everyone" ? 600 : 0})
        Keys.onReturnPressed: click()
        contentItem: Item {
            Row {
                anchors.centerIn: parent
                spacing: 6
                Icon {
                    name: choice.picture
                    color: choice.ink
                    size: Theme.unit * 1.25
                    anchors.verticalCenter: parent.verticalCenter
                }
                Label {
                    text: choice.text
                    color: choice.chosen ? Theme.text : Theme.soft
                    font.weight: choice.chosen ? Font.DemiBold : Font.Normal
                    font.pixelSize: Theme.small
                    anchors.verticalCenter: parent.verticalCenter
                }
            }
        }
        background: Rectangle {
            radius: 9
            color: choice.hovered && !choice.chosen ? Theme.tint(Theme.text, 0.05) : "transparent"
            border.width: choice.visualFocus ? 2 : 0
            border.color: Theme.accent
        }
    }

    Rectangle {
        id: track
        width: parent.width
        height: Math.round(Theme.unit * 2.9)
        radius: 11
        color: Theme.raised

        Rectangle {
            property real at: picker.mode === "off" ? 0 : picker.mode === "contacts" ? 1 : 2
            Behavior on at { NumberAnimation { duration: Theme.calm; easing.type: Easing.OutCubic } }
            x: at * track.width / 3 + 3
            y: 3
            width: track.width / 3 - 6
            height: track.height - 6
            radius: 9
            color: Theme.dark ? "#3d424f" : "#ffffff"
            border.width: 1
            border.color: Theme.line
        }
        Row {
            Choice { value: "off"; text: qsTr("Nobody"); picture: "nobody" }
            Choice { value: "contacts"; text: qsTr("Known"); picture: "known" }
            Choice { value: "everyone"; text: qsTr("Everyone"); picture: "everyone" }
        }
    }
}
