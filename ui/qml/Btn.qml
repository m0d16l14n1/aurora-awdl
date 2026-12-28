// SPDX-License-Identifier: GPL-2.0-only
import QtQuick
import QtQuick.Templates as T

// A button with words, a picture, or both. "primary" is the one that is meant, "quiet" has no body.
T.Button {
    id: control

    property string look: "normal" // primary, normal, quiet
    property string picture
    property string hint
    property color tint: look === "primary" ? Theme.accentText : look === "quiet" ? Theme.soft : Theme.text
    property color body: look === "primary" ? Theme.accent : look === "quiet" ? "transparent" : Theme.raised

    implicitHeight: Math.round(Theme.unit * 2.3)
    implicitWidth: text ? contentItem.implicitWidth + leftPadding + rightPadding : implicitHeight
    leftPadding: text ? Math.round(Theme.unit * 0.95) : 0
    rightPadding: leftPadding
    font.pixelSize: Theme.unit
    font.weight: look === "primary" ? Font.DemiBold : Font.Medium
    opacity: enabled ? 1 : 0.45
    hoverEnabled: true
    Accessible.name: text || hint
    Keys.onReturnPressed: click()
    Keys.onEnterPressed: click()

    contentItem: Item {
        implicitWidth: row.implicitWidth
        Row {
            id: row
            anchors.centerIn: parent
            spacing: 7
            Icon {
                visible: control.picture !== ""
                name: control.picture
                color: control.tint
                size: control.text ? Theme.unit * 1.2 : Theme.unit * 1.35
                anchors.verticalCenter: parent.verticalCenter
            }
            Label {
                visible: text !== ""
                text: control.text
                font: control.font
                color: control.tint
                anchors.verticalCenter: parent.verticalCenter
            }
        }
    }
    background: Rectangle {
        radius: 9
        color: control.body
        border.width: control.visualFocus ? 2 : 0
        border.color: Theme.accent
        Rectangle {
            anchors.fill: parent
            radius: parent.radius
            color: control.look === "primary" ? Theme.accentText : Theme.text
            opacity: control.down ? 0.14 : control.hovered ? 0.07 : 0
            Behavior on opacity { NumberAnimation { duration: Theme.quick } }
        }
    }
    Hint { text: control.hint; shown: control.hovered }
}
