// SPDX-License-Identifier: GPL-2.0-only
import QtQuick
import QtQuick.Templates as T

// Shows what is so, not what was clicked: `on` comes from the core, `asked` goes there
T.AbstractButton {
    id: control
    property bool on: false
    signal asked(bool on)

    implicitWidth: 44
    implicitHeight: 26
    opacity: enabled ? 1 : 0.45
    hoverEnabled: true
    Accessible.role: Accessible.CheckBox
    Accessible.name: text
    Accessible.checked: on
    onClicked: asked(!on)
    Keys.onReturnPressed: click()

    background: Rectangle {
        radius: height / 2
        color: control.on ? Theme.accent : Theme.dark ? "#3b404c" : "#c3c8d1"
        border.width: control.visualFocus ? 2 : 0
        border.color: Theme.text
        Behavior on color { ColorAnimation { duration: Theme.quick } }
        Rectangle {
            readonly property real edge: 3
            property real at: control.on ? 1 : 0 // moves for a change, not while the window is laid out
            Behavior on at { NumberAnimation { duration: Theme.calm; easing.type: Easing.OutCubic } }
            width: control.down ? 24 : 20
            height: 20
            radius: 10
            y: edge
            x: edge + at * (parent.width - width - 2 * edge)
            color: Theme.luminance(Theme.accent) > 0.7 && control.on ? "#10131a" : "#ffffff"
            Behavior on width { NumberAnimation { duration: Theme.quick } }
        }
    }
}
