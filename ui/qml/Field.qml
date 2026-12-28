// SPDX-License-Identifier: GPL-2.0-only
import QtQuick
import QtQuick.Templates as T

// A line of text. It is taken with Enter or by going elsewhere; Escape leaves it as it was.
T.TextField {
    id: field
    property string value       // as it is now
    signal changed(string text) // as it should be

    text: value
    onValueChanged: if (!activeFocus) text = value
    onEditingFinished: if (text !== value) changed(text)
    Keys.onEscapePressed: {
        text = value;
        focus = false;
    }
    implicitWidth: 200
    implicitHeight: Math.round(Theme.unit * 2.3)
    leftPadding: 10
    rightPadding: 10
    verticalAlignment: TextInput.AlignVCenter
    font.pixelSize: Theme.unit
    color: Theme.text
    selectionColor: Theme.accent
    selectedTextColor: Theme.accentText
    placeholderTextColor: Theme.faint
    selectByMouse: true
    background: Rectangle {
        radius: 9
        color: Theme.raised
        border.width: field.activeFocus ? 2 : 0
        border.color: Theme.accent
        Label {
            visible: !field.text && !field.preeditText
            x: field.leftPadding
            width: parent.width - 20
            anchors.verticalCenter: parent.verticalCenter
            text: field.placeholderText
            color: Theme.faint
        }
    }
}
