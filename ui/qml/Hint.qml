// SPDX-License-Identifier: GPL-2.0-only
import QtQuick
import QtQuick.Templates as T

T.ToolTip {
    id: tip
    property bool shown: false

    visible: shown && text !== ""
    delay: 600
    y: -implicitHeight - 6
    x: parent ? (parent.width - implicitWidth) / 2 : 0
    margins: 6
    padding: 7
    leftPadding: 10
    rightPadding: 10
    implicitWidth: contentItem.implicitWidth + leftPadding + rightPadding
    implicitHeight: contentItem.implicitHeight + topPadding + bottomPadding
    popupType: T.Popup.Item
    contentItem: Label {
        text: tip.text
        color: Theme.window
        font.pixelSize: Theme.small
    }
    background: Rectangle {
        radius: 7
        color: Theme.text
    }
}
