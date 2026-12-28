// SPDX-License-Identifier: GPL-2.0-only
import QtQuick
import QtQuick.Templates as T

T.ScrollBar {
    id: bar
    implicitWidth: 10
    padding: 3
    minimumSize: 0.08
    visible: size < 1
    contentItem: Rectangle {
        implicitWidth: 4
        radius: 2
        color: Theme.text
        opacity: bar.pressed ? 0.45 : bar.hovered ? 0.35 : bar.active ? 0.22 : 0
        Behavior on opacity { NumberAnimation { duration: Theme.calm } }
    }
}
