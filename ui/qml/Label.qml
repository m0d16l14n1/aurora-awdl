// SPDX-License-Identifier: GPL-2.0-only
import QtQuick

// Always plain text: names and file names come from other people's devices
Text {
    textFormat: Text.PlainText
    color: Theme.text
    font.pixelSize: Theme.unit
    elide: Text.ElideRight
}
