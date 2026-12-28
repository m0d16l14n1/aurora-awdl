// SPDX-License-Identifier: GPL-2.0-only
pragma Singleton
import QtQuick

// Light or dark, the accent and the font come from the system; the rest is ours, so that the
// program looks the same on every desktop.
QtObject {
    id: theme

    // The widget sets this: a panel can be dark while the programs are light
    property var darkPanel: Shell.dark
    readonly property bool dark: darkPanel ?? (Application.styleHints.colorScheme === Qt.Dark)
    readonly property SystemPalette system: SystemPalette {}

    readonly property color window: dark ? "#15171c" : "#f3f4f7"
    // Over Windows' acrylic, which is a plain middle grey while the popup does not have the focus
    readonly property color veil: tint(window, 0.8)
    readonly property color card: !dark ? "#ffffff" : Shell.glass ? "#2b2f38" : "#1f2229"
    readonly property color raised: dark ? "#17d5e0ff" : "#110f1e46" // over any of the others
    readonly property color line: dark ? "#14ffffff" : "#16000000"
    readonly property color text: dark ? "#eef1f6" : "#181b21"
    readonly property color soft: dark ? "#a4adbb" : "#59616e"
    readonly property color faint: dark ? "#707a89" : "#8b94a2"

    // The system's accent, unless it is a grey: then it could not tell "sending" from the rest
    readonly property color accent: system.accent.hsvSaturation > 0.25 ? system.accent : "#3b92f6"
    readonly property color accentText: luminance(accent) > 0.45 ? "#10131a" : "#ffffff"
    readonly property color everyone: dark ? "#5aa6fb" : "#1f74e0"
    readonly property color good: dark ? "#35d09a" : "#0b8f62"
    readonly property color warn: dark ? "#f7b23c" : "#b26a00"
    readonly property color bad: dark ? "#fb7d7d" : "#c9302c"

    readonly property int radius: 12
    readonly property int quick: Shell.still ? 0 : 120
    readonly property int calm: Shell.still ? 0 : 220

    readonly property real unit: Math.max(12, Application.font.pixelSize > 0 ? Application.font.pixelSize
                                                                             : Application.font.pointSize * 96 / 72)
    readonly property real small: Math.round(unit * 0.92)
    readonly property real large: Math.round(unit * 1.25)

    function luminance(c: color): real {
        return 0.2126 * c.r * c.r + 0.7152 * c.g * c.g + 0.0722 * c.b * c.b;
    }
    function tint(c: color, strength: real): color {
        return Qt.rgba(c.r, c.g, c.b, strength);
    }
    // Who may send, in a colour: the same everywhere, in the panel too
    function modeColor(mode: string): color {
        return mode === "everyone" ? everyone : mode === "contacts" ? good : soft;
    }
    function toneColor(tone: string): color {
        return tone === "good" ? good : tone === "bad" ? bad : soft;
    }
}
