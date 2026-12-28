// SPDX-License-Identifier: GPL-2.0-only
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Templates as T

Item {
    id: settings
    property bool shown: false
    signal back()
    signal pairMac()
    readonly property var clip: Awdl.clip
    readonly property var display: Awdl.display

    function helper(what: string, more: var) {
        Awdl.call("helper", Object.assign({do: what}, more ?? {}));
    }

    Item {
        id: top
        width: parent.width
        height: 60
        Btn {
            id: arrow
            x: 12
            anchors.verticalCenter: parent.verticalCenter
            look: "quiet"
            picture: "back"
            hint: qsTr("Back")
            onClicked: settings.back()
        }
        Label {
            anchors.left: arrow.right
            anchors.leftMargin: 6
            anchors.verticalCenter: parent.verticalCenter
            text: qsTr("Settings")
            font.pixelSize: Theme.large
            font.weight: Font.DemiBold
        }
    }
    Flickable {
        id: flick
        anchors.top: top.bottom
        anchors.bottom: parent.bottom
        width: parent.width
        contentHeight: column.height + 28
        boundsBehavior: Flickable.StopAtBounds
        clip: true
        T.ScrollBar.vertical: Scroll {}
        TapHandler { onTapped: flick.forceActiveFocus() } // a click beside a field finishes it

        Column {
            id: column
            width: Math.min(parent.width - 36, 620)
            anchors.horizontalCenter: parent.horizontalCenter
            y: 4
            spacing: 22

            Section {
                width: parent.width
                title: qsTr("This computer")
                SettingRow {
                    title: qsTr("Name")
                    line: qsTr("As others see it")
                    Field {
                        width: Math.min(230, column.width * 0.5)
                        value: Awdl.main.name
                        maximumLength: 63
                        Accessible.name: qsTr("Name")
                        onChanged: text => Awdl.call("rename", {name: text})
                    }
                }
                SettingRow {
                    title: qsTr("Start when I sign in")
                    line: qsTr("So that requests reach you")
                    Toggle {
                        text: parent.parent.title
                        on: Shell.autostart
                        onAsked: on => Shell.autostart = on
                    }
                }
            }

            Section {
                width: parent.width
                title: qsTr("Who may send")
                line: Awdl.trusted.count === 0 ? qsTr("“Accept & trust” on a request makes its sender a known device: it can send without asking.") : ""
                SettingRow {
                    readonly property bool always: Awdl.main.mode === "everyone" && !Awdl.main.timed
                    title: qsTr("Everyone, always")
                    line: qsTr("Else “Everyone” ends after 10 minutes")
                    enabled: Awdl.main.page === "ready"
                    Toggle {
                        text: parent.parent.title
                        on: parent.parent.always
                        onAsked: on => Awdl.call("mode", {mode: "everyone", seconds: on ? 0 : 600})
                    }
                }
                Repeater {
                    model: Awdl.trusted
                    SettingRow {
                        id: known
                        required property string key
                        required property string name
                        required property string kind
                        required property var model
                        title: name
                        line: model.line
                        picture: kind
                        Btn {
                            look: "quiet"
                            picture: "trash"
                            hint: qsTr("Forget this device")
                            onClicked: Awdl.call("untrust", {id: known.key})
                        }
                    }
                }
            }

            Section {
                width: parent.width
                title: qsTr("Wake my devices")
                line: qsTr("Your own Apple Account e-mails and phone numbers. Devices that let only Contacts send wake up for them. They stay on this computer; only a short part of their hash is sent.")
                SettingRow {
                    title: qsTr("My addresses")
                    Field {
                        width: Math.min(300, column.width * 0.62)
                        value: (Awdl.contacts.list ?? []).join(", ")
                        placeholderText: "me@example.org, +4917…"
                        Accessible.name: qsTr("My addresses")
                        onChanged: text => Awdl.call("contacts", {list: text.split(/[,;\n]/).map(t => t.trim()).filter(Boolean)})
                    }
                }
            }

            Section {
                width: parent.width
                visible: Awdl.main.helper && settings.clip.there
                title: qsTr("Shared clipboard")
                SettingRow {
                    title: qsTr("Copy on one, paste on another")
                    line: settings.clip.line ?? ""
                    Toggle {
                        text: parent.parent.title
                        on: settings.clip.on ?? false
                        onAsked: on => settings.helper("clip", {on})
                    }
                }
                Repeater {
                    model: settings.clip.asking ?? []
                    SettingRow {
                        id: asking
                        required property var modelData
                        title: qsTr("Is “%1” yours?").arg(modelData.name)
                        line: qsTr("It says so, but can’t prove it. If it is, what you copy there can be pasted here")
                        picture: "phone"
                        Btn {
                            text: qsTr("No")
                            onClicked: settings.helper("allow", {id: asking.modelData.id, yes: false})
                        }
                        Btn {
                            text: qsTr("Yes")
                            onClicked: settings.helper("allow", {id: asking.modelData.id, yes: true})
                        }
                    }
                }
                Repeater {
                    model: settings.clip.paired ?? []
                    SettingRow {
                        id: paired
                        required property var modelData
                        title: modelData.name
                        line: modelData.line
                        picture: "laptop"
                        Btn {
                            look: "quiet"
                            picture: "trash"
                            hint: qsTr("Stop sharing the clipboard with this Mac")
                            onClicked: settings.helper("unpair", {id: paired.modelData.id})
                        }
                    }
                }
                SettingRow {
                    title: qsTr("Pair a Mac")
                    line: qsTr("Both ways: text, pictures and files")
                    Btn {
                        text: qsTr("Pair…")
                        onClicked: settings.pairMac()
                    }
                }
                SettingRow {
                    title: qsTr("Apple Account")
                    line: settings.clip.apple ? qsTr("What you copy on your iPhone, iPad or Mac can be pasted here")
                                              : qsTr("Paste here what you copy on an iPhone or iPad. Needs files from a Mac of yours.")
                    Btn {
                        visible: settings.clip.apple ?? false
                        look: "quiet"
                        picture: "trash"
                        hint: qsTr("Remove the account’s files from this computer")
                        onClicked: settings.helper("forget")
                    }
                    Btn {
                        visible: !(settings.clip.apple ?? false)
                        text: qsTr("Import…")
                        onClicked: Awdl.call("choose", {folder: true})
                    }
                }
            }

            Section {
                width: parent.width
                visible: Awdl.main.helper && settings.clip.there
                title: qsTr("Second display")
                SettingRow {
                    readonly property string state: settings.display.state
                    title: qsTr("Use a tablet as a display")
                    line: state === "on" ? qsTr("On. The link works once, for one device")
                        : state === "starting" ? qsTr("Starting… say yes if the desktop asks")
                        : qsTr("Opens in the tablet’s browser")
                    Toggle {
                        text: parent.parent.title
                        on: settings.display.state !== "off"
                        onAsked: on => settings.helper("display", {on})
                    }
                }
                SettingRow {
                    visible: settings.display.state === "on"
                    title: qsTr("The link")
                    Btn {
                        look: "quiet"
                        picture: "copy"
                        hint: qsTr("Copy the link")
                        onClicked: Awdl.call("copy_text", {text: settings.display.url})
                    }
                    Btn {
                        text: qsTr("Send to a device")
                        onClicked: {
                            Awdl.call("display_send");
                            settings.back();
                        }
                    }
                }
            }
        }
    }
    Shortcut { sequences: [StandardKey.Back, "Escape"]; enabled: settings.shown; onActivated: settings.back() }
}
