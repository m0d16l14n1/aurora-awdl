// SPDX-License-Identifier: GPL-2.0-only
// Clicks through the interface against the demo service:
//   AURORA_AWDL_BACKEND=demo AURORA_AWDL_SCENE=offer qmltestrunner -import BUILD/qml -input ui/tests
import QtQuick
import QtTest
import org.aurora.awdl

Item {
    id: root
    width: 440
    height: 1100

    PanelView {
        id: panel
        anchors.fill: parent
        shown: true
        property int settingsAsked: 0
        onSettings: settingsAsked++
    }
    Component { id: newToggle; Toggle { on: true } }
    Component { id: newPicker; ModePicker {} }
    Component {
        id: newThumb
        Rectangle {
            width: 60; height: 60; color: "#0000ff"
            Thumb { objectName: "thumb"; anchors.fill: parent; corner: 20; picture: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAABgAAAAICAIAAABsw6g0AAAAGElEQVR42mNg+M+AFeEQZiBZYtSgkWAQAHPOv0HONq5iAAAAAElFTkSuQmCC" }
        }
    }
    Component { id: newWindow; MainWindow {} }
    Component { id: newPlace; Item { width: 340; height: 200 } }
    Component { id: newToast; Toast {} }
    Component { id: newRow; TransferRow { key: "t"; title: "a.txt"; incoming: false; active: false; part: 0; kind: "file"; picture: ""; saved: false } }
    SignalSpy { id: toasts; target: Awdl; signalName: "toast" }
    SignalSpy { id: asked; target: Awdl; signalName: "choose" }

    TestCase {
        name: "Panel"
        when: windowShown

        function find(what, item) {
            if (what(item)) return item;
            for (const c of item.children) {
                const got = c.visible && find(what, c);
                if (got) return got;
            }
            return null;
        }
        // By what a screen reader says, which this checks too
        function named(name) {
            const item = find(i => i.Accessible?.name === name && i.clicked !== undefined, panel);
            verify(item, `there is a control named “${name}”`);
            return item;
        }
        function press(name) { mouseClick(named(name)); }
        function text(words) { return find(i => i instanceof Text && i.text === words, panel); }

        // Files that this system does not use must at least be right
        function test_0_filesForWindows() {
            for (const file of ["WinTray", "PlainPopup", "Chooser", "FolderChooser"]) {
                const made = Qt.createComponent(`../qml/${file}.qml`);
                compare(made.status, Component.Ready, made.errorString());
            }
        }
        // Only a change moves, not what a new window begins with
        function test_0_beginsInPlace() {
            const toggle = createTemporaryObject(newToggle, root);
            const knob = toggle.background.children[0];
            compare(knob.x + knob.width, toggle.width - 3);
            const picker = createTemporaryObject(newPicker, root);
            picker.width = 300; // it gets its place after it was made
            const place = ["off", "contacts", "everyone"].indexOf(picker.mode);
            verify(place > 0);
            compare(picker.children[0].children[0].x, place * 100 + 3);
        }
        // Round corners also without a graphics chip, as these tests run
        function test_0_pictureOfAFile() {
            const box = createTemporaryObject(newThumb, root);
            tryVerify(() => findChild(box, "thumb").pictured);
            tryVerify(() => Qt.colorEqual(grabImage(box).pixel(30, 30), "#ff0000"));
            verify(Qt.colorEqual(grabImage(box).pixel(8, 30), "#ff0000"), "the sides are cut off, not squeezed in");
            verify(Qt.colorEqual(grabImage(box).pixel(1, 1), "#0000ff"), "the corner is round");
        }

        // What went wrong can be read to its end
        function test_0_whyItFailed() {
            const line = "Peer refused connection (on iPhone/iPad, set AirDrop to 'Everyone for 10 Minutes')";
            for (const again of [true, false]) {
                const bad = createTemporaryObject(newRow, root, {width: 360, line, again, tone: "bad"});
                const label = find(i => i instanceof Text && i.text === line, bad);
                tryVerify(() => label.lineCount > 1);
                verify(!label.truncated);
                verify(bad.implicitHeight >= label.parent.height + 16, "the row is as high as its text");
                compare(createTemporaryObject(newRow, root, {width: 360, line, again, tone: ""}).implicitHeight, 58);
            }
        }

        // A message is read to its end before the button beside it is pressed
        function test_0_messageWithAButton() {
            const place = createTemporaryObject(newPlace, root);
            const message = createTemporaryObject(newToast, place);
            for (const name of ["Mia", "The name of a device can be as long as this one here is, no more"]) {
                message.show(`A device called “${name}” couldn’t send: only known devices may. Let everyone in, then it can try again.`,
                             {key: "", action: "", label: "Everyone"});
                const words = findChild(message, "words");
                verify(!words.truncated, name);
                tryVerify(() => message.width > 200 && message.width <= place.width - 32 && message.height >= words.height + 28 + 10);
            }
            message.show("Copied", null);
            tryCompare(message, "height", 40);
            message.show("Received a.jpg", {key: "", action: "", label: "Open"});
            tryCompare(message, "height", 40);
        }

        function test_1_whatIsThere() {
            tryCompare(Awdl.main, "page", "ready");
            tryCompare(Awdl.peers, "count", 5);
            compare(Awdl.offers.count, 1);
            verify(text("Mia’s iPhone"));
            verify(text("Would like to share 3 photos"));
        }

        function test_2_mode() {
            // From the tray or a command, for a while; chosen here, until it is changed
            Awdl.call("mode", {mode: "everyone", seconds: 600});
            tryVerify(() => Awdl.main.mode === "everyone" && Awdl.main.timed);
            tryVerify(() => Awdl.main.line.startsWith("Until "));
            press("Everyone");
            tryVerify(() => Awdl.main.mode === "everyone" && !Awdl.main.timed);
            verify(!Awdl.main.line.startsWith("Until "));
            press("Nobody");
            tryVerify(() => Awdl.main.mode === "off");
            press("Everyone");
            tryVerify(() => Awdl.main.mode === "everyone" && !Awdl.main.timed);
            press("Nobody");
            tryVerify(() => Awdl.main.mode === "off");
            verify(text("Nobody can send to you"));
            press("Known");
            tryVerify(() => Awdl.main.mode === "contacts");
        }

        function test_3_accept() {
            const before = Awdl.transfers.count;
            press("Accept");
            tryCompare(Awdl.offers, "count", 0);
            tryCompare(Awdl.transfers, "count", before + 1);
        }

        function test_4_sendWithoutFilesAsksForThem() {
            asked.clear();
            press("Send to Studio");
            tryCompare(asked, "count", 1);
            compare(asked.signalArguments[0][1], "Choose files to send");
            press("Choose files");
            tryCompare(asked, "count", 2);
            compare(asked.signalArguments[1][1], "Choose files, then a device");
            Awdl.call("chosen", {});
        }

        function test_5_waitAndSend() {
            const before = Awdl.transfers.count;
            Awdl.call("pick", {files: [Qt.resolvedUrl("tst_panel.qml")]});
            tryCompare(Awdl.pending, "count", 1);
            tryVerify(() => text("Choose a device"));
            press("Send to Leo’s iPad");
            tryCompare(Awdl.transfers, "count", before + 1);
            compare(Awdl.pending.count, 0);
            tryVerify(() => text("tst_panel.qml"));
            press("Cancel");
            tryVerify(() => text("Cancelled"));
        }

        function test_6_neverMind() {
            Awdl.call("pick", {files: [Qt.resolvedUrl("tst_panel.qml")]});
            tryCompare(Awdl.pending, "count", 1);
            tryVerify(() => find(i => i.Accessible?.name === "Don’t send" && i.clicked !== undefined, panel));
            wait(300);
            press("Don’t send");
            tryCompare(Awdl.pending, "count", 0);
            Awdl.call("pick", {text: "https://example.org/"});
            tryVerify(() => Awdl.pending.title === "Link");
            keyClick(Qt.Key_Escape);
            tryCompare(Awdl.pending, "count", 0);
        }

        function test_7_messages() {
            toasts.clear();
            Awdl.call("pick", {files: ["/nowhere/at-all.txt"]});
            tryCompare(toasts, "count", 1);
            tryVerify(() => text("Can’t send at-all.txt: there is no such file here"));
        }

        function test_8_offAndOn() {
            press("AWDL");
            tryVerify(() => Awdl.main.page === "off");
            verify(text("AWDL is off"));
            press("Turn on");
            tryVerify(() => Awdl.main.page === "ready");
            press("Settings");
            compare(panel.settingsAsked, 1);
        }

        function test_9_keyboard() {
            const tile = named("Send to Studio");
            tile.forceActiveFocus(Qt.TabFocusReason);
            asked.clear();
            keyClick(Qt.Key_Return);
            tryCompare(asked, "count", 1);
            keyClick(Qt.Key_Space);
            tryCompare(asked, "count", 2);
        }

        // A window that was closed on the Settings page shows nothing: messages have to go elsewhere
        function test_9_settingsThatNobodySees() {
            const nothingThere = () => { toasts.clear(); Awdl.call("pick", {files: ["/nowhere/x.txt"]}); };
            panel.shown = false;
            Awdl.call("focus", {on: false}); // what tst_chooser.qml left behind
            const win = createTemporaryObject(newWindow, root, {visible: true, page: "settings"});
            tryVerify(() => win.seen);
            wait(300);
            nothingThere();
            tryCompare(toasts, "count", 1);
            win.visible = false;
            wait(100);
            nothingThere();
            wait(300);
            compare(toasts.count, 0);
            win.visible = true;
            wait(100);
            nothingThere();
            tryCompare(toasts, "count", 1);
            panel.shown = true;
        }
    }
}
