// SPDX-License-Identifier: GPL-2.0-only
// Files from a dialog reach the device, or wait for one; and what nobody looks at is given up
import QtQuick
import QtTest
import org.aurora.awdl

Item {
    Main { id: app }
    SignalSpy { id: asked; target: Awdl; signalName: "choose" }

    TestCase {
        name: "Chooser"
        when: windowShown
        readonly property url here: Qt.resolvedUrl("tst_chooser.qml")

        function initTestCase() {
            app.openWindow("main", "");
            tryVerify(() => Awdl.peers.count > 0);
        }
        function pickIn(id) {
            Awdl.call("choose", {id});
            tryVerify(() => app.chooser?.visible);
            compare(app.chooser.title, id ? "Choose files to send" : "Choose files, then a device");
            // As if the user had: accept() alone finds no file marked in Qt's own dialog
            Awdl.call("chosen", {files: [String(here)]});
            app.chooser.finished();
            tryVerify(() => app.chooser === null);
        }
        function test_1_without_a_device_they_wait() {
            pickIn("");
            tryVerify(() => Awdl.pending.count === 1);
            Awdl.call("unpick", {});
            tryVerify(() => Awdl.pending.count === 0);
        }
        function test_2_with_a_device_they_go() {
            const before = Awdl.transfers.count;
            pickIn("p1");
            tryVerify(() => Awdl.transfers.count === before + 1);
            compare(Awdl.pending.count, 0);
        }
        function test_3_nothing_chosen() {
            Awdl.call("choose", {id: "p1"});
            tryVerify(() => app.chooser?.visible);
            app.chooser.reject();
            tryVerify(() => app.chooser === null);
        }
        function test_4_memory_is_given_back() {
            app.openPopup(undefined, undefined, "", true);
            tryVerify(() => app.popup.visible);
            app.popup.hide();
            app.window.hide();
            // Not while a dialog of theirs is open
            Awdl.call("choose", {id: "p1"});
            tryVerify(() => app.chooser?.visible);
            app.rest.stop();
            app.rest.triggered();
            verify(app.window);
            app.chooser.reject();
            tryVerify(() => app.chooser === null);
            app.rest.stop();
            app.rest.triggered();
            compare(app.window, null);
            compare(app.popup, null);
            app.openWindow("settings", "");
            tryVerify(() => app.window.visible);
        }
    }
}
