// SPDX-License-Identifier: GPL-2.0-only
import QtQuick
import QtQuick.Dialogs

FolderDialog {
    signal finished()
    onAccepted: {
        Awdl.call("chosen", {files: [String(selectedFolder)]});
        finished();
    }
    onRejected: {
        Awdl.call("chosen", {});
        finished();
    }
}
