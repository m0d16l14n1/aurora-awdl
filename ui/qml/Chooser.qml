// SPDX-License-Identifier: GPL-2.0-only
import QtQuick
import QtQuick.Dialogs

// Qt's dialog for files: Windows' own there. On Linux the core asks the desktop for one, and this
// is for a desktop that has none.
FileDialog {
    signal finished()
    fileMode: FileDialog.OpenFiles
    onAccepted: {
        Awdl.call("chosen", {files: selectedFiles.map(String)});
        finished();
    }
    onRejected: {
        Awdl.call("chosen", {});
        finished();
    }
}
