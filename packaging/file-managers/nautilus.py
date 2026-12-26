# SPDX-License-Identifier: GPL-2.0-only
"""“Send with AWDL” in the menu of GNOME's file manager; needs nautilus-python."""

import subprocess

from gi.repository import GObject, Nautilus


class AuroraAwdlMenu(GObject.GObject, Nautilus.MenuProvider):
    def get_file_items(self, *args):  # Nautilus before 43 passes the window first
        paths = [f.get_location().get_path() for f in args[-1]]
        if not paths or None in paths:  # not on this computer
            return []
        item = Nautilus.MenuItem(name="AuroraAwdl::send", label="Send with AWDL", icon="org.aurora.Awdl")
        item.connect("activate", lambda _item: subprocess.Popen(["aurora-awdl-gtk", "--send", *paths],
                                                                start_new_session=True))
        return [item]
