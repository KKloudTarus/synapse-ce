#!/usr/bin/env python3
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


@unittest.skipUnless(sys.platform == "linux", "Linux Bubblewrap setup")
class InstallToolsTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.bin = Path(directory.name)
        # Keep real downloaders and package managers out of the installer’s PATH.
        for name in ("mkdir", "sh", "uname"):
            (self.bin / name).symlink_to(shutil.which(name))
        self.command("curl", "exit 0")

    def command(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
        path.chmod(0o755)

    def install(self):
        return subprocess.run(
            ["/bin/bash", Path(__file__).with_name("install-tools.sh")],
            env={"PATH": str(self.bin), "BINDIR": str(self.bin)},
            capture_output=True, text=True,
        )

    def test_install_with_current_privileges_and_repeat_without_elevation(self):
        self.command("apk", """
[ "$*" = "add bubblewrap" ]
[ "$(id -u)" = 0 ] || [ "$ELEVATED" = yes ]
/bin/ln -s "$BINDIR/available" "$BINDIR/bwrap"
""")
        (self.bin / "id").symlink_to(shutil.which("id"))
        self.command("available", '[ "$*" = --version ] && echo "bubblewrap fixture"')
        if os.geteuid() != 0:
            denied = self.install()
            self.assertEqual(denied.returncode, 1, denied)
            self.assertIn("root", denied.stderr)
            self.assertIn("sudo", denied.stderr)
            self.command("sudo", 'ELEVATED=yes exec "$@"')

        installed = self.install()
        self.assertEqual(installed.returncode, 0, installed)
        self.assertIn("bubblewrap fixture", installed.stdout)
        (self.bin / "sudo").unlink(missing_ok=True)
        self.command("apk", "exit 23")
        repeated = self.install()
        self.assertEqual(repeated.returncode, 0, repeated)
        self.assertIn("bubblewrap fixture", repeated.stdout)

    def test_failed_apt_update_stops_installation(self):
        self.command("sudo", 'exec "$@"')
        self.command("apt-get", '[ "$1" = update ] && exit 25\nexit 26')
        failed = self.install()
        self.assertEqual(failed.returncode, 25, failed)


if __name__ == "__main__":
    unittest.main()
