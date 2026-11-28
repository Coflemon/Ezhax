#!/usr/bin/env python3
"""Offline tests for Ezhax: no phone, no Termux, no network, no real installs.

Every install command is intercepted, so this runs anywhere Python does:

    python -m unittest discover -s tests -v
    python tests/test_offline.py
"""

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import ezhax


class TermuxSandbox(unittest.TestCase):
    """A throwaway HOME with a stub `pkg` so Ezhax believes it is on Termux."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="ezhax-test-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.shim = self.root / "shim"
        self.shim.mkdir()
        for name in ("pkg", "nmap"):
            self.write_exe(self.shim / name, "#!/bin/sh\nexit 0\n")
        patcher = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.root),
                "PREFIX": str(self.root / "usr"),
                # Keep host-installed toolchains from changing the sandbox's behavior.
                "PATH": str(self.shim),
            },
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    @staticmethod
    def write_exe(path: Path, text: str) -> None:
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)

    def make_app(self, **plan_kwargs) -> "ezhax.Ezhax":
        app = ezhax.Ezhax(ezhax.Plan(home=self.root / "osint", **plan_kwargs))
        self.addCleanup(app.ui.close)
        return app

    def patch_runner(self, app, fail=()):
        """Emulate installs: failure markers fail, everything else drops a binary on PATH."""

        def run(cmd, env=None, quiet=False, cwd=None):
            joined = " ".join(map(str, cmd))
            if any(marker in joined for marker in fail):
                return 1
            tool = next((t for t in ezhax.TOOLS if t.id in joined or t.ref in joined), None)
            if tool and tool.binary:
                self.write_exe(self.shim / tool.binary, "#!/bin/sh\nexit 0\n")
            return 0

        app.run = run


class CatalogueTests(unittest.TestCase):
    def test_ids_are_unique(self):
        ids = [tool.id for tool in ezhax.TOOLS]
        self.assertEqual(len(ids), len(set(ids)))

    def test_entries_are_well_formed(self):
        kinds = {"pkg", "pip", "gitpip", "go", "npm", "gem"}
        for tool in ezhax.TOOLS:
            self.assertIn(tool.kind, kinds, tool.id)
            self.assertIn(tool.category, ezhax.CATEGORIES, tool.id)
            self.assertTrue(tool.ref, tool.id)
            self.assertTrue(tool.binary, tool.id)
            self.assertTrue(tool.description, tool.id)
            if tool.kind == "gitpip":
                self.assertIn("::", tool.ref, tool.id)
                self.assertTrue(tool.git_entry, tool.id)

    def test_pkg_refs_are_single_package_names(self):
        for tool in ezhax.TOOLS:
            if tool.kind == "pkg":
                self.assertNotIn("|", tool.ref, tool.id)

    def test_flags_are_known(self):
        for tool in ezhax.TOOLS:
            for flag in tool.flags.split(","):
                self.assertIn(flag, ("", "optional", "heavy"), tool.id)


class SelectionTests(TermuxSandbox):
    def test_default_hides_optional_keeps_heavy(self):
        app = self.make_app()
        chosen = {tool.id for tool in ezhax.TOOLS if app.selected(tool)}
        self.assertIn("sherlock", chosen)
        self.assertNotIn("ghunt", chosen)  # optional
        self.assertIn("subfinder", chosen)  # heavy, but on by default

    def test_full_and_no_heavy(self):
        app = self.make_app(full=True, no_heavy=True)
        chosen = {tool.id for tool in ezhax.TOOLS if app.selected(tool)}
        self.assertIn("ghunt", chosen)
        self.assertNotIn("subfinder", chosen)

    def test_only_ignores_other_filters(self):
        app = self.make_app(only=("ghunt",), categories=("phone",))
        self.assertEqual([tool.id for tool in ezhax.TOOLS if app.selected(tool)], ["ghunt"])

    def test_skip(self):
        app = self.make_app(skip=("sherlock",))
        chosen = {tool.id for tool in ezhax.TOOLS if app.selected(tool)}
        self.assertNotIn("sherlock", chosen)


class InstallTests(TermuxSandbox):
    def test_dry_run_plans_nothing_real(self):
        app = self.make_app(dry_run=True)
        self.patch_runner(app)
        self.assertEqual(app.install(), 0)
        wanted = [tool.id for tool in ezhax.TOOLS if app.selected(tool)]
        # Tools already on PATH are reported as present, never planned.
        self.assertEqual(sorted(app.planned + app.present), sorted(wanted))
        self.assertEqual(app.installed, [])
        self.assertFalse(app.plan.report_path.exists())

    def test_failures_are_collected_and_reported(self):
        app = self.make_app(no_heavy=True)
        self.patch_runner(app, fail=("sherlock-project", "pkg install -y whois"))
        self.assertEqual(app.install(), 1)

        self.assertIn("sherlock", app.failed)
        self.assertIn("whois", app.failed)
        self.assertIn("nmap", app.present)  # stub binary already on PATH
        wanted = [tool.id for tool in ezhax.TOOLS if app.selected(tool)]
        accounted = app.installed + app.present + app.failed
        self.assertEqual(len(accounted), len(wanted))
        self.assertEqual(sorted(accounted), sorted(wanted))

        report = app.plan.report_path.read_text(encoding="utf-8")
        self.assertIn("failed (2)", report)
        self.assertIn("sherlock", report)

    def test_pkg_install_checks_the_binary(self):
        app = self.make_app()
        tool = ezhax.Tool("demo", "utils", "pkg", "demo-pkg", "ezhax-demo-binary", "", "demo entry")
        app.run = lambda cmd, env=None, quiet=False, cwd=None: 0
        self.assertEqual(app.install_tool(tool), 1)  # apt said ok, binary absent

        self.write_exe(self.shim / "ezhax-demo-binary", "#!/bin/sh\nexit 0\n")
        self.assertEqual(app.install_tool(tool), 0)

    def test_no_deps_marks_missing_toolchains(self):
        app = self.make_app(no_deps=True, only=("subfinder",))
        self.patch_runner(app)
        self.assertEqual(app.install(), 1)
        self.assertIn("go", app.broken_toolchains)
        self.assertEqual(app.failed, ["subfinder"])

    def test_bashrc_path_block_is_idempotent(self):
        app = self.make_app()
        app.ensure_path()
        app.ensure_path()
        bashrc = Path.home() / ".bashrc"
        self.assertEqual(bashrc.read_text(encoding="utf-8").count("# ezhax-path"), 1)


class LauncherTests(TermuxSandbox):
    def test_generated_launcher_runs_the_entry_script(self):
        app = self.make_app()
        target = self.root / "clones" / "demo"
        target.mkdir(parents=True)
        (target / "demo.py").write_text(
            "import os, sys\nprint('cwd', os.getcwd())\nprint('args', sys.argv[1:])\n",
            encoding="utf-8",
        )

        app.make_launcher("demo", target, "demo.py")
        launcher = Path.home() / ".local" / "bin" / "demo"
        self.assertTrue(launcher.is_file())
        self.assertTrue(launcher.read_text(encoding="utf-8").startswith("#!" + sys.executable))

        proc = subprocess.run([str(launcher), "hello"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(str(target), proc.stdout)
        self.assertIn("hello", proc.stdout)


class CliTests(TermuxSandbox):
    def test_dry_run_exits_zero(self):
        with contextlib.redirect_stdout(io.StringIO()):
            code = ezhax.main(["install", "--dry-run", "--dir", str(self.root / "cli")])
        self.assertEqual(code, 0)

    def test_inspection_commands_do_not_create_install_directories(self):
        requested_home = self.root / "inspection-home"
        for command in ("list", "check"):
            with contextlib.redirect_stdout(io.StringIO()):
                code = ezhax.main([command, "--dir", str(requested_home)])
            self.assertEqual(code, 0)
        self.assertFalse(requested_home.exists())
        self.assertFalse((self.root / ".local" / "bin").exists())

    def test_unknown_tool_ids_are_rejected(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                ezhax.main(["--only", "shrelock"])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("unknown tool id(s): shrelock", stderr.getvalue())
        self.assertFalse((self.root / "osint").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
