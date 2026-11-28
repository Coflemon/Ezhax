#!/usr/bin/env python3
"""
Ezhax - one-shot OSINT toolkit installer for Termux (Android).

Ezhax installs a curated set of open-source intelligence tools in a single run:
package tools (nmap, whois, dig, exiftool), Python tools (sherlock, holehe,
theHarvester, maigret, instaloader, ...), Go tools (subfinder, phoneinfoga,
httpx, ...) and a few npm/gem tools.

Quick start (Termux):
    pkg install -y python git
    git clone https://github.com/Coflemon/ezhax.git && cd ezhax
    python ezhax.py

Run "python ezhax.py --help" for every command and option.
"""

from __future__ import annotations

import argparse
import os
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

__version__ = "1.0.0"

CATEGORIES = ("username", "email", "phone", "domain", "social", "metadata", "utils")

# Packages every install needs, and Termux prebuilt wheels so pip does not have
# to compile C extensions on the phone.
# Termux ships pip as its own package; "python" alone has no pip module.
BASE_PKGS = ("python", "python-pip", "git", "curl", "wget", "jq", "tar", "unzip", "ca-certificates", "openssl", "ripgrep")
PY_HELPER_PKGS = ("python-cryptography", "python-lxml", "python-numpy", "python-pillow")

# kind -> (binary needed, Termux package that provides it, version command)
TOOLCHAINS = {
    "go": ("go", "golang", "go version"),
    "npm": ("npm", "nodejs", "node -v"),
    "gem": ("gem", "ruby", "ruby -v"),
}

# apt behind "pkg" must never sit on a prompt during a non-interactive run.
PKG_ENV = {"DEBIAN_FRONTEND": "noninteractive"}


@dataclass(frozen=True)
class Tool:
    """One catalogue entry."""

    id: str
    category: str
    kind: str  # pkg | pip | gitpip | go | npm | gem
    ref: str
    binary: str
    flags: str = ""
    description: str = ""

    @property
    def optional(self) -> bool:
        return "optional" in self.flags.split(",")

    @property
    def heavy(self) -> bool:
        return "heavy" in self.flags.split(",")

    @property
    def git_url(self) -> str:
        return self.ref.split("::", 1)[0]

    @property
    def git_entry(self) -> str:
        return self.ref.split("::", 1)[1] if "::" in self.ref else ""


TOOLS = (
    # --- usernames & accounts ------------------------------------------------
    Tool("sherlock", "username", "pip", "sherlock-project", "sherlock", "", "Hunt a username across 400+ social networks"),
    Tool("maigret", "username", "pip", "maigret", "maigret", "", "Username search over 3000 sites, saves HTML/PDF reports"),
    Tool("socialscan", "username", "pip", "socialscan", "socialscan", "", "Check username and email availability on platforms"),
    Tool("blackbird", "username", "pip", "blackbird-osint", "blackbird", "optional", "Username/email lookup (best effort)"),
    # --- email ---------------------------------------------------------------
    Tool("holehe", "email", "pip", "holehe", "holehe", "", "Find sites where an email address is registered"),
    Tool("h8mail", "email", "pip", "h8mail", "h8mail", "", "Email breach hunting, supports HaveIBeenPwned/API keys"),
    Tool("theharvester", "email", "pip", "theHarvester", "theHarvester", "", "Emails, hosts and subdomains from public sources"),
    Tool("ghunt", "email", "pip", "ghunt", "ghunt", "optional", "Google account OSINT (needs exported cookies)"),
    Tool("mosint", "email", "pip", "mosint", "mosint", "optional", "Automated email OSINT (needs API keys)"),
    Tool("emailrep", "email", "pip", "emailrep", "emailrep", "optional", "Email reputation lookup (needs API key)"),
    # --- phone ---------------------------------------------------------------
    Tool("ignorant", "phone", "pip", "ignorant", "ignorant", "", "Check if a phone number exists on WhatsApp/Instagram/Amazon"),
    Tool("phoneinfoga", "phone", "go", "github.com/sundowndev/phoneinfoga/v2/cmd/phoneinfoga", "phoneinfoga", "heavy", "Phone number OSINT framework with scanner modules"),
    # --- domains & network ---------------------------------------------------
    Tool("nmap", "domain", "pkg", "nmap", "nmap", "", "Port and service scanner"),
    Tool("whois", "domain", "pkg", "whois", "whois", "", "Domain/IP registration records"),
    Tool("dnsutils", "domain", "pkg", "dnsutils", "dig", "", "dig/nslookup/host DNS lookups"),
    Tool("wafw00f", "domain", "pip", "wafw00f", "wafw00f", "", "Detect which WAF protects a site"),
    Tool("dnsrecon", "domain", "pip", "dnsrecon", "dnsrecon", "", "DNS enumeration and zone transfer checks"),
    Tool("shodan", "domain", "pip", "shodan", "shodan", "", "Shodan CLI (needs API key)"),
    Tool("subfinder", "domain", "go", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder", "subfinder", "heavy", "Passive subdomain discovery"),
    Tool("assetfinder", "domain", "go", "github.com/tomnomnom/assetfinder", "assetfinder", "heavy", "Find related domains and subdomains"),
    Tool("httpx", "domain", "go", "github.com/projectdiscovery/httpx/cmd/httpx", "httpx", "heavy", "Probe hosts for live HTTP services"),
    Tool("nuclei", "domain", "go", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei", "nuclei", "heavy", "Template-based vulnerability/misconfig scanner"),
    Tool("waybackurls", "domain", "go", "github.com/tomnomnom/waybackurls", "waybackurls", "heavy", "Pull known URLs from the Wayback Machine"),
    Tool("gau", "domain", "go", "github.com/lc/gau/v2/cmd/gau", "gau", "heavy", "Fetch URLs from AlienVault, Wayback, CommonCrawl"),
    Tool("amass", "domain", "go", "github.com/owasp-amass/amass/v4/cmd/amass", "amass", "heavy,optional", "Attack-surface / subdomain mapping"),
    Tool("censys", "domain", "pip", "censys", "censys", "optional", "Censys search CLI (needs API key)"),
    Tool("waybackpy", "domain", "pip", "waybackpy", "waybackpy", "optional", "Archive.org snapshots from the CLI"),
    Tool("sublist3r", "domain", "pip", "sublist3r", "sublist3r", "optional", "Classic subdomain enumerator (may need old Python)"),
    Tool("fierce", "domain", "pip", "fierce", "fierce", "optional", "DNS reconnaissance"),
    Tool("knockpy", "domain", "pip", "knockpy", "knock", "optional", "Subdomain discovery via wordlists"),
    Tool("recon-ng", "domain", "pip", "recon-ng", "recon-ng", "optional", "Modular recon framework (metasploit-style)"),
    Tool("whatweb", "domain", "gem", "whatweb", "whatweb", "optional", "Fingerprint web technologies (needs ruby)"),
    Tool("wpscan", "domain", "gem", "wpscan", "wpscan", "optional", "WordPress scanner (needs ruby + API token for CVEs)"),
    Tool("photon", "domain", "gitpip", "https://github.com/s0md3v/Photon::photon.py", "photon", "optional", "Fast web crawler that extracts OSINT"),
    Tool("cloudfail", "domain", "gitpip", "https://github.com/m0rtem/CloudFail::cloudfail.py", "cloudfail", "optional", "Find origin IPs behind Cloudflare"),
    Tool("spiderfoot", "domain", "gitpip", "https://github.com/smicallef/spiderfoot::sf.py", "spiderfoot", "heavy,optional", "Automated OSINT engine with web UI on :5001"),
    Tool("tor", "domain", "pkg", "tor", "tor", "optional", "Tor daemon for anonymous lookups"),
    Tool("proxychains", "domain", "pkg", "proxychains-ng", "proxychains4", "optional", "Route tool traffic through Tor/SOCKS proxies"),
    # --- social media --------------------------------------------------------
    Tool("instaloader", "social", "pip", "instaloader", "instaloader", "", "Download Instagram profiles, posts, stories, metadata"),
    Tool("osintgram", "social", "gitpip", "https://github.com/Datalux/Osintgram::Osintgram.py", "osintgram", "optional", "Instagram OSINT shell (requires your login)"),
    Tool("toutatis", "social", "pip", "toutatis", "toutatis", "optional", "Instagram account details (private API, may break)"),
    Tool("telepathy", "social", "pip", "telepathy", "telepathy", "optional", "Telegram channel/chat OSINT"),
    Tool("snscrape", "social", "pip", "snscrape", "snscrape", "optional", "Scrape social posts (often breaks when sites change)"),
    Tool("twscrape", "social", "pip", "twscrape", "twscrape", "optional", "Twitter/X scraper (needs accounts in a pool)"),
    # --- metadata & files ----------------------------------------------------
    Tool("exiftool", "metadata", "pkg", "exiftool", "exiftool", "", "Read/write EXIF and document metadata"),
    Tool("metagoofil", "metadata", "pip", "metagoofil", "metagoofil", "optional", "Extract metadata and authors from public docs"),
    Tool("mat2", "metadata", "pip", "mat2", "mat2", "optional", "Strip metadata from files"),
    Tool("strings", "metadata", "pkg", "binutils", "gstrings", "optional", "Dump readable strings from binaries (gstrings)"),
    # --- search & misc -------------------------------------------------------
    Tool("googler", "utils", "pip", "googler", "googler", "", "Google search from the terminal"),
    Tool("ddgr", "utils", "pip", "ddgr", "ddgr", "", "DuckDuckGo search from the terminal"),
    Tool("ipinfo", "utils", "npm", "@ipinfo/cli", "ipinfo", "optional", "IP geolocation CLI (needs token for full data)"),
    Tool("gitleaks", "utils", "go", "github.com/gitleaks/gitleaks/v8", "gitleaks", "heavy,optional", "Scan repos for leaked secrets"),
    Tool("trufflehog", "utils", "go", "github.com/trufflesecurity/trufflehog/v3", "trufflehog", "heavy,optional", "Find and verify leaked credentials"),
)

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


@dataclass
class Plan:
    """Everything the user asked for, resolved into paths and filters."""

    home: Path
    categories: tuple = ()
    only: tuple = ()
    skip: tuple = ()
    full: bool = False
    no_heavy: bool = False
    no_deps: bool = False
    pkg_update: bool = True
    update: bool = False
    dry_run: bool = False

    @property
    def git_dir(self) -> Path:
        return self.home / "git"

    @property
    def log_dir(self) -> Path:
        return self.home / "logs"

    @property
    def report_path(self) -> Path:
        return self.home / "last-report.txt"


class Ui:
    """Console output mirrored, minus colours, to the log when enabled."""

    def __init__(self, log_path: Path, enabled: bool = True):
        self.log_path = log_path
        self.color = bool(sys.stdout.isatty()) and not os.environ.get("NO_COLOR")
        self._log = open(log_path, "a", encoding="utf-8") if enabled else None

    def close(self) -> None:
        if self._log is not None:
            self._log.close()

    def paint(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def log(self, message: str = "") -> None:
        if self._log is None:
            return
        self._log.write(ANSI_RE.sub("", message) + "\n")
        self._log.flush()

    def plain(self, message: str = "") -> None:
        print(message)
        self.log(message)

    def dim(self, message: str) -> None:
        self.plain(self.paint("2", message))

    def head(self, title: str) -> None:
        self.plain("")
        self.plain(self.paint("1", title))

    def ok(self, message: str) -> None:
        self.plain(f"  {self.paint('32', 'ok')}   {message}")

    def warn(self, message: str) -> None:
        self.plain(f"  {self.paint('33', 'warn')} {message}")

    def fail(self, message: str) -> None:
        self.plain(f"  {self.paint('31', 'fail')} {message}")


class Ezhax:
    def __init__(self, plan: Plan, inspection: bool = False):
        self.plan = plan
        self.bin_dir = Path.home() / ".local" / "bin"
        if not inspection:
            for directory in (plan.log_dir, plan.git_dir, self.bin_dir):
                directory.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        self.ui = Ui(plan.log_dir / f"ezhax-{stamp}.log", enabled=not inspection)
        self.installed: list[str] = []
        self.present: list[str] = []
        self.failed: list[str] = []
        self.planned: list[str] = []
        self.broken_toolchains: set[str] = set()

    # -- environment ---------------------------------------------------------
    @property
    def termux(self) -> bool:
        return bool(os.environ.get("PREFIX")) and shutil.which("pkg") is not None

    @staticmethod
    def have(binary: str) -> bool:
        return shutil.which(binary) is not None

    def ensure_path(self) -> None:
        """Put Go/npm/gem binaries on PATH now and in future shells."""
        current = os.environ.get("PATH", "")
        if str(self.bin_dir) not in current.split(os.pathsep):
            os.environ["PATH"] = os.pathsep.join(filter(None, (str(self.bin_dir), current)))
        if not self.termux:
            return
        rc = Path.home() / ".bashrc"
        marker = "# ezhax-path"
        text = rc.read_text(encoding="utf-8", errors="replace") if rc.exists() else ""
        if marker in text:
            return
        if self.plan.dry_run:
            self.ui.log(f"would add {self.bin_dir} to PATH in {rc}")
            return
        with rc.open("a", encoding="utf-8") as handle:
            handle.write(f'\n{marker}\nexport PATH="{self.bin_dir}:$PATH"\n')
        self.ui.log(f"added {self.bin_dir} to PATH in {rc}")

    def wake_lock(self, on: bool) -> None:
        if self.plan.dry_run:
            return
        name = "termux-wake-lock" if on else "termux-wake-unlock"
        exe = shutil.which(name)
        if not exe:
            return
        subprocess.run([exe], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        self.ui.log(f"{name} ran")

    # -- command execution ---------------------------------------------------
    def run(self, cmd, env=None, quiet: bool = False, cwd=None) -> int:
        line = " ".join(shlex.quote(str(part)) for part in cmd)
        self.ui.plain(f"  {self.ui.paint('2', '$ ' + line)}")
        if self.plan.dry_run:
            self.ui.log("(dry-run, not executed)")
            return 0
        full_env = dict(os.environ)
        if env:
            full_env.update(env)
        try:
            if quiet:
                proc = subprocess.run(
                    cmd,
                    cwd=str(cwd) if cwd else None,
                    env=full_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    errors="replace",
                    check=False,
                )
                output = proc.stdout or ""
                if output.strip():
                    self.ui.log(output.rstrip())
                if proc.returncode != 0 and output.strip():
                    for tail_line in output.strip().splitlines()[-12:]:
                        print(f"    {tail_line}")
                return proc.returncode
            proc = subprocess.Popen(
                cmd,
                cwd=str(cwd) if cwd else None,
                env=full_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                bufsize=1,
            )
            # Assert is stripped under -O; a missing pipe must not crash the run.
            if proc.stdout is None:
                return proc.wait()
            for output_line in proc.stdout:
                print(output_line, end="")
                self.ui.log(output_line.rstrip("\n"))
            return proc.wait()
        except FileNotFoundError:
            self.ui.log(f"command not found: {cmd[0]}")
            return 127
        except OSError as exc:
            self.ui.log(f"could not run {cmd[0]}: {exc}")
            return 126

    @staticmethod
    def version_of(cmd: str) -> str:
        try:
            proc = subprocess.run(
                shlex.split(cmd),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                check=False,
            )
        except OSError:
            return "unknown version"
        return (proc.stdout or "").strip().splitlines()[0] if (proc.stdout or "").strip() else "unknown version"

    # -- selection -----------------------------------------------------------
    def selected(self, tool: Tool) -> bool:
        if self.plan.only:
            return tool.id in self.plan.only
        if tool.id in self.plan.skip:
            return False
        if self.plan.categories and tool.category not in self.plan.categories:
            return False
        if tool.optional and not self.plan.full:
            return False
        if tool.heavy and self.plan.no_heavy:
            return False
        return True

    # -- installers ----------------------------------------------------------
    def install_tool(self, tool: Tool) -> int:
        if tool.kind == "pkg":
            rc = self.run(["pkg", "install", "-y", tool.ref], env=PKG_ENV, quiet=True)
            # apt can exit 0 while the binary still is not on PATH; verify it.
            return 0 if rc == 0 and (not tool.binary or self.have(tool.binary)) else 1
        if tool.kind == "pip":
            cmd = [sys.executable, "-m", "pip", "install", "--no-input", "--disable-pip-version-check"]
            if self.plan.update:
                cmd.append("--upgrade")
            cmd.append(tool.ref)
            return self.run(cmd)
        if tool.kind == "gitpip":
            return self.git_install(tool)
        if tool.kind == "go":
            env = {
                "GOBIN": str(self.bin_dir),
                "GOPATH": str(Path.home() / "go"),
                "GOFLAGS": "-mod=mod",
            }
            return self.run(["go", "install", f"{tool.ref}@latest"], env=env)
        if tool.kind == "npm":
            return self.run(["npm", "install", "-g", tool.ref])
        if tool.kind == "gem":
            return self.run(["gem", "install", "--no-document", tool.ref])
        self.ui.log(f"unknown installer kind: {tool.kind}")
        return 1

    def pip_install(self, *args) -> int:
        return self.run([sys.executable, "-m", "pip", "install", "--no-input", *args])

    def git_install(self, tool: Tool) -> int:
        dest = self.plan.git_dir / tool.id
        if (dest / ".git").is_dir():
            if self.run(["git", "-C", str(dest), "pull", "--ff-only"]) != 0:
                self.ui.warn(f"{tool.id}: update failed, keeping existing copy")
        elif dest.exists() and (not dest.is_dir() or any(dest.iterdir())):
            self.ui.fail(f"{tool.id}: {dest} exists and is not a git clone - remove it to retry")
            return 1
        elif self.run(["git", "clone", "--depth", "1", tool.git_url, str(dest)]) != 0:
            return 1
        if not self.plan.dry_run:
            requirements = dest / "requirements.txt"
            if requirements.is_file() and self.pip_install("-r", str(requirements)) != 0:
                self.ui.warn(f"{tool.id}: some Python requirements failed")
            if (dest / "setup.py").is_file() or (dest / "pyproject.toml").is_file():
                if self.pip_install(str(dest)) != 0:
                    self.ui.warn(f"{tool.id}: package install failed")
        if tool.git_entry:
            self.make_launcher(tool.id, dest, tool.git_entry)
        return 0

    def make_launcher(self, name: str, directory: Path, entry: str) -> None:
        """Cloned scripts have no entry point; wrap them in a small Python shim."""
        if self.plan.dry_run:
            self.ui.log(f"would write launcher {self.bin_dir / name}")
            return
        launcher = self.bin_dir / name
        entry_path = directory / entry
        # Android has no /bin/sh, and shebang rewriting is not guaranteed, so
        # pin the absolute interpreter that is running Ezhax.
        launcher.write_text(
            f"#!{sys.executable}\n"
            "# generated by ezhax\n"
            "import os, runpy, sys\n"
            f"os.chdir({str(directory)!r})\n"
            f"sys.path.insert(0, {str(directory)!r})\n"
            f"sys.argv[0] = {str(entry_path)!r}\n"
            f"runpy.run_path({str(entry_path)!r}, run_name='__main__')\n",
            encoding="utf-8",
        )
        launcher.chmod(0o755)

    # -- commands ------------------------------------------------------------
    def list_tools(self) -> int:
        current = None
        for tool in TOOLS:
            if tool.category != current:
                self.ui.head(tool.category)
                current = tool.category
            mark = f" {self.ui.paint('2', '[' + tool.flags + ']')}" if tool.flags else ""
            self.ui.plain(f"  {tool.id:<14} {tool.kind:<7} {tool.description}{mark}")
        self.ui.plain("")
        self.ui.dim(f"Categories: {' '.join(CATEGORIES)}")
        self.ui.dim(f"Total: {len(TOOLS)} tools. Use --full for optional ones.")
        return 0

    def check(self) -> int:
        found = 0
        missing = 0
        self.ui.head("Tool check")
        for tool in TOOLS:
            location = shutil.which(tool.binary)
            if location:
                self.ui.plain(f"  {self.ui.paint('32', f'{tool.id:<14}')} {location}")
                found += 1
            else:
                self.ui.plain(f"  {self.ui.paint('31', f'{tool.id:<14}')} missing")
                missing += 1
        self.ui.plain("")
        self.ui.plain(f"available: {found}   missing: {missing}")
        self.ui.dim("Install everything missing: python ezhax.py")
        return 0

    def install_prerequisites(self) -> None:
        self.ui.head("Prerequisite packages")
        if self.plan.pkg_update and not self.plan.dry_run:
            if self.run(["pkg", "update", "-y"], env=PKG_ENV, quiet=True) != 0:
                self.ui.warn("pkg update failed (try: termux-change-repo)")
        failed = 0
        for package in BASE_PKGS:
            if self.run(["pkg", "install", "-y", package], env=PKG_ENV, quiet=True) != 0:
                self.ui.fail(f"package {package}")
                failed += 1
        if failed:
            self.ui.warn(f"{failed} base package(s) failed; tools depending on them may fail too")
        for package in PY_HELPER_PKGS:
            if self.run(["pkg", "install", "-y", package], env=PKG_ENV, quiet=True) != 0:
                self.ui.log(f"helper package {package} unavailable (not fatal)")

    def ensure_toolchains(self, wanted) -> None:
        needed = sorted({tool.kind for tool in wanted if tool.kind in TOOLCHAINS})
        if not needed:
            return
        self.ui.head("Build toolchains")
        for kind in needed:
            binary, package, version_cmd = TOOLCHAINS[kind]
            if not self.have(binary):
                self.run(["pkg", "install", "-y", package], env=PKG_ENV)
            if self.have(binary):
                self.ui.ok(f"{binary}: {self.version_of(version_cmd)}")
            else:
                self.ui.fail(f"{package} - {kind}-based tools will be skipped")
                self.broken_toolchains.add(kind)

    def describe_action(self, tool: Tool) -> str:
        """What install_tool would execute, in readable form (used by --dry-run)."""
        if tool.kind == "pkg":
            return f"pkg install -y {tool.ref}"
        if tool.kind == "pip":
            upgrade = " --upgrade" if self.plan.update else ""
            return f"pip install{upgrade} {tool.ref}"
        if tool.kind == "gitpip":
            return f"git clone {tool.git_url} -> {self.plan.git_dir / tool.id}"
        if tool.kind == "go":
            return f"go install {tool.ref}@latest"
        if tool.kind == "npm":
            return f"npm install -g {tool.ref}"
        if tool.kind == "gem":
            return f"gem install --no-document {tool.ref}"
        return f"{tool.kind} {tool.ref}"

    def install_tools(self, wanted) -> None:
        self.ui.head(f"Installing {len(wanted)} tools")
        total = len(wanted)
        for index, tool in enumerate(wanted, 1):
            self.ui.plain("")
            self.ui.plain(
                f"{self.ui.paint('1', f'[{index}/{total}] {tool.id}')} "
                f"{self.ui.paint('2', f'({tool.category}/{tool.kind})')} - {tool.description}"
            )
            if tool.binary and self.have(tool.binary) and not self.plan.update:
                self.ui.ok(f"already installed ({tool.binary})")
                self.present.append(tool.id)
                continue
            if self.plan.dry_run:
                self.planned.append(tool.id)
                self.ui.dim(f"would run: {self.describe_action(tool)}")
                continue
            if tool.kind in self.broken_toolchains:
                self.ui.fail(f"{tool.id}: skipped, {tool.kind} toolchain unavailable")
                self.failed.append(tool.id)
                continue
            rc = self.install_tool(tool)
            if rc == 0 and (not tool.binary or self.have(tool.binary)):
                self.ui.ok(tool.id)
                self.installed.append(tool.id)
            else:
                self.ui.fail(f"{tool.id} (see log)")
                self.failed.append(tool.id)

    def install(self) -> int:
        plan, ui = self.plan, self.ui
        ui.head("Preflight")
        ui.plain(f"  log:    {ui.log_path}")
        ui.plain(f"  home:   {plan.home}")
        ui.plain(f"  binary: {self.bin_dir}")
        ui.plain(f"  target: {'Termux' if self.termux else 'non-Termux host'}")

        if not plan.dry_run and not self.termux:
            ui.fail("This is not a Termux environment (no 'pkg' command).")
            ui.plain("Install the Termux app from F-Droid, then run Ezhax inside it.")
            ui.plain("Preview without installing: ezhax list | ezhax check | ezhax install --dry-run")
            return 1

        if plan.no_deps:
            ui.warn("skipping prerequisite packages (--no-deps)")
        else:
            self.install_prerequisites()
        self.ensure_path()

        wanted = [tool for tool in TOOLS if self.selected(tool)]
        if not wanted:
            ui.warn("nothing matched your filters - see: ezhax list")
            return 0

        if not plan.dry_run and not plan.no_deps:
            self.ensure_toolchains(wanted)
        elif not plan.dry_run:
            # --no-deps means we do not install toolchains, so fail clearly
            # instead of letting each Go/npm/gem tool hit "command not found".
            for kind, (binary, _package, _version_cmd) in TOOLCHAINS.items():
                if not self.have(binary):
                    self.broken_toolchains.add(kind)

        self.wake_lock(True)
        try:
            self.install_tools(wanted)
        finally:
            self.wake_lock(False)
        return self.summary()

    def tool_dirs(self):
        """Where this run's binaries really landed.

        pip writes console scripts next to the running interpreter - "$PREFIX/bin"
        on Termux, ".venv/bin" when Ezhax runs from a virtualenv - while Go builds
        and cloned-tool launchers go to ~/.local/bin.
        """
        pip_dir = Path(sys.executable).resolve().parent
        dirs = []
        for tool in TOOLS:
            if tool.id in self.present and tool.binary:
                found = shutil.which(tool.binary)
                if not found:
                    continue
                directory = Path(found).resolve().parent
            elif tool.id in self.installed or tool.id in self.planned:
                # pkg, pip, npm and gem all write into the interpreter's own bin
                # dir ($PREFIX/bin on Termux); only Go builds and cloned-tool
                # launchers go to bin_dir.
                directory = self.bin_dir if tool.kind in {"go", "gitpip"} else pip_dir
            else:
                continue
            if directory not in dirs:
                dirs.append(directory)
        return dirs or [self.bin_dir]

    def summary(self) -> int:
        plan, ui = self.plan, self.ui
        ui.head("Summary")
        if plan.dry_run:
            ui.plain(f"  {ui.paint('33', 'dry run')} - {len(self.planned)} tool(s) would be installed")
        else:
            ui.plain(f"  installed:        {len(self.installed)}")
            ui.plain(f"  already present:  {len(self.present)}")
            ui.plain(f"  failed:           {len(self.failed)}")
        if self.failed:
            ui.plain("")
            ui.plain(f"  {ui.paint('31', 'Failed:')} {', '.join(self.failed)}")
            ui.plain(f"  {ui.paint('2', 'Retry just those:')} ezhax --only {','.join(self.failed)}")
            ui.plain(f"  {ui.paint('2', 'Log:')} {ui.log_path}")
        ui.plain("")
        ui.dim(f"Find tools:  ls {' '.join(str(path) for path in self.tool_dirs())}   |   ezhax check")
        ui.dim("Usage rules: use these only for lawful, authorised research.")

        lines = [
            f"Ezhax report - {datetime.now().isoformat(timespec='seconds')}",
            f"home: {plan.home}   log: {ui.log_path}",
            "",
            f"installed ({len(self.installed)}): {', '.join(self.installed) or 'none'}",
            f"already present ({len(self.present)}): {', '.join(self.present) or 'none'}",
            f"failed ({len(self.failed)}): {', '.join(self.failed) or 'none'}",
        ]
        if plan.dry_run:
            lines.append(f"planned ({len(self.planned)}): {', '.join(self.planned) or 'none'}")
        if not plan.dry_run:
            try:
                plan.report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            except OSError as exc:
                ui.log(f"could not write report: {exc}")
        return 1 if self.failed else 0


def csv_list(value: str) -> tuple:
    return tuple(part.strip() for part in value.split(",") if part.strip())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ezhax",
        description="Install a curated OSINT toolkit on Termux (Android) in one run.",
        epilog=(
            "examples:\n"
            "  ezhax                      install the default toolkit\n"
            "  ezhax install --full       include optional/best-effort tools\n"
            "  ezhax install --no-heavy   skip Go builds and big clones\n"
            "  ezhax --categories phone,email\n"
            "  ezhax --only sherlock,holehe\n"
            "  ezhax list | ezhax check\n"
            "  ezhax update               upgrade everything already installed\n"
            "  ezhax install --dry-run    show the plan, install nothing\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("command", nargs="?", default="install", choices=("install", "update", "list", "check"),
                        help="install (default), update, list or check")
    parser.add_argument("--categories", type=csv_list, default=(), metavar="LIST",
                        help=f"only these categories: {', '.join(CATEGORIES)}")
    parser.add_argument("--only", type=csv_list, default=(), metavar="LIST", help="install exactly these tool ids")
    parser.add_argument("--skip", type=csv_list, default=(), metavar="LIST", help="skip these tool ids")
    parser.add_argument("--full", action="store_true", help="include optional/best-effort tools")
    parser.add_argument("--no-heavy", action="store_true", help="skip heavy tools (Go builds, big clones)")
    parser.add_argument("--no-deps", action="store_true", help="skip prerequisite packages and toolchains")
    parser.add_argument("--no-pkg-update", action="store_true", help='do not run "pkg update" first')
    parser.add_argument("--dir", metavar="PATH", help="where to keep clones/logs (default: ~/osint)")
    parser.add_argument("--dry-run", action="store_true", help="print what would happen, install nothing")
    parser.add_argument("--version", action="version", version=f"ezhax {__version__}")
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    unknown_categories = [name for name in args.categories if name not in CATEGORIES]
    if unknown_categories:
        parser.error(f"unknown category: {', '.join(unknown_categories)}")

    known_ids = {tool.id for tool in TOOLS}
    unknown_ids = [name for name in (*args.only, *args.skip) if name not in known_ids]
    if unknown_ids:
        parser.error(f"unknown tool id(s): {', '.join(unknown_ids)}")

    home = Path(args.dir).expanduser() if args.dir else Path(os.environ.get("EZHAX_HOME") or "~/osint").expanduser()
    plan = Plan(
        home=home,
        categories=args.categories,
        only=args.only,
        skip=args.skip,
        full=args.full,
        no_heavy=args.no_heavy,
        no_deps=args.no_deps,
        pkg_update=not args.no_pkg_update,
        update=args.command == "update",
        dry_run=args.dry_run,
    )
    app = Ezhax(plan, inspection=args.command in {"list", "check"})
    try:
        if args.command == "list":
            return app.list_tools()
        if args.command == "check":
            return app.check()
        return app.install()
    except KeyboardInterrupt:
        print()
        app.ui.warn("interrupted")
        return 130
    finally:
        app.ui.close()


if __name__ == "__main__":
    sys.exit(main())
