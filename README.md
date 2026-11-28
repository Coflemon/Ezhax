# Ezhax

One command, a whole OSINT toolkit on your phone.

Ezhax is a single-file Python installer for [Termux](https://termux.dev) on Android. It
installs a curated set of open-source intelligence tools — username hunters, email and
phone lookups, domain recon, social media scrapers, metadata tools — in one run, and
keeps going when individual tools fail.

```console
$ ezhax
```

```
Preflight
  log:    ~/osint/logs/ezhax-20261119-101500.log
  home:   ~/osint
  binary: ~/.local/bin
  target: Termux

Prerequisite packages
  ok   ...
Installing 24 tools
[1/24] sherlock (username/pip) - Hunt a username across 400+ social networks
  ok   sherlock
...
Summary
  installed:        21
  already present:  1
  failed:           2
  Failed: theharvester, subfinder
  Retry just those: ezhax --only theharvester,subfinder
```

## Install

On the phone, in Termux:

```bash
pkg install -y python git
git clone https://github.com/Coflemon/ezhax.git
cd ezhax
python ezhax.py
```

That is all. Ezhax installs its own prerequisites (`python`, `python-pip`, `git`, `curl`,
`nmap`, `whois`, `dnsutils`, `exiftool`, ...), the prebuilt Python wheels that would
otherwise need a C compiler on-device, and then every tool in the default set.

Optional: install it as the `ezhax` command.

```bash
pip install .
ezhax
```

## Commands

| Command | What it does |
| --- | --- |
| `ezhax` / `ezhax install` | Install the default toolkit |
| `ezhax list` | Show the tool catalogue, grouped by category |
| `ezhax check` | Show which tools are already on `PATH` |
| `ezhax update` | Re-install and upgrade everything that is already there |

## Options

| Option | Meaning |
| --- | --- |
| `--categories LIST` | Only these categories (comma separated) |
| `--only LIST` | Install exactly these tool ids |
| `--skip LIST` | Skip these tool ids |
| `--full` | Include optional/best-effort tools |
| `--no-heavy` | Skip heavy tools (Go builds, big clones) |
| `--no-deps` | Skip prerequisite packages and toolchains |
| `--no-pkg-update` | Do not run `pkg update` first |
| `--dir PATH` | Where to keep clones and logs (default `~/osint`, or `EZHAX_HOME`) |
| `--dry-run` | Print the plan, install nothing |
| `--version`, `-h` | Version, help |

Examples:

```bash
ezhax --categories phone,email        # only phone + email tools
ezhax --only sherlock,holehe          # two tools, nothing else
ezhax --full --no-heavy               # optional tools, no Go builds
ezhax install --dry-run               # see the plan first
```

## What gets installed

| Category | Tools |
| --- | --- |
| `username` | sherlock, maigret, socialscan, blackbird |
| `email` | holehe, h8mail, theHarvester, ghunt, mosint, emailrep |
| `phone` | ignorant, phoneinfoga |
| `domain` | nmap, whois, dig, wafw00f, dnsrecon, shodan, subfinder, assetfinder, httpx, nuclei, waybackurls, gau, amass, censys, waybackpy, sublist3r, fierce, knockpy, recon-ng, whatweb, wpscan, photon, cloudfail, spiderfoot, tor, proxychains |
| `social` | instaloader, osintgram, toutatis, telepathy, snscrape, twscrape |
| `metadata` | exiftool, metagoofil, mat2, strings |
| `utils` | googler, ddgr, ipinfo, gitleaks, trufflehog |

53 entries in total; 24 install by default. The other 29 are marked `optional` (they break
often, need API keys, or need a login) and only run with `--full`; that brings the set to
all 53. Go-based entries are marked `heavy` and are skipped with `--no-heavy`.

Two Termux packages name their binary differently from the package: `binutils` provides
`gstrings`, and `proxychains-ng` provides `proxychains4`. Ezhax checks for the real names.

## How it works

- **One failure never stops the run.** Every tool is installed on its own; failures are
  collected at the end with a ready-to-paste `--only` retry command.
- **Nothing runs twice.** Tools already on `PATH` are reported and skipped, unless you
  asked for `update`.
- **Everything is logged.** Full output goes to `~/osint/logs/ezhax-<timestamp>.log`, and a
  summary is written to `~/osint/last-report.txt`.
- **Cloned tools get launchers.** Photon, CloudFail, SpiderFoot and Osintgram are not pip
  packages, so Ezhax clones them into `~/osint/git/` and writes a small shim into
  `~/.local/bin` (which it also adds to `PATH`).
- **Toolchains on demand.** `golang`, `nodejs` and `ruby` are installed only if a selected
  tool needs them.
- **Standard library only.** One file, no dependencies, works with any Python 3.8+.

## Requirements

- Termux from [F-Droid](https://f-droid.org/packages/com.termux/) (the Play Store build is
  outdated and its packages break).
- Python 3.8+ and `git` (`pkg install -y python git`).
- Disk space and patience: Go-based tools compile on the device and are the slow part.
  Run `--no-heavy` if you are in a hurry.

`list`, `check` and `--dry-run` also work on any Linux or macOS box, for inspection. The
`list` and `check` commands do not create install directories or log files.

## Tests

The suite is fully offline: it stubs `pkg`, intercepts every install command and runs in a
throwaway `HOME`, so no phone, network or real packages are needed.

```bash
python -m unittest discover -s tests -v
```

## Known limits

- Not every tool is installable forever: upstream projects rename packages, drop Python
  versions, or die. Those entries are marked `optional`; failed ones are listed so you can
  retry or ignore them.
- Many tools need an API key or a logged-in account before they return anything useful
  (shodan, censys, h8mail, wpscan, ghunt, ipinfo, osintgram, twscrape).
- Some tools scrape sites that change their markup constantly   (snscrape, toutatis,
  Osintgram) and may fail regardless of installation.
- Installing a tool does not grant permission to use it against anyone.

## Legal

Ezhax only installs software. Using these tools can be illegal depending on what you point
them at and where you live. Use them only on systems and data you own or have explicit
written permission to test, and respect every site's terms of service and local law. You
are responsible for what you run.

## License

MIT — see [LICENSE](LICENSE).
