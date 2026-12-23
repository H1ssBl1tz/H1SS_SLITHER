# H1SS SLITHER

> Linux log exposure scanner for offensive security assessment.

![status](https://img.shields.io/badge/status-BETA-orange)
![python](https://img.shields.io/badge/python-3.8%2B-blue)
![platform](https://img.shields.io/badge/platform-Linux-informational)
![license](https://img.shields.io/badge/license-MIT-green)
![dependencies](https://img.shields.io/badge/runtime%20deps-none-success)

SLITHER finds credentials and secrets accidentally exposed in system and
application logs, and in other locally readable files, so an authorized assessor
can discover, assess and document them. It lives in the post-access enumeration
and credential-access phase of an engagement: once you have a foothold as a local
user, it answers a single question, **"what secrets can this user already read,
and where"**.

It is strictly **read-only**. It never uses, tests or exploits any credential it
finds, and it does not touch or alter the target's logs. It is not a SIEM, a
monitoring agent, or a forensics platform.

---

## About

Secrets leak into logs constantly: a debug line that prints a connection string,
an access key echoed by a misconfigured service, a password passed on a command
line and captured in shell history, a password hash dumped into a backup. The
leak often outlives the "fix", surviving in rotated and compressed history and in
the systemd journal long after the live config was cleaned.

SLITHER walks a scope of the host safely, reads the sources that actually carry
these leaks, and reports each exposed secret with three things an assessor needs:
**what** it is (with the real value and the full log line), **how confident** the
tool is (a fused 0..1 score with the evidence behind it), and **who can reach it**
(the real accessibility, not just the permission bits).

## Features

- **Reads the sources that matter.** Plain logs, rotated and compressed logs
  (`gz`, `bz2`, `xz`, `zst`), and the systemd journal (`journalctl -o json`).
  Rotated/compressed history and the journal are read by default.
- **Safe discovery across a scope.** Finds log sources, and also
  credential-bearing files by name and path (`.aws/credentials`, `.kube/config`,
  `.docker/config.json`, shell history, `.npmrc`, `.pypirc`, `wp-config.php`, ...)
  even without `--deep`.
- **Multi-signal detection fused into one score.** Keyword, pattern, structural
  assignment, and entropy are fused into a single confidence (0..1). Entropy or a
  bare keyword never makes a finding on its own, and an assignment value must be
  credible (not a path, a trivial number or a status word), which keeps precision
  high.
- **Broad provider coverage.** AWS, GCP (API key and OAuth refresh token), GitHub,
  Slack, Stripe, Azure Storage, Twilio, SendGrid, Mailgun, OpenAI; plus JWT,
  bearer and `Authorization: Basic`, URL/DB `user:pass@` credentials, PEM private
  keys, Unix crypt password hashes (`$1$`, `$2*$`, `$5$`, `$6$`, `$y$`, ...), and
  command-line credentials from shell history (`sshpass -p`, `mysql -p`, ...).
- **Real exposure assessment.** Not just the mode bits: `world_reachable` means
  the file is world-readable **and** every parent directory is world-traversable,
  so any local user can actually read it. POSIX ACL read grants (via `getfacl`)
  are detected and attributed. File capabilities are deliberately ignored: they
  do not affect who can read a log.
- **Full visibility by default.** Every finding shows the real value, the full
  line of context, the evidence behind the score, and the accessibility verdict.
  Embedded `user:pass` (URLs, Docker `"auth"` base64) is split out ready to use.
  A reused secret is deduped to one finding, with every location recorded.
- **Handoff-ready masking.** `--mask` sanitizes the values in the output for a
  report you intend to share. The engine itself never masks; the run stays local
  and offline either way.
- **Reports and visualizer.** Terminal, JSON, and SARIF (for CI/IDE), plus an
  interactive findings visualizer (run with no arguments). Exit code `1` when
  findings are present, so it drops straight into a pipeline.

## Demonstration

The tool ships no screenshots. The sample below is a real terminal report from a
scan of the bundled synthetic corpus, run with `--mask` (synthetic, inactive
example values):

```text
==================================
           H1SS SLITHER
    Linux Log Exposure Scanner
==================================

[!] Potential exposure
    ID:         LS-0002
    File:       .../corpus/cases/0002-aws-key/service.log
    Line:       4
    Type:       CLOUD_CREDENTIAL
    Confidence: HIGH (0.97)
    Access:     world_reachable
    Value:      wJa************
    Context:    2026-01-11 10:00:02 DEBUG aws_secret_access_key=wJa************
    Evidence:   pattern:aws-secret-access-key=0.85, structure:assign-aws_secret_access_key=0.80, entropy:high-entropy=0.15

---------- SCAN SUMMARY ----------
Files discovered: 11
Files analyzed:   11
Findings:         13
  HIGH:           13
By type:
  CLOUD_CREDENTIAL: 3   PASSWORD: 3   ACCESS_TOKEN: 2
  API_KEY: 2            DATABASE_CREDENTIAL: 1   PASSWORD_HASH: 1   PRIVATE_KEY: 1
Exposure:
  world_reachable: 13
```

Running with no arguments opens the interactive wizard: a banner, an overview
panel, an explorer (filter and sort findings, group by source), per-finding
detail (value, context, score justification, access condition, related findings,
and a window of the source file), and in-wizard export to JSON/SARIF.

## Requirements

- **OS:** Linux (tested on Kali, Debian, Ubuntu and Mint families).
- **Python:** 3.8 or newer.
- **Runtime dependencies:** none. The engine and the embedded ruleset are
  stdlib-only.
- **Optional:** the system `zstd`/`unzstd` binary for `.zst` logs; `getfacl` for
  POSIX ACL grant parsing; `PyYAML` only if you load an external `--rules` file.
- **Development:** `pytest`, `ruff`, `mypy`, `pyyaml` (see below).

## Installation

Clone the repository and either run the single-file artifact directly or install
the package.

```bash
git clone https://github.com/H1ssBl1tz/h1ss-slither.git
cd h1ss-slither

# Option A - run the single-file field artifact (no install, stdlib-only)
python3 dist/slither.pyz version

# Option B - install the package (adds the `slither` command)
python -m pip install .
slither version

# Development install (tests and linters)
python -m pip install -e ".[dev]"
python -m pytest        # 75 tests; one is skipped unless the run can create OS groups
```

## Usage

### Interactive wizard (primary)

The main way to drive a scan. Run with no arguments to open the menu-driven
interface: banner, guided configure-and-scan, and the findings visualizer. No
flags to memorise.

```bash
python3 dist/slither.pyz        # or, if installed: slither
```

From there you choose the scope, run the scan, and inspect the findings in the
overview and explorer, drilling into any finding for its value, context, score
justification and access condition.

### Command-line (secondary, for scripting and CI)

The flag interface is the path for automation. Real examples:

```bash
slither scan --path /var/log                       # terminal report
slither scan --path /var/log --format json         # JSON inventory + findings
slither scan --path /var/log --format sarif        # SARIF for CI/IDE
slither scan --path /var/log --user-only           # only files this user can read
slither scan --path /var/log --min-severity HIGH   # filter by confidence
slither scan --path /var/log --mask                # sanitize values for a handoff report
slither scan --path ./app --rules my-rules.yaml    # extend the embedded rules
slither scan --explore                             # widest net (see below)
slither scan --path /var/log --no-journal          # skip the systemd journal
slither version
```

`--explore` casts the widest net: it turns on the generic assignment and
entropy-assignment detectors (at `MEDIUM`), scans all file types, and, when no
`--path` is given, uses a wider default scope (`/var/log`, `/etc`, `/home`,
`/opt`, `/srv`, `/var/lib`, `/usr/local`, `/tmp`). HIGH-confidence precision is
unchanged; the extra reach shows up as more `MEDIUM`/`LOW` candidates to triage.

### Field deployment (single file)

```bash
python scripts/build_pyz.py        # -> dist/slither.pyz
python3 dist/slither.pyz scan --path /var/log --format json
```

`slither.pyz` runs with the target's own `python3`, is stdlib-only, and carries
the embedded default ruleset. No install, no dependencies, no external files.

## Project structure

```text
h1ss-slither/
  slither/              # source package (modular)
    main.py             # entry point
    cli.py              # argparse CLI
    config.py           # immutable per-run configuration
    session.py          # orchestrates one scan (the only module that knows the whole flow)
    model.py            # immutable data contracts (DiscoveredFile, Finding, ScanResult)
    tui.py              # interactive wizard / findings visualizer
    core/               # crawler, scanner, detect pipeline, scorer, exposure
    detectors/          # keyword, pattern, structure, entropy, generic + rule loader
    readers/            # text, compressed (gz/bz2/xz/zst), journald
    secrets/            # masking, HMAC fingerprint, user:pass parsing
    reporting/          # terminal, JSON, SARIF
    utils/              # safe filesystem open, tool logging
  rules/default.yaml    # editable mirror of the embedded ruleset
  corpus/               # labelled synthetic validation corpus (manifest + cases)
  tests/                # pytest suite, incl. a precision/recall gate on the corpus
  scripts/build_pyz.py  # builds the single-file artifact
  dist/slither.pyz      # the shipped single-file field artifact
  pyproject.toml
  README.md  CHANGELOG.md  LICENSE
```

## Security and privacy

- **Local and offline.** All processing happens on the host. SLITHER makes no
  network connection and transmits nothing. Found values never leave the machine.
- **Read-only.** It reads logs and files; it does not modify, move or delete them,
  and it does not use or test any credential it finds.
- **Minimal footprint.** By default it writes nothing to the target: output goes
  to stdout, `--output` is opt-in, and it keeps no state or cache. This is
  deployment-footprint reduction only; it does not alter the target's logs or
  evidence (out of scope by design).
- **Values and fingerprints.** Full visibility is the default; `--mask` sanitizes
  values in the output for a shareable report. Each value is fingerprinted with a
  keyed HMAC for dedup. The key is ephemeral per run by default (nothing written
  to disk); set `SLITHER_FP_KEY` (hex) for fingerprints that are stable across
  runs. A raw unkeyed hash is deliberately not offered, so a low-entropy secret
  cannot be brute-forced back from the report alone.
- **Safe discovery.** Skips virtual filesystems (`/proc`, `/sys`, `/dev`), never
  follows symlinks, uses `dir_fd`-relative opens so a symlinked intermediate
  directory cannot redirect the walk out of scope, opens with `O_NOFOLLOW` and
  `fstat` on the descriptor (TOCTOU-safe), rejects non-regular files, caps file
  size and line length, and guards against decompression bombs and ReDoS.

## Limitations (BETA)

- Linux only. `O_NOFOLLOW`/`O_CLOEXEC` and the journald integration assume a
  Linux target; other platforms are not supported.
- `.zst` reading needs the system `zstd`/`unzstd` binary; without it, those files
  are skipped.
- POSIX ACL grant parsing needs `getfacl`; without it, a non-trivial ACL is noted
  but not expanded.
- Persistent-fingerprint key management (rotation, recovery) is left to the
  operator via `SLITHER_FP_KEY`.
- Detection is signal-based. It aims for high precision on HIGH-confidence
  findings; `--explore` trades precision for reach at `MEDIUM`/`LOW`, which is
  meant to be triaged.
- Authorized assessment use only. Run it against systems you are permitted to
  assess.

## Testing

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

The suite covers the crawler, scanner, readers, detectors, scorer, secrets,
exposure, reporting and CLI, and includes a precision/recall gate against the
labelled synthetic corpus (precision 1.00 on HIGH findings, with the deliberate
noise and negative cases producing no findings). One test is skipped when the run
cannot create real OS groups.

## Name note

The name collides with Trail of Bits' "slither" (a Solidity static analyzer).
They are unrelated tools for different ecosystems.

## License

MIT. See [`LICENSE`](LICENSE).

## Credits

Built and maintained by **H1SS**. Copyright (c) 2026 H1SS.
