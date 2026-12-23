# Changelog

All notable changes to H1SS SLITHER are documented here.

## [0.10.0] - 2026-12-22 - Credential parsing and source grouping

### Added
- Username/password extraction: Docker/registry `"auth"` base64 is decoded, and
  `scheme://user:pass@host` URLs/DB URIs are split, so findings expose the
  usable `username` and `password` directly (terminal, JSON, wizard). Masked
  mode masks the password.
- Occurrence tracking: a secret reused across files/services is still deduped to
  one finding, but every location is recorded (`occurrence_count`, `occurrences`),
  shown as "Also in: N locations".
- Visualizer grouping: overview and report add a `findings_by_source` breakdown,
  and the wizard explorer has a group-by-source view (`g`).

## [0.9.0] - 2026-12-22 - Cloud and provider credentials

### Added
- High-value provider patterns: Azure Storage `AccountKey`, Google OAuth refresh
  token, Twilio API key, SendGrid key, Mailgun key, OpenAI key. These join the
  existing AWS, GCP API key, GitHub, Slack and Stripe coverage. Specific formats,
  so precision is unaffected; added a cloud corpus case.

## [0.8.0] - 2026-12-22 - More file loot

### Added
- Credential-bearing files are found by name and by path, even without --deep:
  `.aws/credentials`, `.aws/config`, `.kube/config`, `.docker/config.json`,
  gcloud ADC (by path suffix); shell/client history (`.bash_history`,
  `.zsh_history`, `.mysql_history`, `.psql_history`, ...), `.npmrc`, `.pypirc`,
  `.dockercfg`, `wp-config.php` (by name).
- Command-line credential patterns (shell-history loot): `sshpass -p`,
  `--password=`, `mysql/mysqldump -p`. Plus Docker/registry `"auth"` base64 and
  npm `_authToken`.
- Corpus cases for shell history and a `.kube/config` discovered via path suffix.

## [0.7.0] - 2026-12-22 - Password-hash detection

### Added
- New finding type PASSWORD_HASH: detects Unix crypt hashes (md5crypt `$1$`,
  bcrypt `$2a/b/y$`, sha256crypt `$5$`, sha512crypt `$6$`, scrypt `$7$`,
  yescrypt `$y$`) wherever they leak into logs, backups or config dumps. These are
  crackable offline, so they are direct loot in an assessment. Specific format,
  so precision is unaffected; added a corpus case to lock it in.

## [0.6.1] - 2026-12-22 - Precision: value credibility gate

### Changed
- Assignment detection (structure and generic) now requires a credible value, so
  journald/log noise no longer scores as a password: trivial numbers (123),
  filesystem paths (/home/user, /usr/share/wordlists), the field word echoed as a
  value (password, credentials, authorization) and auth-outcome fragments
  (…F=Invalid, "failed") are no longer findings. Pattern-based detection (AWS,
  PEM, GitHub, etc.) is unchanged. Real credentials and the corpus gate are
  unaffected; added a noise corpus case to lock this in.

## [0.6.0] - 2026-12-22 - Full visibility and the findings visualizer

### Changed
- Full visibility is now the default. Findings show the real value and the full
  line of context everywhere (terminal, JSON, wizard). The engine never masks;
  masking is an explicit opt-in (`--mask`, or the wizard option) for a report you
  intend to hand off. `--reveal` is gone (revealing is the default).
- JSON schema bumped to "2": each finding carries `value`, `context`, `evidence`
  and `exposure`; summary adds `findings_by_type`; top-level `masked` flag.

### Added
- Score justification: every finding carries the `evidence` (the signals that
  fired and their weights), shown in the report and the detail view.
- Interactive findings visualizer (wizard): an OVERVIEW panel (files examined,
  skipped/errors, findings by type/confidence/exposure), an EXPLORER (full list,
  filter by type/confidence/exposure, sort by score/type/file), per-finding DETAIL
  (value, context, score justification, access condition, related findings, and a
  window of the source file around the line), and in-wizard export to JSON/SARIF.

### Preserved
- The engine is unchanged: crawling, readers (rotated/compressed), journald,
  pattern/structure/keyword/entropy detection, scoring, exposure assessment, safe
  file/symlink handling, streaming limits, and the precision/recall gate. The
  wizard reads the engine's findings; it does not re-implement detection.

## [0.5.0] - 2026-12-19 - Line context and reveal

### Added
- Every finding now carries `context`: the full log line with only the secret
  masked, so you see the field name and surrounding text (e.g.
  `DEBUG: password=sup***********`) without exposing the value. Shown in the
  terminal report and the JSON.
- `--reveal` (and the TUI "Reveal real secret values" option): shows the real
  secret value and the raw line, for field use where the operator needs to use
  the credential. The report then holds live secrets; a warning is shown. Default
  stays masked.

### Changed
- Assignment detectors capture the value token (up to whitespace) instead of the
  rest of the line, giving a tighter value for masking, reveal and fingerprint.

## [0.4.0] - 2026-12-19 - Interactive interface

### Added
- Interactive TUI (`slither` / `python3 slither.pyz` with no arguments): banner,
  menu, and a guided configure-and-scan flow, so an operator drives a scan without
  memorising flags. Options: quick scan, configure (paths, explore, user-only,
  journald, format, min-severity, output file), and explore scan. Same H1SS look
  and feel (ANSI colours, [*]/[+]/[-]/[!] prefixes, box panels). Colour auto-off
  when output is piped.
- The flag CLI (`slither scan ...`, `slither version`) is unchanged and remains
  the path for scripting and CI.

## [0.3.1] - 2026-12-19

### Added
- Richer `--verbose` logging (to stderr): ruleset summary, discovery and skip
  counts, per-file scan lines, each finding as it is matched, journald status,
  and an analyzed/findings/timing summary. Output on stdout is unchanged, so
  piping JSON/SARIF is unaffected.

## [0.3.0] - 2026-12-19 - Phase 2: real exposure assessment

### Added
- Reachability analysis: a file is flagged `world_reachable` only when it is
  world-readable AND every parent directory is world-traversable (o+x). That is
  the attacker-relevant verdict: any local user can read the secret. Directory
  traversability is cached per run.
- POSIX ACL awareness: cheap xattr probe detects a non-trivial ACL; when
  `getfacl` is present, read grants (user:/group:) are parsed and it is noted
  whether the current user gains read via ACL.
- Exposure labels refined: world_reachable, world_readable_file, readable_via_acl,
  group_readable, readable_by_current_user, acl_review, readable_only_with_privilege,
  not_readable. Reports gain a `findings_by_exposure` breakdown; ACL grants shown
  per finding in the terminal report.

### Not implemented (by decision)
- File capabilities: they govern privileged execution, not who can read a log, so
  they are out of scope for a log-exposure scanner.

## [0.2.0] - 2026-12-19 - Journald, compressed logs, wider coverage

### Added
- Compressed log reading: gzip, bzip2, xz (stdlib) and zstd (via the system
  `zstd`/`unzstd` binary), streamed with a decompression-bomb budget. Rotated
  compressed history is now scanned, not skipped.
- systemd-journald reader (`journalctl -o json`): streams entries, respects the
  user's access, and distinguishes read / unavailable / no_access. The journal is
  the primary log store on modern hosts, so this is core coverage.
- Shared streaming line core (`readers/_lines.py`) used by text and compressed.
- More detection patterns: GitHub tokens/PATs, Slack tokens, Google API keys,
  Stripe keys, Slack webhooks, URL basic-auth, `Authorization: Basic`, PGP keys.
- Exploratory mode (`--explore`): generic assignment and entropy-assignment
  detectors (MEDIUM), scans all files, and a wider default scope. HIGH precision
  is preserved (still 1.00 on the corpus).
- Secret-bearing filenames (`.env`, `id_rsa`, `.netrc`, `.pgpass`, `credentials`,
  ...) are candidates even without `--deep`.
- Report summary now includes journald status/entry count; new flags
  `--no-journal` and `--max-decompressed`.
- Corpus: a gzipped rotated case (`0006`) with a GitHub token. Tests for
  compressed reading, journald parsing, generic detectors, secret filenames.

### Removed
- HTML report dropped from the roadmap: it produces a file artifact and pulls in
  a template dependency, both at odds with a low-footprint red team tool. Output
  stays terminal, JSON and SARIF.

## [0.1.0] - 2026-12-19 - First functional version

### Added
- Detection engine: `detectors/` (keyword, pattern, structure, entropy) fused by
  `core/scorer.py` into a single 0..1 confidence; severity and confidence kept
  separate.
- Embedded default ruleset (`detectors/default_rules.py`), with `rules/default.yaml`
  as the editable mirror and `--rules` to merge an external YAML (when a parser
  is present). Zero runtime dependency for the field artifact.
- `secrets/`: prefix-only masking and keyed HMAC fingerprint (ephemeral by
  default, stable via `SLITHER_FP_KEY`).
- `core/detect.py` pipeline with cross-file dedup by fingerprint; `core/exposure.py`
  accessibility labelling.
- Reporting: terminal (findings + summary), JSON (schema 1), SARIF 2.1.0.
  Exit code 1 when findings are present; `--min-severity` filter.
- Single-file build: `scripts/build_pyz.py` produces `dist/slither.pyz`
  (stdlib-only, runs with the target's python3).
- Tests: detectors, scorer, secrets, CLI, and a precision/recall gate against the
  corpus (precision 1.00 on HIGH, recall 1.00). 45 tests total.

### Changed
- Minimum Python lowered to 3.8 for broader target coverage.
- JSON report schema bumped to "1" (adds findings and exposure).

## [0.0.1] - 2026-12-19 - Phase 0: Foundation

### Added
- Project scaffold, MIT license, packaging via pyproject (CLI entry `slither`).
- `model.py`: immutable data contracts (DiscoveredFile, AccessInfo, Finding,
  ScanResult) with a JSON serializer. Finding/ScanResult schema is final.
- `core/crawler.py`: discovery with dir_fd-relative traversal, virtual-fs skip,
  symlink non-following, anti-loop by (dev, ino), depth limit, scope enclosure.
- `core/scanner.py` and `readers/text.py`: streaming read with size and
  line-length limits, encoding fallback, binary detection.
- `utils/fs.py`: safe open (O_NOFOLLOW, fstat on fd), access-bit evaluation.
- `utils/logging.py`: tool logger and output sanitization (ANSI/control bytes).
- `session.py` and CLI: `scan` emits a stable JSON (or terminal) inventory with
  an empty findings list; `version`.
- `corpus/`: labelled synthetic validation corpus with `manifest.yaml`.
- Test suite: crawler, scanner, model, corpus, CLI.

### Notes
- Detection, scoring, exposure assessment, journald and compressed readers are
  intentionally out of scope for Phase 0.
