# Changelog

All notable changes to this project. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions: [SemVer](https://semver.org/).

## [Unreleased]

## [1.0.4] — 2026-12-15

### Changed
- windows-sys 0.101 (`BOOLEAN` fields are `u8` now); all other dependencies and GitHub Actions updated.

## [1.0.3] — 2026-12-15

### Security
- serde_json 1.0.157: fixes RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659.

### Fixed
- Windows test suite: the junction test built its path with a `/` that cmd's
  `mklink` read as a switch.

### Removed
- Unused `thiserror` dependency.

## [1.0.2] — 2026-12-15

### Added
- Releases ship a CycloneDX SBOM (`*.cdx.json`) and a build provenance
  attestation for every asset (`gh attestation verify <file> --repo paul-klima/rmshred`).
- `cargo audit` gates CI and runs weekly; Dependabot keeps dependencies and
  GitHub Actions up to date.
- `SECURITY.md` with private vulnerability reporting.

## [1.0.1] — 2026-12-15

### Added
- Prebuilt binaries for Linux (static, musl) and Windows on GitHub releases.
- CI on GitHub Actions: `make check` on Linux and the test suite on a real Windows runner.

### Changed
- Branching and releases follow git-flow (`docs/git-workflow.md`).

## [1.0.0] — 2026-11-12

Released without the beta/rc gates of `docs/git-workflow.md`: the Windows backend has only been cross-compiled, never executed on Windows, and `[e] elevate` has only been tested with a stand-in for sudo. Treat Windows as untested.

### Added
- New pre-delete preview: per target the resolved absolute path and whether it is gone afterwards or stays, files/dirs, space **on disk** (hard links counted once, apparent size when it differs), the newest change, and the contents sorted by size (small targets: every entry). A `stays` line shows what remains and how much space it keeps.
- Warnings next to the prompt: git repos with no remote, unpushed branches or stashes (read from `.git`, git is not run), files modified in the last 10 minutes, entries owned by other users, hard links whose space is not freed, filesystems where deleting frees nothing (snapshots, overlay) or deletes for everyone (network/FUSE).
- `-v` enriched preview (size tree, largest and newest files, file types, owners); `-vv` lists every entry sorted by path.
- `--git`: also run `git status` in repos inside the targets (opt-in; refused when elevated).
- The confirmation prompts name the target and show the size on disk.
- Colour in the preview carries meaning: sizes emphasised by their share of the total (≥ 25 % bold, < 1 % dim), folders blue, directory parts of paths dimmed, ages < 10 min yellow and > 1 day dim, tree lines and counts dimmed, red ⚠ for unpushed git work and other users' files. `--color=never` / `NO_COLOR` / non-terminal output are unchanged.
- `--no-config` (read no config file) and `--protect PATH` (repeatable, like `[protect] paths`).
- Linux: when blocked entries could be removed by root, the blocked prompt offers `[e] elevate`, which re-runs the whole command with sudo (config key `elevate = "sudo" | "doas" | "run0"`). Nothing is deleted first; root re-analyzes and asks again. The user's config is passed explicitly (`--config` / `--no-config`) together with `--protect <home>`, since sudo resets `HOME`. Not offered when already root, with `--yes`/`-f`/`--partial`/`--check`, without a terminal, or without the tool in `PATH`.

### Changed
- The blocked prompt shows sizes and a per-reason breakdown (`4 entries (312 MiB on disk) blocked — 3 need root, 1 immutable`) with one choice per line. When nothing can be deleted but root could help, it is shown without `[y]` (previously: no prompt, exit 3; cancelling still exits 3).
- `-v` no longer lists every entry or every action; that is `-vv` now.
- "fix → delete" is no longer a separate row (it was part of delete/shred); it is a note below the categories.
- `--help` describes the preview levels and `[e]`, `--color` and the `--git` root restriction.

### Fixed
- The headline size counted sparse files at their apparent size and included blocked/skipped entries (a 36 MB tree showed as 10 GiB).
- Colour codes no longer shift the category columns.
- `rmshred -v … | head` no longer ends with "Broken pipe".

## [1.0.0-alpha.2] — Windows backend (untested on Windows)

### Added
- Windows backend: handle-relative `NtCreateFile` with `FILE_OPEN_REPARSE_POINT`, probe-open analysis (DELETE + write for secrets), lock holders via Restart Manager (also for running images), POSIX-semantics delete ignoring the read-only attribute (FAT fallback via `ReOpenFile`), backup/restore privileges when elevated, take-ownership as a reported last resort via `SetKernelObjectSecurity` (no inheritance propagation), ADS overwrite relative to the file handle, sparse ranges, seek-penalty SSD detection, cloud-folder warning, PowerShell quote-mangling detection.
- Secrets that cannot be overwritten safely (other hard links, reparse-point storage) are deleted without overwriting and listed in the summary.
- `scripts/wipe-disk.sh`: whole-device erase runbook (NVMe sanitize/format, ATA Secure Erase, blkdiscard, zero overwrite), plan-only unless `--execute` + typed serial.
- Windows end-to-end test suite (`tests/windows.rs`), to be run on a Windows runner.

### Fixed
- Protected paths could be bypassed on Windows via 8.3 short names or `::$INDEX_ALLOCATION` (found in review before release): root names with `:` are refused and the real path of the opened root is checked.
- Both platforms re-check the link count right before overwriting.

## [1.0.0-alpha.1] — Linux backend

First release.

### Added
- Two-phase operation: a read-only analysis predicts the outcome of every entry (`delete`, `shred`, `fix → delete`, `opaque`, `blocked` with reason and remedy, `skip`, `kept`); nothing changes before confirmation.
- Deletability is analysed correctly: write/search permission on the parent directory, sticky directories, immutable/append-only flags, unreadable directories, mount boundaries (`statx` mount id, catches bind mounts).
- Own entries are fixed automatically (`chmod u+w`/`u+wx`/`u+rwx`), only after confirmation; `--no-fix` forbids it.
- Unreadable own directories are made readable and scanned in phase 2 with the same rules (`opaque`).
- Secret detection: ~80 case-insensitive name patterns plus content sniffing of small files (PEM/OpenSSH/PGP/PuTTY keys, AWS/GitHub/GitLab/Slack tokens).
- Shredding with `shred -n 3 -z -u` parity: random passes + zero pass, size rounded up to the block size, only allocated ranges of sparse files, fsync per pass, truncate, renames to shrinking random names (`RENAME_NOREPLACE`), unlink.
- Per-mount storage classification (effective / best-effort / ineffective) with warnings; `--shred-all` is downgraded where overwriting doesn't help (decision 9).
- `--check` (alias `--dry-run`), `--plan-out` (JSON), `--partial`, `--exclude`, `--cross-fs`, `-j`, `--log` (mode 0600), config file with `deny_unknown_fields`.
- rm compatibility: `-r`/`-R` accepted (recursion is always on), `-f` = `--yes` + ignore missing paths.
- Protected targets: filesystem roots, system directories and their direct children, home directories and their ancestors, configured paths.
- Secrets with other hard links are deleted without overwriting (the shared inode may be reachable outside the target).
- Read-only filesystems and bind-mounted files are predicted as blocked; deep trees (tested: 3000 levels) run on 256 MiB worker stacks with a 16384-level guard.
- Modes of directories that were made readable/writable but stay (kept entries) are restored.
- Integration tests including a plan-accuracy matrix (prediction == outcome), side-effect freedom of `--check` and refusals, 1500 directories at `ulimit -n 128`, paths beyond `PATH_MAX`, FIFOs, non-UTF-8 names.

### Not yet
- Windows backend (M2). The Windows build currently refuses all paths.
