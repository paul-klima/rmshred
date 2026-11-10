# Changelog

All notable changes to this project. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions: [SemVer](https://semver.org/).

## [Unreleased]

### Added
- Windows backend (in progress, M2)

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
