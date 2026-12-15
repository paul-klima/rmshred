# rmshred

**Robust `rm -rf` for Linux and Windows.** rmshred analyzes everything below the given paths first and tells you what will happen — including what *cannot* be removed with your current rights, why, and what to do about it. Nothing changes before you confirm. Detected secret files are overwritten before they are deleted, with an honest statement of how effective that is on your storage.

> Status: **1.0.0** — Linux backend complete and tested. Windows backend complete but **not yet executed on Windows** (cross-compiled and reviewed only); use with care and run `--check` first. `[e] elevate` has not yet been run with a real sudo.

## Why

- `rm -rf` on a large tree fails halfway on read-only files, unwritable or unreadable directories, and leaves a half-deleted tree behind. rmshred finds those cases *before* deleting and fixes what it is allowed to fix (your own files and directories).
- `.git`, `node_modules`, deep build trees, paths longer than `PATH_MAX` / `MAX_PATH`: handled with directory-relative operations; nothing depends on path length.
- Secrets (SSH/TLS keys, `.env`, credentials, password databases, cloud tokens, …) are recognised by name and content and overwritten like `shred -n 3 -z -u` — everything else is simply deleted, which is fast.

## Usage

```bash
rmshred build/                  # analyze → preview → confirm → delete
rmshred -v build/               # preview with size tree, largest/newest files, file types
rmshred --check project/        # analyze only; exit 3 if something is blocked
rmshred -y old-checkout/        # no prompt (required without a terminal)
rmshred -rf tmp/                # rm muscle memory: -r is accepted (recursion is always on), -f = --yes + ignore missing
rmshred --shred-all /mnt/hdd/old   # overwrite every file (downgraded on SSD/CoW unless --shred-all=always)
rmshred --exclude '*.log' dir/  # keep matching entries (and their parent directories)
rmshred --plan-out plan.json --check dir/   # machine-readable plan
```

Example preview (default):

```text
Delete /home/ann/src/shop/  → gone afterwards
  48,912 files · 6,120 dirs · 412.0 MiB on disk
  newest change: 3 days ago  src/cart.ts
  contents: node_modules/ 388.1 MiB · .git/ 14.2 MiB · dist/ 7.0 MiB
            src/ 2.4 MiB · public/ 512.0 KiB · .env 4.0 KiB · … 9 more (40.0 KiB)

  shred            2   .env, content: GitHub token (1.2 KiB, overwritten before deleting)
  permissions fixed first on 2 entries: chmod u+wx on directory ×2

  ⚠ git repo shop: 1 branch not pushed or behind (feature/checkout); has stashed changes
  ⚠ 1 hard-linked file also exists outside the target: 4.0 KiB is not freed
  ⚠ overwriting 2 file(s) on ext4 on SSD (nvme0n1) is best-effort: SSD: wear levelling may keep old copies; …

Delete /home/ann/src/shop (48,912 entries, 412.0 MiB on disk, 2 overwritten first)? [y/N]
```

What the preview tells you:

- **Is it the right folder?** The resolved absolute path (a symlink target says that only the link is removed), the contents sorted by size, and the newest change. Targets with at most 12 entries are listed entry by entry.
- **How much is freed?** Space **on disk** (allocated blocks, like `du`); the apparent size is added when it differs noticeably (sparse or compressed files). Hard-linked files count once, and only if every name is inside the targets.
- **What stays?** Whether each target is gone afterwards or stays (and why), plus a `stays` line with the space that remains occupied. Excluded and other-filesystem subtrees are not scanned; their size is unknown.
- **Warnings** sit right above the prompt: git repos with work that may exist nowhere else (no remote, unpushed branches, stashes — found by reading `.git`, without running git), files modified in the last 10 minutes, entries owned by other users, hard links whose space is not freed, filesystems where deleting does not free space (snapshots, overlay lower layers) or deletes for everyone (NFS/SMB/FUSE).

On a terminal the preview is coloured by meaning: the target line and the total size are bold, sizes are emphasised by their share of the total (≥ 25 % bold, < 1 % dim), folders are blue, the directory part of a path is dimmed so the name reads first, changes younger than 10 minutes are yellow, and a red ⚠ marks work or data that may exist nowhere else (unpushed git work, other users' files). `--color=never`, `NO_COLOR` or output to a pipe/file give plain text.

More detail:

| Flag | Shows |
|---|---|
| `-v` | the preview enriched: a size tree (depth ≤ 4, small subtrees collapsed), the largest and newest files, file types, owners. During deletion: the progress bar, as without `-v` |
| `-vv` | every entry sorted by path (what happens to it, size on disk, age), then the preview. During deletion: one line per action |
| `--git` | also runs `git status` in the repos found, to report uncommitted and untracked files. This runs git inside the target, which can execute code configured in a repo (filters); use it only for repos you trust. Refused when running as root/Administrator |

| Category | Meaning |
|---|---|
| `delete` | removed as-is |
| `shred` | secret: overwritten (3 random + 1 zero pass, rounded to the block size, only allocated ranges), truncated, renamed, deleted |
| permissions fixed first | (a note, not a category: these entries are part of `delete`/`shred`) needs a permission change first — only on entries you own, only inside the target, only after confirmation (`--no-fix` to forbid) |
| `opaque` | an unreadable directory of yours: made readable, then its contents are handled by the same rules |
| `blocked` | cannot be removed with your rights; listed with reason and remedy. With blocked entries rmshred asks whether to delete the rest (or, on Linux, to re-run with sudo — see below); `--partial` says yes non-interactively |
| `skip` / `kept` | excluded, other filesystem (use `--cross-fs`), or a directory that stays because something inside stays |

## How effective is overwriting?

| Storage | Overwriting | rmshred |
|---|---|---|
| HDD with ext4 / XFS / NTFS | effective | overwrites |
| SSD / NVMe, or unknown (VM disks, RAID, network, overlay) | best-effort: wear levelling may keep old copies | overwrites secrets and warns; `--shred-all` asks |
| btrfs, ZFS, bcachefs, f2fs, APFS, ReFS, snapshots | ineffective: writes go to new blocks | overwrites secrets and warns; `--shred-all` plainly deletes (unless `=always`) |

For whole disks (e.g. returning a rented server) file-level tools are the wrong level — use `nvme sanitize`, ATA Secure Erase, `blkdiscard`, or a full-device overwrite for HDDs, ideally on an encrypted disk whose key you destroy. See the [design, §9](docs/design.md).

## Safety

- The analysis is read-only — no permission, symlink or file is touched before you confirm.
- Links (symlinks, junctions) are removed, never followed. FIFOs, sockets and device nodes are removed by name, never opened.
- Every entry is re-identified (device + inode) before it is touched; anything that changed since the analysis is left alone.
- Nothing outside the targets is modified: permission fixes only apply to entries inside them (via `O_PATH` + identity check, never through a symlink), and a secret with **other hard links is deleted without overwriting** — overwriting the shared inode would destroy the content under the other names.
- `path/` on a symlink removes the link, not the target's contents.
- Refused targets: `/`, volume roots, system directories and their direct children, your home directory, its ancestors and other users' homes, and paths configured in `[protect]`.
- No crossing into other filesystems / mount points unless `--cross-fs`.
- Ctrl-C during analysis exits immediately; during deletion it finishes the current entries and reports what is left (exit 130).

## Entries that need root (Linux)

When some blocked entries could be removed by root (owned by someone else: parent directory not writable, sticky directory, unreadable directory, unwritable secret), the prompt offers to re-run the whole command elevated:

```text
Plan incomplete: 4 entries (312.0 MiB on disk) blocked — 3 need root, 1 immutable.
  [y] delete the rest (2.9 GiB on disk)
  [e] elevate: re-run with sudo (root can remove 3 of 4)
  [r] re-check
  [N] cancel
```

- `e` deletes nothing itself. It runs `sudo <rmshred> <your arguments>` in the same directory; root analyzes from scratch, shows its own preview and asks again — `--yes` is never added. rmshred then exits with the child's exit code (if sudo itself fails, e.g. on a wrong password, that is sudo's code, usually 1). Ctrl-C goes to the child; the waiting parent ignores it.
- Your config survives: sudo usually sets `HOME=/root`, so the child gets `--config <your config file>` (or `--no-config` if you have none, so root's own config is not used either) and `--protect <your home>`. The full command line is printed before it runs.
- Offered only when it helps — at least one blocked entry that root can remove; not for immutable flags, read-only filesystems, mount points, locks or the parent of a target — and only interactively: not when already root, not with `--yes`/`-f`, `--partial` or `--check`, not without a terminal, and not if sudo is not in `PATH`. If *nothing* can be deleted with your rights, the same prompt is shown without `[y]` (cancel exits 3, as before).
- `elevate = "doas"` or `elevate = "run0"` in the config uses that tool instead of sudo.
- The child writes `--log` as root (mode 0600, so only root can read it) and rewrites the `--plan-out` file.
- Windows has no `e`; such entries say "run rmshred elevated (as Administrator)".

## Windows

- All operations are relative to open directory handles (`NtCreateFile`); paths longer than `MAX_PATH` work without `\\?\` tricks, and junctions/symlinks are removed, never followed.
- Deletion uses POSIX semantics and ignores the read-only attribute, so read-only `.git` objects go away and no "delete pending" leftovers block the parent directory (Windows 10 1809 / Server 2019 or newer).
- The analysis probe-opens every entry with the access the deletion needs; ACL denials and files **locked by other processes are reported before anything is deleted, with the process name and PID** (Restart Manager). Running `.exe`/`.dll` files are detected the same way.
- Elevated (Administrator): entries the ACL denies are opened with backup/restore privileges, without changing their ACL. Only if that fails, ownership is taken and the ACL replaced — always reported and logged. `--no-take-ownership` turns both off.
- Cloud-synced folders (OneDrive, Nextcloud) are detected: deleting there also deletes in the cloud. Placeholders are never downloaded (no content sniffing, no overwrite).
- Secrets: alternate data streams are overwritten too; NTFS-compressed files and ReFS are reported as "ineffective" storage. SSDs are detected via the seek-penalty property (not WMI).
- PowerShell: a quoted path ending in a backslash (`'.\Dir Name\'`) is mangled by PowerShell; rmshred detects this and explains it.

## Exit codes

`0` done · `1` partial (failures, kept entries, missing paths) · `2` error / nothing done · `3` plan incomplete (`--check` with blocked entries, or blocked entries without `--partial`) · `4` declined at the prompt · `130` interrupted

Notes: `-f` implies `--yes` but **not** `--partial` — a plan with blocked entries is refused (exit 3) unless `--partial` is given. If everything is blocked, `--partial` has nothing to do and also exits 3. `--log`/`--plan-out` must not point inside a target. After `[e] elevate` the exit code is the elevated run's (or sudo's, if it fails before starting rmshred).

## Configuration

Optional, `~/.config/rmshred/config.toml` (Linux) or `%APPDATA%\rmshred\config.toml` (Windows). Unknown keys are errors; lists only add to the built-in defaults. `--config FILE` reads another file, `--no-config` none at all; `--protect PATH` (repeatable) adds a protected path on the command line.

```toml
elevate = "sudo"                          # Linux: sudo | doas | run0, for the [e] prompt choice

[secrets]
patterns = ["*.sqlite", "backup-*.tar"]   # additional secret patterns
sniff = true                              # content sniffing of small files
passes = 3                                # random passes before the zero pass

[protect]
paths = ["/data/archive"]                 # refuse these and their ancestors

[exclude]
patterns = ["*.keep"]
```

## Installation

Download a prebuilt binary for Linux (static) or Windows from the
[releases page](https://github.com/paul-klima/rmshred/releases/latest),
or build it yourself:

## Building

Requires a recent stable Rust toolchain.

```bash
make release        # target/release/rmshred
make check          # fmt, clippy -D warnings, tests, Windows cross-check
```

All `make` targets run cargo with `nice -n 10`.

## Documentation

- [Design](docs/design.md) — goals, design, decisions
- [Git workflow & releases](docs/git-workflow.md) — git-flow branching, CI, release procedure

## License

Copyright (c) 2026 Paul Klima.

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in rmshred by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
