# Design — `rmshred`: robust `rm -rf` with secret shredding

- **Product name:** `rmshred` (binary and crate)
- **Decisions:** §8 · **Branching and releases:** [Git Workflow](git-workflow.md)

---

## 1. Product Definition

### 1.1 One sentence

> **Reliably delete large directory trees on Windows and Linux, in one run, whatever the permissions and path lengths. Tell the user *before* touching anything whether that will work. Overwrite detected secret files on the way out, and be honest about how effective that is.**

### 1.2 Primary use cases

1. **Remove large project trees:** `.git` (read-only objects), `node_modules` (deep, many junctions/symlinks), build output, with mixed permissions and paths over 260 characters, on Windows and Linux.
2. **Clean up data on servers before handing them back:** the home directories, deployment directories and configs on a rented server. Files like `.env`, keys and credentials get overwritten. Everything else is deleted fast.
3. **Delete folders on managed Windows machines,** with cloud sync (OneDrive, Nextcloud), EDR (SentinelOne, Defender) and files locked by other processes.

### 1.3 Explicit non-goals

- **Erasing whole disks or devices** (rented-server disks, SSD sanitize). That is a different tool at a different level. It is covered by a separate runbook/script (§9), not by this tool.
- **"Forensically secure" claims.** Overwriting is *best-effort* and is labelled per file as effective, best-effort or ineffective, depending on the storage.
- Freeing space on a whole volume (as `sdelete -c` does), a GUI, network filesystems in the first version, macOS.

### 1.4 Design principles

1. **Nothing changes before confirmation.** The analysis is strictly read-only. This includes symlinks, permissions and attributes.
2. **The analysis predicts the actual outcome.** Every entry gets a status (`delete` / `shred` / `fix→delete` / `blocked` / `opaque` / `skip`) with a reason and a remedy. A plan that cannot complete is visible *before* deletion, and the exit code says so.
3. **Fail as a whole, not halfway.** Default: if anything in the plan is `blocked`, ask whether to proceed partially, or abort. A half-deleted tree is never a silent result.
4. **Never follow links.** Symlinks, junctions, mount points and cloud placeholders: only the link itself is removed. The target is never touched, and nothing crosses into another filesystem or volume.
5. **Overwrite only what matters.** Secrets are overwritten. Everything else is plainly deleted, which is about 100× faster on trees of small files than overwriting and syncing every file.
6. **Be honest per file.** "overwritten (HDD/ext4)", "best-effort (SSD)", "ineffective (btrfs snapshot / CoW)": never "shredded" without qualification.
7. **One core, two thin platform backends.** Shared plan model, classification and UI; the platform code is limited to scan / probe / fix / delete / overwrite. Windows is tested on Windows.

### 1.5 Why analyze first

Most ways a plain `rm -rf` fails on a large tree are knowable up front: a parent directory without write permission, a sticky directory owned by someone else, an immutable flag, a directory that cannot be listed, an ACL that denies `DELETE`, a file another process holds open. A tool that only discovers these while deleting leaves a half-deleted tree behind. Checking *overwrite* permission is not enough either: deletability is decided by the **parent** directory (Unix) or by `DELETE` / `FILE_DELETE_CHILD` access and sharing modes (Windows). The analysis therefore models deletability itself, per entry and per directory, and the test suite checks that the prediction matches the outcome.

---

## 2. User Experience

### 2.1 CLI

```text
rmshred  <PATH>...                 analyze → preview → confirm → execute
rmshred  --check <PATH>...         analyze only (alias --dry-run); exit 0 = plan complete, 3 = blocked entries
rmshred  <PATH>... --yes / -y      skip the prompt (required when stdin is not a TTY)

Recursion is always on. -r / -R / --recursive are accepted and ignored (muscle memory);
-f means --yes plus "ignore missing paths".

Permissions
  (default)                        fix what we own, no flag needed: Unix chmod u+w/u+rwx on own
                                   entries; Windows read-only attribute is ignored at delete time
  --no-fix                         never change permissions; such entries become 'blocked'
  (default, Windows, elevated)     open ACL-blocked entries with backup/restore privileges; take
                                   ownership only as the last resort, always listed as a warning.
                                   Not elevated → entries are 'blocked: run elevated'
  --no-take-ownership (Windows)    never use privileges, never touch owners/ACLs
  (prompt, Linux, not root)        blocked entries root could remove → the blocked prompt offers
                                   [e]: re-run the whole command via sudo (config `elevate`:
                                   sudo | doas | run0); see §2.2
  --partial                        proceed even if some entries are blocked (default: ask)

Secrets
  (default)                        detect secrets by name + content sniff, overwrite them
  --secret <GLOB>                  additional secret patterns
  --no-secrets                     plain delete everything (fastest)
  --no-sniff                       name patterns only, never read file contents
  --shred-all[=auto|always]        treat EVERY file like a secret: per-file equivalent of
                                   GNU `shred -n 3 -z -u` (see §3.4); slow, for HDD cleanups.
                                   Downgraded on SSD/CoW storage unless =always (§3.4)
  --passes <N>                     random passes before the final zero pass (default 3 → 3 + 1;
                                   error if N < 1 or N > 35)

Scope & safety
  --exclude <GLOB>                 keep matching entries (their parent directories stay)
  --cross-fs                       allow descending into other filesystems/volumes (default: no)
  -j <N>                           parallelism (default: auto)

Output
  -v                               enriched preview: size tree, largest/newest files, file types
  -vv                              every entry (sorted), and every action during execution
  --git                            also run `git status` in repos inside the targets (opt-in:
                                   runs code a repo may configure; refused when elevated)
  --color <auto|always|never>      colour by meaning (auto: terminal and no NO_COLOR)
  -q, --log <FILE>                 (log mode 0600, full relative paths, records skips)
  --plan-out <FILE.json>           write the analysed plan (for review / audit)
  --config <FILE>                  alternative config file
  --no-config                      read no config file at all
  --protect <PATH>                 additional protected path (like `[protect] paths`)
```

### 2.2 Analysis output (example)

```text
Delete D:\work\old-project\  → gone afterwards
  41,902 files · 6,311 dirs · 1.9 GiB on disk
  newest change: 8 months ago  src\main.cpp
  contents: build\ 1.4 GiB · .vs\ 310.0 MiB · src\ 120.0 MiB · .git\ 64.0 MiB
            third_party\ 12.0 MiB · … 7 more (1.2 MiB)

  shred            9   .env ×3, id_ed25519, *.pem ×5 (14.0 KiB, overwritten before deleting)
  blocked          2
    └─ locked by devenv.exe (PID 4711): 2  .vs\…\a.vsidx, .vs\…\b.vsidx
         → close the listed program(s), then re-check
  stays            5   312.0 KiB on disk: blocked, skipped and the folders containing them
  permissions fixed first on 287 entries: clear read-only attribute ×287

  ⚠ git repo old-project: no remote: its commits exist only here
  ⚠ overwriting 9 file(s) on NTFS on SSD is best-effort: SSD: wear levelling may keep old copies; …

Plan incomplete: 2 entries (8.0 KiB on disk) blocked — 2 locked.
  [y] delete the rest (1.9 GiB on disk)
  [r] re-check
  [N] cancel
```

The preview answers three questions before anything is changed (design principle "analyze first", §1.5):

1. **Right target?** Resolved absolute path; contents by size (≤ 12 entries: every entry); newest change of a file (directory times and `.git` internals are ignored); git repos with work that may exist nowhere else; entries owned by other users.
2. **How much is freed?** Allocated bytes ("on disk"), hard links counted once and only when every name is removed; apparent size only when it differs by > 20 %. Filesystems where deletion frees nothing (CoW snapshots, overlay lower layers) or propagates (network/FUSE) are named (`StorageInfo::delete_note`).
3. **What stays?** Per target "gone afterwards" / "stays (reason)"; a `stays` line with the remaining space; skipped subtrees are marked "not scanned, size unknown".

Warnings are printed last, next to the prompt. The data is free: `statx` already runs per entry (now also `BLOCKS | MTIME`); on Windows `AllocationSize` and `LastWriteTime` come with the directory listing. Owners and hard-link counts are not collected on Windows (a handle per file).

**Git check.** By default rmshred only *reads* `.git/config`, loose refs and `packed-refs` (≤ 20 repos): no remote, branches whose upstream ref differs or is missing, `refs/stash`. It never runs git by default, because git can execute code configured inside a repository (`core.fsmonitor`, clean filters) — and the trees people delete are often downloaded ones. `--git` adds `git status` (fsmonitor disabled, optional locks off, 3 s timeout per repo) and is refused when elevated.

**Colour** carries meaning only, so the eye lands on what is deleted, how big it is and what is risky: target line and total size bold; sizes by share of the total (≥ 25 % bold, < 1 % dim); folders blue, links cyan; the directory part of paths dim; ages < 10 min yellow, > 1 day dim; tree lines and counts dim; red ⚠ for work or data that may exist nowhere else (unpushed git work, other users' files), yellow ⚠ for the rest. Cells are padded before they are painted, and wrapping measures the visible width, so escape codes never shift columns. No colour unless stdout is a terminal (or `--color=always`); `NO_COLOR` is honoured.

**Levels.** Default as above. `-v` replaces the contents line with a size tree (children ≥ 2 % of the target, expanded when ≥ 10 %, depth ≤ 4, ≤ 50 lines) and adds largest/newest files, file types and owners. `-vv` prints every entry sorted by path first (closing the pipe, e.g. `| head`, is not an error).


- Lines are aggregated by reason and directory, and every `blocked` group carries an actionable remedy.
- **Elevation (Linux).** If at least one blocked entry would be removable by root (`Blocked::elevation_would_help`: parent not writable, sticky dir, unlistable dir, unwritable secret — not immutable, read-only fs, mount point, locked, parent of a target, error), the prompt adds `[e] elevate: re-run with sudo (root can remove X of Y)`. Choosing it changes nothing: the parent runs `sudo <current_exe> --config <resolved config> | --no-config --protect <home> <original args>` in the same directory, waits (ignoring SIGINT/SIGTERM/SIGHUP, which the child handles) and exits with the child's code. Root re-analyzes from scratch and asks again; `--yes` is never added and the old plan is never passed on. The config path is resolved before elevating because sudo resets `HOME`; without a config file the child gets `--no-config`, so root's own config is not used. Not offered when already root, with `--yes`/`-f`/`--partial`/`--check`, without a TTY, or if the tool is not in `PATH`. When nothing at all can be deleted, the prompt is shown without `[y]`. Windows keeps the "run elevated" remedy and has no `[e]`.

### 2.3 Execution output

- A progress bar with entries/s and bytes for secrets.
- The final summary repeats the plan categories with the *actual* outcome.
- Exit codes:
  - 0 = everything removed
  - 1 = partial (reasons listed)
  - 2 = nothing removed / fatal
  - 3 = plan incomplete (`--check` found blocked entries, or blocked entries without `--partial`)
  - 4 = declined at the prompt
  - 130 = interrupted (lists what remains)
  - after `[e] elevate`: the elevated child's code (or the elevation tool's own, e.g. sudo's 1 on failed authentication)

---

## 3. Two-Phase Model (core of the design)

### 3.1 The plan

The plan is a tree that mirrors the filesystem (`src/model.rs`):

```rust
struct Plan  { roots: Vec<Root>, storages: Vec<StorageInfo>, warnings: Vec<String>, … }
struct Root  { given: PathBuf, canonical: PathBuf, node: Node, … }
struct Node {
    name: OsString,                // never lossy-converted
    kind: Kind,                    // File | Dir | Link | Special (FIFO/dev/sock)
    id: ObjectId,                  // Unix: (st_dev, st_ino); Windows: (volume serial, 128-bit file id)
    size: u64, disk: u64,          // apparent size (files) / allocated bytes on disk
    mtime: i64,                    // last modification (preview: newest change, recent files)
    nlink: u32,                    // hard links: freed space and secrets with other names
    foreign: Option<u32>,          // owner uid if not the running user (Linux)
    action: Action,                // Delete | Shred | Skip(reason)
    status: Status,                // Ready | Blocked(reason + remedy) | Opaque
    fixes: Fixes,                  // permission changes needed first (chmod, read-only, elevation, ownership)
    secret: Option<SecretReason>,  // name pattern | content sniff | --shred-all
    storage: usize,                // index into Plan::storages (effective / best-effort / ineffective)
    children: Vec<Node>,
    …
}
```

### 3.2 Phase 1: analysis (read-only, parallel scan)

| Question | Linux | Windows |
|---|---|---|
| Can I list the dir? | `openat(O_DIRECTORY\|O_NOFOLLOW)`; `EACCES` → `Opaque` (fixable if own: `u+rwx`) | `NtCreateFile` relative to the parent handle, `FILE_LIST_DIRECTORY`, `FILE_OPEN_REPARSE_POINT` + backup intent |
| Can I unlink the entry? | parent: `faccessat(W_OK\|X_OK, AT_EACCESS)`; sticky parent → must own file or dir (or `CAP_FOWNER`); `STATX_ATTR_IMMUTABLE`/`APPEND` → blocked; read-only fs → blocked | **probe-open** with `DELETE` access + `FILE_SHARE_READ\|WRITE\|DELETE` → checks ACL (`DELETE` or parent `FILE_DELETE_CHILD`), ownership and locks in one call; close immediately |
| Can I overwrite? (secrets only) | `faccessat(W_OK)`; own → fix `u+w` | probe-open adds `FILE_WRITE_DATA`; read-only attribute → fixed in phase 2 |
| Who holds a lock? | (n/a; Unix allows unlinking open files) | Restart Manager: `RmStartSession` → `RmRegisterResources` → `RmGetList` → process name + PID; also used for running `.exe`/`.dll` |
| What kind of object? | `d_type` / `statx(AT_SYMLINK_NOFOLLOW)`; FIFO/dev/socket → delete the name only, never open | reparse tag (`IO_REPARSE_TAG_SYMLINK`/`MOUNT_POINT` = link; cloud tags = placeholder → delete without hydrating) |
| Same filesystem? | `statx(STATX_MNT_ID)` compared with the parent's (catches bind mounts) | volume serial number + mount-point reparse tag |
| Is it a secret? | name patterns (case-insensitive, ~80 defaults) + content sniff of small files (`-----BEGIN … PRIVATE KEY-----`, `openssh-key-v1`, PGP, `PuTTY-User-Key-File`, AWS/GitHub/GitLab/Slack token prefixes) | same |
| How effective is overwriting? | per mount: rotational flag (sysfs, through device-mapper), fs type (CoW / journal / compression), "unknown" stated explicitly | per volume: `IOCTL_STORAGE_QUERY_PROPERTY` (`StorageDeviceSeekPenaltyProperty`), fs name, compression/EFS attributes, VSS present |

**Linux analysis is complete:** these checks fully decide whether a delete will succeed.

**Windows analysis is "best possible":** a probe-open is authoritative at the moment it runs, but locks can come and go. The execution phase still handles errors, and the summary says so.

### 3.3 Phase 2: execution (after confirmation)

1. **Re-verify identity.** Open each entry relative to its parent handle and compare `ObjectId`. On mismatch, skip it as `changed since analysis` (no TOCTOU follow-through).
2. **Apply fixes,** minimal and per entry:
   - **Linux:** `chmod` adding only the needed bits (`u+wx` on dirs, `u+rwx` for opaque dirs), through an `O_PATH` handle whose identity is checked, never through a symlink. Opaque subtrees are then scanned with the same rules, and newly found content is handled by the confirmed policy (secrets still shredded). The summary reports "N entries found after fix". Modes of directories that stay (kept entries) are restored.
   - **Windows:** no attribute change is needed for delete (see 3). When elevated (default, unless `--no-take-ownership`), ACL-blocked entries are opened with backup/restore privileges. Only if that fails is ownership taken (only on `ACCESS_DENIED`, after the identity and link-count checks, without propagating to the subtree). Every ownership change is reported, also when the delete fails afterwards.
3. **Delete,** handle-based, children before parents:
   - **Linux:** `unlinkat(dirfd, name, 0 | AT_REMOVEDIR)`; no fsync for plain deletes.
   - **Windows:** `SetFileInformationByHandle(FileDispositionInfoEx, DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE)`. The name disappears immediately, so there is no delete-pending / `DIR_NOT_EMPTY` race and no retry loops are needed. The minimum supported OS is Windows 10 1809 / Server 2019, so the only fallback needed is `FileDispositionInfo` (clearing the read-only attribute first) for **filesystems** that lack POSIX semantics (FAT/exFAT, some network or third-party filesystems).
4. **Shred secrets:** see §3.4.
5. **Handle interrupts:** the first Ctrl-C finishes the current entries (including a running overwrite), stops, and prints what remains; a second one exits at once. Exit 130.

### 3.4 Shred procedure (secrets, and every file with `--shred-all`)

The goal is per-file parity with GNU `shred -n 3 -z -u`, the closest equivalent of what users expect from "shred":

| GNU `shred` | rmshred | Notes |
|---|---|---|
| `-n 3` random passes | `--passes 3` (default) | CSPRNG, refilled per chunk |
| `-z` final zero pass | always on | hides that the file was shredded and makes compressed-fs behaviour visible in tests |
| sync after each pass | `fsync` after each pass | |
| rounds size up to the full last block (unless `-x`) | **round up to `st_blksize`** / cluster size | overwrites the slack after EOF in the last block; harmless because the file is deleted afterwards |
| `-u` / `--remove=wipesync`: rename to shorter and shorter names of zeros, syncing the dir each time, then unlink | rename to random names of decreasing length (`RENAME_NOREPLACE`) + dir fsync, then unlink | hides the name length in directory blocks |
| sparse files: writes the whole size | writes only allocated ranges (`SEEK_DATA` / `FSCTL_QUERY_ALLOCATED_RANGES`) | holes hold no data; avoids ENOSPC |
| `-f` change permissions if needed | default fix-own policy (§3.3) | |
| works on block devices | **no**: devices are out of scope (§9) | |
| overwrite without removing (no `-u`) | **no** | this tool always deletes |

**Extras beyond GNU shred:**
- The file is truncated and `user.*` xattrs are removed before unlink.
- Windows: alternate data streams of a shredded file are each overwritten, not just deleted.
- Per-file storage note: "effective" (HDD + in-place fs), "best-effort" (SSD), "ineffective" (CoW / snapshot / compressed fs). The analysis warns when `--shred-all` would write `4 × size` to an SSD (wear, time) without real benefit.

**Not overwritten, but deleted and listed in the summary:**
- Secrets with **other hard links** (`nlink > 1`, re-checked right before overwriting): the shared content may be reachable outside the target, and overwriting it would destroy data the user did not ask to delete.
- Windows files stored behind a reparse point (cloud placeholders, dedup, WOF-compressed): overwriting would hydrate or rewrite them somewhere else.

#### Storage where overwriting doesn't help (decision 9)

Each root/mount is classified once in phase 1:

| Class | Typical cases |
|---|---|
| **Effective** | HDD + in-place fs (ext4, XFS, NTFS uncompressed) |
| **Best-effort** | SSD/NVMe + in-place fs; **unknown** storage (VM disks, HW RAID, network, overlay, detection failed) |
| **Ineffective** | CoW fs (btrfs, ZFS, bcachefs, APFS, ReFS); f2fs; fs-level compression; snapshots present (btrfs/ZFS snapshots, VSS) |

What happens per class:

| | Secrets (default) | `--shred-all` (all other files) |
|---|---|---|
| **Effective** | overwrite, no warning | overwrite |
| **Best-effort** | overwrite + **warning** | **warning with cost estimate**; prompt offers `[d]elete plainly (recommended) / [o]verwrite anyway / [a]bort`; `--yes` takes the recommendation |
| **Ineffective** | overwrite + **warning** + remedy hint (delete snapshots, use encryption) | **plain delete** + warning ("overwriting has no effect on btrfs; N files deleted without overwrite"); `--shred-all=always` forces the overwrite |

**Rationale:**
- **Secrets are never silently skipped.** Detection can be wrong ("unknown" is common in VMs and behind RAID controllers), and overwriting a few small files costs milliseconds. The warning keeps the result honest.
- **`--shred-all` is downgraded where it can't work.** It may mean writing 4 × hundreds of GiB, which costs hours and, on SSDs, wear, for no benefit. Because the analysis shows the downgrade *before* confirmation, nothing is skipped silently.

### 3.5 Performance & parallelism

Sources: a source review of `rmz` / `fuc_engine` (fast `rm`, Linux), `rmx`, and `remove_dir_all` + `fs_at` (the code `rustup` uses to delete on Windows).

**Taken from `fuc_engine` (Linux):**
1. **Never `stat` per entry.** Use `d_type` from `getdents64`. In the common case each file costs exactly one syscall (`unlinkat`).
2. **Large `getdents64` buffer** (256 KiB), so big directories need few syscalls.
3. **Work-stealing parallelism** (rayon): small trees run with almost no overhead, wide trees use all cores.
4. **The last child removes its parent.** When the last subtree of a directory finishes, the directory is removed immediately. There is no global "collect all dirs, sort by depth, rmdir" pass.

**Taken from `remove_dir_all` / `fs_at` (Windows):**
- Opens are handle-relative (`NtCreateFile` with `ObjectAttributes.RootDirectory` = parent handle), with `FILE_OPEN_REPARSE_POINT`. There are no path strings and no `MAX_PATH` issue.
- Delete by handle uses `FileDispositionInfoEx` (`DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE`), with a fallback to `FileDispositionInfo`.
- **Decision:** own FFI on `windows-sys`, modelled on `fs_at`, because the analysis needs probe-opens, reparse tags, link counts, Restart Manager and ownership handling that `fs_at` does not expose.

**Not taken from `rmx`:** its fast path is path-based with `unwrap_unchecked()` on I/O results and `to_str()` on names (undefined behaviour on errors or non-UTF-8 names), and its "shred" may only rename a file without ever overwriting it. Useful as anti-patterns only.

**Our own constraints:**
- **Bounded file descriptors.** Trees with more directories than `ulimit -n` (common default 1024; `node_modules` and `.git` easily exceed it) must not fail with `EMFILE`:
  - phase 1 keeps fds open only for the directories currently being scanned;
  - phase 2 reopens relative to an open ancestor and verifies the `ObjectId`;
  - at startup, the soft `RLIMIT_NOFILE` is raised to the hard limit.
- **Deep trees.** Workers run on 256 MiB stacks with a depth guard of 16384 levels.
- **One traversal.** Phase 1 builds the in-memory tree, and phase 2 executes from it without a second `getdents` (except inside opaque directories).
- **Analysis cost:**
  - **Permission prediction** is per *directory* (one access check plus a sticky check per dir).
  - **Per-file stats** are only needed for sticky dirs, secrets (size, `nlink`), and immutable flags (`statx` `stx_attributes` instead of an `ioctl` per file).
  - **Windows probe-open** costs one open per entry. It is unavoidable for an accurate prediction, it runs in parallel, and it is the same open that the delete path needs anyway.
- **Content sniffing** (decision 6) is the most expensive analysis step: one open + read per small file. To keep it cheap:
  - only regular files ≤ 64 KiB, and only if the name did not already match;
  - skip known non-secret content by path (`.git/objects/**`, `node_modules/**`) and by extension (images, archives, object files, …);
  - files are opened with `O_NOATIME`.
- **Plain deletes skip per-file fsync.** Durability doesn't matter for deletes. The shred path keeps its fsyncs.
- **Budget:** a 50k-file tree without secrets must be removed within 3× the time of `rm -rf` (Linux) and `Remove-Item -Recurse -Force` (Windows).

---

## 4. Architecture

```
src/
  main.rs            thin: calls cli::run
  cli.rs             parse → analyze → render → confirm → execute → report, exit codes
  config.rs          TOML config (deny_unknown_fields; lists only add to the defaults)
  options.rs         resolved options, excludes, interrupt flag
  model.rs           Plan / Node / Status / Blocked (reason + remedy) / Fixes          ← shared
  policy.rs          --shred-all downgrade per storage class                           ← shared
  secrets.rs         name patterns + content sniff                                      ← shared
  storage.rs         storage classes                                                    ← shared
  protect.rs         protected targets                                                  ← shared
  overwrite.rs       pass engine over a `Target` (ranges, write, sync)                  ← shared
  summary.rs         aggregation (sizes on disk, what goes / stays), JSON plan        ← shared
  preview.rs         the pre-delete preview: default, -v tree, -vv list, colour        ← shared
  vcs.rs             git repos inside the targets (read-only check; `--git` status)    ← shared
  elevate.rs         [e]: when to offer it, child command line, run via sudo (Linux)
  report.rs, ui.rs   result counters, log, prompts, colours                            ← shared
  platform/
    linux/           rustix: statx/openat/unlinkat/renameat2, getdents, sysfs storage
    windows/         windows-sys: NtCreateFile, probe-open, POSIX delete, Restart Manager,
                     privileges / ownership, ADS, allocated ranges, seek penalty
```

- **One set of types:** both backends produce the same `Plan` and execute it; the platform layer only provides `analyze` and `execute`.
- **No path strings in the platform layer.** Every operation takes a parent handle plus a name. The user's root argument is resolved once, for display and the protected-path check.
- **Errors:** `Blocked::{ParentNotWritable, StickyNotOwner, Immutable, NotListable, AccessDenied, Locked{holders}, MountPoint, ReadOnlyFs, …}` feeds both the plan statuses and the UI remedies.

---

## 5. Safety Rails

- **Protected paths:**
  - the root `/` or `C:\` and every volume root
  - system directories *and their direct children* (`/usr/*`, `C:\Windows\*`, `C:\Program Files\*`)
  - `$HOME` / `%USERPROFILE%` themselves, every ancestor of them, and other users' home directories
  - The config may only **add** entries; `--i-know-what-i-am-doing` is deliberately not offered.
  - Windows: root arguments containing `:` (stream syntax) are refused, and the real path of the opened root (`GetFinalPathNameByHandleW`) is checked as well, so 8.3 short names cannot bypass the list.
- **Bulk confirmation** always shows totals and root paths. Non-TTY requires `--yes`.
- **Links:** never followed (Linux `O_NOFOLLOW`; Windows `FILE_OPEN_REPARSE_POINT` on *every* open, and reparse tags inspected).
- **Special files** (FIFO, device, socket): the name is removed and the file is never opened.
- **Outputs:** `--log` and `--plan-out` must not point inside a target.

---

## 6. Testing Strategy

- **Plan accuracy matrix:** a data-driven test that builds a tree, runs `--check`, runs the execution, and asserts **prediction == outcome** for every entry. This is the key regression test for the whole concept.
  - **Linux cases:** 0444 files, 0555 / 0000 / 0300 directories, a foreign-owned file (root job), sticky dir, `chattr +i` (root job), symlinks to outside, bind mount, FIFO, non-UTF-8 names, paths over 4096 characters, hardlinked secret.
  - **Windows cases:** read-only attribute, DACL deny `DELETE`, a foreign owner, a file held open without `FILE_SHARE_DELETE` (lock holder reported), junction and directory symlink to outside, paths over 260 characters, trailing dot/space names, ADS on a secret, a compressed secret.
- **Side-effect freedom:** snapshot the tree (metadata + content) before `--check`, abort and refusals. Assert it is identical afterwards.
- **Shred verification:** hardlink the secret before the run, then assert the other name is untouched.
- **CI:** Linux (user + root jobs) and a Windows runner, running fmt, clippy and tests. A manual pre-release checklist on a real managed Windows machine (OneDrive, Nextcloud, EDR).
- **Performance budget:** see §3.5.

---

## 7. Milestones

| # | Milestone | Content | Done when |
|---|---|---|---|
| **M1** | Plan core + Linux | `Plan` model, correct Linux permission analysis incl. directories / opaque / sticky / immutable, `--check` + execution, plain delete, secret shredding, storage classes, aggregated UI, exit codes | the plan accuracy matrix (Linux) is green; 50k files within 3× of `rm -rf` |
| **M2** | Windows backend | handle-relative scan, probe-open, Restart Manager lock holders, POSIX delete with read-only ignore, reparse-tag handling, privileges / take-ownership | the Windows suite is green on a Windows runner; manual test on a managed machine |
| **M3** | Disk wipe runbook | `scripts/wipe-disk.sh` (§9) | plan output verified; erase methods exercised on real hardware |
| **M4** | Polish | `-j` HDD default, benchmarks in CI, docs match `--help` and behaviour | — |
| — | Preview & elevation (released in 1.0.0) | preview (default / `-v` / `-vv`), size on disk, git check, colour; `[e]` re-run via sudo | done on Linux; `[e]` still to be run with a real sudo |

---

## 8. Decisions

| # | Question | Decision |
|---|---|---|
| 1 | Name | **`rmshred`** (binary + crate). Taken alternatives: `rmx`, `rmz`, `rmrf`, `rmtree`, `safe-rm`, `rmsafe`, `obliterate`. |
| 2 | Fix permissions by default | **Yes.** Fixing own entries is the default, with no extra flag; `--no-fix` opts out. |
| 3 | Partially blocked plans | **Ask**, offering to delete everything that is possible so space is freed. `--partial` answers yes non-interactively. |
| 4 | Take ownership on Windows | **On by default** (when elevated), always shown as a warning in the analysis; `--no-take-ownership` opts out. |
| 5 | Minimum Windows version | **Windows 10 1809 / Server 2019.** No legacy-OS fallback; only the filesystem fallback (§3.3). |
| 6 | Content sniffing | **On by default**; `--no-sniff` opts out. |
| 7 | Default secret overwrite | **3 random passes + 1 zero pass** (GNU `shred -n 3 -z` parity, §3.4). |
| 8 | Flag for overwriting every file | **`--shred-all`**: it applies exactly the shred procedure of §3.4, so the name matches the tool and the plan status `shred`. |
| 9 | Behaviour on storage where overwriting doesn't help | Secrets are always overwritten, with a warning; `--shred-all` is downgraded (best-effort → ask, ineffective → plain delete), with `--shred-all=always` to force (see §3.4). |
| 10 | Hard-linked secrets | **Deleted without overwriting** and listed in the summary: the shared content may be reachable outside the target. |
| 11 | Entries only root can remove (Linux) | **Offer `[e]`** at the blocked prompt: re-run the whole command via sudo (or `doas` / `run0`); nothing is deleted first, root re-analyzes and asks again. Config and home protection are passed explicitly (`--config`/`--no-config`, `--protect`). See §2.2. |
| 12 | Git work inside a target | **Read `.git` only by default** (no remote, unpushed branches, stashes); never run git unless `--git`, because git can execute code configured inside a repository. `--git` is refused when elevated. See §2.2. |
| 13 | Which size the preview shows | **Allocated size on disk** (like `du`), hard links counted once and only when every name is removed; the apparent size only when it differs by > 20 %. Labelled "on disk", never "frees". |

---

## 9. Separate: Server Disk Wipe Runbook (out of scope for the tool)

For returning rented servers, erase whole devices from the rescue system instead of deleting files:

| Medium | Method | Notes |
|---|---|---|
| HDD | `shred -v -n0 -z /dev/sdX` (one pass is enough on modern HDDs), or ATA Secure Erase `hdparm --security-erase` | Secure Erase also covers remapped sectors |
| SATA SSD | `hdparm --security-erase(-enhanced)` or `blkdiscard --secure` / `blkdiscard` | drive may be "frozen", which requires a suspend/resume cycle |
| NVMe | `nvme sanitize --sanact=…` or `nvme format --ses=1\|2` | check `nvme id-ctrl` for supported actions |
| HW RAID | controller tools, or overwrite the logical volume | physical disks are hidden |
| VPS | `blkdiscard` / zero the virtual disk; rely on the provider's policy | in future: LUKS from day one → `cryptsetup luksErase` |

Deliverable: `scripts/wipe-disk.sh`, which detects the device type, prints the planned method, requires the device's serial number to be typed in as confirmation, and verifies by sampling reads. The script follows the same "analyze → confirm → execute" idea.
