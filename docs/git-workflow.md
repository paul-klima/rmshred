# Git Workflow & Releases

## Branches: git-flow

The repository follows [git-flow](https://github.com/petervanderdoes/gitflow-avh); `git flow init -d` picks up the defaults below.

| Branch | Purpose | Rules |
|---|---|---|
| `main` | Released states only | Every commit is a `--no-ff` merge of a `release/*` or `hotfix/*` branch and carries a release tag. No direct commits. |
| `develop` | Integration | Must always pass CI (`make check` on Linux, tests on Windows). No direct commits except merges. |
| `feature/<topic>` | New work, fixes, docs, e.g. `feature/windows-elevate` | `git flow feature start <topic>` from `develop`; finish (merge back with `--no-ff`) once CI is green. |
| `release/<X.Y.Z>` | Release preparation | `git flow release start X.Y.Z` from `develop`; only version bump, CHANGELOG and release fixes. |
| `hotfix/<X.Y.Z>` | Urgent fix for a release | `git flow hotfix start X.Y.Z` from `main`; finish merges into `main` (tag) **and** `develop`. |

Version tags are `vX.Y.Z`. Pull requests go against `develop`.

## Versioning

- [SemVer](https://semver.org/).
- The version in `Cargo.toml` is set on the `release/*` (or `hotfix/*`) branch.
- Pre-release ladder (used up to 1.0.0; 1.0.0 itself was released without the beta/rc gates — the Windows backend was never executed, see the CHANGELOG):

| Tag | Gate |
|---|---|
| `v1.0.0-alpha.N` | Linux feature-complete for the milestone; full Linux test suite green |
| `v1.0.0-beta.N` | Windows backend **executed** on real Windows (CI runner or the manual test matrix in the [design](design.md), §6). Code that has only been cross-compiled is never tagged beta. |
| `v1.0.0-rc.N` | Feature-complete on both platforms, docs match `--help` |
| `v1.0.0` | An rc used without new findings |

## Release procedure

1. `git flow release start X.Y.Z`
2. Set `version` in `Cargo.toml` (run `cargo check` to update `Cargo.lock`), move the `[Unreleased]` notes in `CHANGELOG.md` under `## [X.Y.Z] — YYYY-MM-DD`, commit `chore(release): X.Y.Z`.
3. `git flow release finish -m "vX.Y.Z" X.Y.Z` (merges into `main`, tags `vX.Y.Z`, merges back into `develop`).
4. `git push origin main develop --follow-tags`

Pushing the tag starts the **Release** workflow (`.github/workflows/release.yml`): it checks that the tag matches `Cargo.toml`, runs the tests, builds `rmshred` for Linux (static, musl) and Windows (MSVC), and publishes a GitHub release with the CHANGELOG section as notes and a `SHA256SUMS` file. Tags with a pre-release suffix (`-alpha.N`, `-beta.N`, `-rc.N`) become pre-releases.

## Commits

- [Conventional Commits](https://www.conventionalcommits.org/): `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `build`, `ci`, `chore`; the scope is optional (`feat(windows): …`).
- One logical change per commit; tests go with the change they cover.
- Messages, code, comments and docs are in English.

## Checks (`make check`)

- `cargo fmt --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test`
- `cargo clippy --target x86_64-pc-windows-gnu --all-targets -- -D warnings` (cross-check, does not run anything)

## CI

`.github/workflows/ci.yml` runs on every push to `main`, `develop`, `feature/**`, `release/**`, `hotfix/**` and on pull requests:

- **Linux:** `make check` (fmt, clippy, tests, Windows cross-check).
- **Windows:** `cargo clippy` and `cargo test` on a real Windows runner. This job is the gate for beta tags.
