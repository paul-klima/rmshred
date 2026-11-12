# Git Workflow & Releases

## Branches

| Branch | Purpose | Rules |
|---|---|---|
| `main` | Released states only | Every commit is a `--no-ff` merge from `develop` (or a `hotfix/*`) and carries a release tag. No direct commits. |
| `develop` | Integration | Must always build, pass `make check` on Linux, and cross-compile for Windows (`x86_64-pc-windows-gnu`). No direct commits except version bumps and merges. |
| `feat/<milestone>-<topic>` | New work, e.g. `feat/m1-core`, `feat/m2-windows` | Branch from `develop`; merge back with `--no-ff` once `make check` is green; delete after merge. |
| `fix/<topic>` | Bug fixes on `develop` | Same rules as `feat/*`. |
| `docs/<topic>` | Docs-only changes | Same rules as `feat/*`. |
| `hotfix/<version>` | Urgent fix for a release | Branch from `main`; merge into `main` (tag) **and** `develop`. |

## Versioning

- [SemVer](https://semver.org/).
- `Cargo.toml` on `develop` always carries the **next** version to be released (e.g. `1.0.0-alpha.1`). It is bumped right after each release.
- Pre-release ladder (used up to 1.0.0; 1.0.0 itself was released without the beta/rc gates — the Windows backend was never executed, see the CHANGELOG):

| Tag | Gate |
|---|---|
| `v1.0.0-alpha.N` | Linux feature-complete for the milestone; full Linux test suite green |
| `v1.0.0-beta.N` | Windows backend **executed** on real Windows (CI runner or the manual test matrix in the [design](design.md), §6). Code that has only been cross-compiled is never tagged beta. |
| `v1.0.0-rc.N` | Feature-complete on both platforms, docs match `--help` |
| `v1.0.0` | An rc used without new findings |

## Release procedure

1. On `develop`: `make check` green, `CHANGELOG.md` section for the version filled in, and the version in `Cargo.toml` matches.
2. `git checkout main && git merge --no-ff develop -m "Release vX.Y.Z"`
3. `git tag -a vX.Y.Z -m "rmshred X.Y.Z"` (annotated; the message lists the highlights).
4. `git checkout develop`, bump `Cargo.toml` to the next version, commit `chore: bump version to …`.

## Commits

- [Conventional Commits](https://www.conventionalcommits.org/): `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `build`, `ci`, `chore`; the scope is optional (`feat(windows): …`).
- One logical change per commit; tests go with the change they cover.
- Messages, code, comments and docs are in English.

## Checks (`make check`)

- `cargo fmt --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test`
- `cargo clippy --target x86_64-pc-windows-gnu --all-targets -- -D warnings` (cross-check, does not run anything)

**CI is not set up yet.** Once the repository is hosted, add a pipeline that runs `make check` on Linux and the Windows test suite on a Windows runner; that pipeline is the gate for beta tags.
