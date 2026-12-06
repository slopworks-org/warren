# Warren — rules for Claude Code

Self-hosted WireGuard hub: a server for one VPS and a tiny agent for routers.
See README.md for what it does and how it works.

## Layout

```
crates/
  proto/   agent↔server wire formats, tokens, HMAC; dependency-light, shared with the agent
  wgctl/   hand-written netlink control of WireGuard, links and addresses (libc only, Linux)
  agent/   the `warren` binary
  server/  the `warren-server` binary and library: API, web admin, ACME, hub
    web/   admin UI (HTML/JS/CSS), embedded into the binary with include_str!
    tests/ e2e.rs, the end-to-end test (ignored by default, run by scripts/e2e.sh)
android/   native Android client (Kotlin/Compose + Go wireguard-go JNI bridge)
docs/      Android enrollment and lab documentation
dist/      config sample, systemd units, OpenWrt init scripts, Dockerfiles, install.sh
scripts/   build, packaging, Linux container and gate scripts
```

## Conventions

- Rust toolchain pinned in `.tool-versions`; `source env.sh` puts it on PATH in
  non-interactive shells.
- The agent is size-critical: it depends only on `std`, `libc`, `x25519-dalek`
  and `warren-proto`, and is built with `--profile agent`. Don't add
  dependencies to it, or to `proto`/`wgctl`, which it links.
- Workspace lints are strict (clippy `pedantic`, no `unwrap`/`expect`/`panic`
  outside tests, `missing_docs`); the gate runs clippy with `-D warnings`.
  Silence a lint only locally, with a comment saying why.
- Netlink, TUN and the e2e test are Linux-only. On macOS run them through
  `just linux <command>` (a privileged container).

## Commands

- `just` lists every command; each recipe is a thin wrapper over `scripts/`.
  CI and lefthook call `scripts/check.sh` directly, so keep the logic in the
  scripts.
- Gate: `just check` = format + clippy + test; one step: `just check clippy`.
- Linux gate on macOS: `just check-linux`; any command in the container:
  `just linux <command>`.
- Pre-commit: `lefthook install` sets up a hook with the same gate;
  `LEFTHOOK=0 git commit` skips it once.
- Format: `just fmt`.
- End-to-end test: `just e2e` (Docker).
- Builds: `just agent [aarch64|armv7|x86_64 ...]`, `just server [amd64|arm64]`,
  `just ipk`; output in `dist/out/`.
- Release: bump `version` in `Cargo.toml`, merge, then push the tag
  `v<version>` from main. `.github/workflows/release.yml` builds everything
  and publishes it with `dist/install.sh`, the one-line installer, which reads
  the release's file names; keep the two in step.

### Definition of done

- **Everything in the repo is written in English** — code, comments, docs, commit messages, issues and PRs (title and body), whatever language the task was discussed in. The only exception is localization: translations into other languages.
- **Branching:** once the repo is on GitHub (`origin` remote exists), never commit to `main` or merge locally — start each task on a fresh branch off `origin/main` named `<type>/<short-task>` (`fix/`, `feat/`, `refactor/`, `chore/`) and squash-merge on GitHub. Before the repo is on GitHub, commit straight to `main`, one logical conventional commit at a time.
- **One cohesive change = one branch = one PR.** Ship a complete feature in one PR rather than splitting by line count, but keep unrelated refactors or separate tasks in separate PRs.
- **PR title is the squash commit subject:** conventional commit with a required scope, enforced by `.github/workflows/pr-title.yml` (`feat`, `fix`, `refactor`, `chore`, `docs`, `test`, `ci`, `perf`, `revert`; lowercase imperative subject, no trailing period). Add new module scopes to that workflow. The body follows the PR template and describes this PR alone.
- **No AI attribution.** No `Assisted-by:` / `Co-Authored-By: <LLM>` trailers, no agent author/committer identities, and no "Generated with …" lines in PRs or commits.
- **Before opening:** `just check` green, then open the PR and report its URL.
