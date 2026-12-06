# Warren

Gate: `just check` (`scripts/check.sh`). On macOS, run Linux-only netlink/TUN checks via `just check-linux` (`just linux <cmd>`). Source `env.sh` if Rust is not on `PATH` in non-interactive shells.

## Invariants

- Keep gate and build logic in `scripts/`, not `justfile` (`ci.yml` and `lefthook.yml` call `scripts/check.sh` directly).
- Silence a lint only locally, with a reason explaining why.
- Keep release artifact filenames in `.github/workflows/release-build.yml` in step with `dist/install.sh`.

### Definition of done

- **English only** across code, comments, docs, commits, issues, and PRs (except localization).
- **Branching & PRs:** never commit to `main` or merge locally; branch off `origin/main` as `<type>/<short-task>` (`fix/`, `feat/`, `refactor/`, `chore/`), one cohesive change per PR, squash-merge on GitHub.
- **PR title & commits:** conventional commit with a required scope (enforced by `.github/workflows/pr-title.yml`; add new scopes there) and zero AI attribution in commits, PR title, or PR body.
- **Before opening:** `just check` green, then open the PR and report its URL.
