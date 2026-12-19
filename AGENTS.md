# Agents

- Search with `rg`.
- Keep Rust builds small and bounded across worktrees: pass `CARGO_INCREMENTAL=0` for one-shot test or review builds. Share intermediates across worktrees with `build.build-dir` (Cargo 1.96+) and cap `build.jobs` in `~/.cargo/config.toml`.
- Write PRs, issues, and comments in plain words describing the change and the result.
