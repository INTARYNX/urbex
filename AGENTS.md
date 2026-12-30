# Building on urbex, for AI agents

urbex collects, indexes and searches data (Rust, compatible with Splunk). People fork it and ask you
for the tool they need. Most tools need no change here: they are **modules**, plain folders installed on
a running urbex, with their own tab and pages.

**Start with the guide in [urbex-front](https://github.com/INTARYNX/urbex-front/blob/main/AGENTS.md).**
Change this repository only when a module needs something the engine cannot do, such as a new kind of
input, a search command or a database, and make that change useful to every module.

## If you change urbex

- Build with the web front inside: see `Without installing` in [README.md](README.md). Without `URBEX_FRONT`, the program has no pages.
- Before you finish: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`.
- Files, routes and answers follow Splunk's. An addition of urbex's own is documented as such.
- Documentation, code comments, public names and server messages are in English. Names in the code, test names and commit messages are in French.
- Document settings in `docs/configuration.md` and routes in `docs/api.md`.
