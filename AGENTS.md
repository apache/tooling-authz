# AGENTS.md

Operating rules for AI coding agents working in this repository: `asfauthz`, the authorization library the
Apache Tooling services share. Claude Code loads this file and `AGENTS.shared.md` through `CLAUDE.md`; other
agents read them directly.

**Read [AGENTS.shared.md](AGENTS.shared.md) first.** It holds the rules every Tooling repository shares, and
comes from [apache/tooling-devkit](https://github.com/apache/tooling-devkit). This file adds what is only this
repository's, and cannot make a shared rule weaker.

## A library, not a service

There is no app, no database, no frontend and no e2e suite here, so the parts of the shared rules about them do
not apply: the behaviour record, the e2e and screenshot rules, the design book. The gate is the hooks and the
tests (`scripts/local/verify.toml`). The quality ratchet is not run yet: the kit measures `app/` only, and the
code here is under `src/`. `devkit.conf` names the kit files this repository does not take.

## Project shape

| Part | Where | Needs |
| ---- | ----- | ----- |
| The package | `src/asfauthz/` | the Python standard library, for the core |
| Its tests | `tests/` | pytest |

- **The core imports only the standard library.** `tests/test_standard_library_only.py` holds it. A part that
  needs more goes in a subpackage of its own, with an extra in `pyproject.toml` that installs what it needs, and
  is named in that test's `EXTRAS`.
- **No service's configuration, and no service's names.** The library is the same in every service, so what a
  service decides - its settings, its packages, its sources of roles - is handed to it, never read by it.
- **It is not published to PyPI.** A service pins a commit as a uv git dependency (README.md). A change here
  reaches a service when the service moves its pin, so say in the pull request what a service must change when
  it does.
- **The code comes from the Board Agenda Tool** ([apache/tooling-agenda](https://github.com/apache/tooling-agenda)).
  A part moves here with its tests, and the pull request that moves it names the commit of tooling-agenda it
  was taken from.
