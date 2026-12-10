# Authz

The authorization library that the Tooling services share: which roles a uid holds, how one service proves
to another who it is, and how a Quart app checks both on a route. Its Python package is `asfauthz`. Sign-in,
OAuth and MFA are not here: they stay with [asfquart](https://github.com/apache/infrastructure-asfquart) and
Infra. What is here of them is what each service puts around asfquart's: where its `/auth` may send a reader, a
session cookie that outlasts the clock stepping back, the refusal of a Bearer token, and the security headers.

It is not published to PyPI. Each service installs it as a uv git dependency, pinned to one commit on `main`:

```toml
[project]
dependencies = ["asfauthz"]

[tool.uv.sources]
asfauthz = { git = "https://github.com/apache/tooling-authz", rev = "<commit on main>" }
```

A commit of a pull request's branch is not one to pin: the branch is deleted when it merges, and the commit with
it.

The code comes out of the Board Agenda Tool ([apache/tooling-agenda](https://github.com/apache/tooling-agenda)),
where it was written, so that the services that move out of it
([apache/tooling-roster](https://github.com/apache/tooling-roster),
[apache/tooling-directory](https://github.com/apache/tooling-directory)) can use it too. The decision is
[apache/tooling-migration#29](https://github.com/apache/tooling-migration/issues/29).

The Tooling team is responsible for its development.

## License

This project is licensed under the [Apache License 2.0](LICENSE).
