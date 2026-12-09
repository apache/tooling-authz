# Contributing

This is a Python library, built with [uv](https://docs.astral.sh/uv/). The versions of Python and uv are in
`.python-version` and `.tool-versions`.

## Without a container

For a person on their own machine. An agent runs the commands below the dev container instead, or on a
disposable box (`AGENTS.shared.md`): the guard refuses `uv run` on a plain host.

```sh
make sync-dev                       # the package and the test and dev groups
uv run pytest                       # the tests
make check-all                      # the hooks over every file (prek)
```

## In the dev container

The shared wrappers run the same in a container built from the `Dockerfile` (`AGENTS.shared.md` has the table):

```sh
make container-verify               # the gate: the hooks and the tests
make container-pytest ARGS='tests/test_standard_library_only.py -q'
```

## A disposable environment (isx)

Where `DEVKIT_ISOLATED=1` is set, the same commands run on the box without a container.

## Pull requests

Branch from `main`, and open the pull request against `main`. `make container-verify` passes first.
