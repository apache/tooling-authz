.PHONY: sync sync-dev

sync:
	uv sync --frozen --no-default-groups

sync-dev:
	uv sync --frozen

# The targets every Tooling repository shares: the gate, the tests, and the container wrappers (devkit.mk, from
# apache/tooling-devkit). A library takes the gate's hooks, tests and quality ratchet (scripts/local/verify.toml);
# the targets of an app - the behaviour record and the e2e suite - have nothing here to run.
include $(dir $(firstword $(MAKEFILE_LIST)))devkit.mk
