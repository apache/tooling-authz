.PHONY: sync sync-dev

# No frontend: the container wrappers would otherwise install node modules for an assets/ there is not
# (scripts/ensure-node-modules.sh). Until the kit skips that where there is none.
export DEVKIT_NODE_INSTALL = skip

sync:
	uv sync --frozen --no-default-groups

sync-dev:
	uv sync --frozen

# The targets every Tooling repository shares: the gate, the tests, and the container wrappers (devkit.mk, from
# apache/tooling-devkit). A library takes the gate's hooks and tests (scripts/local/verify.toml); the targets of
# an app - the behaviour record, the e2e suite, the frontend - have nothing here to run.
include $(dir $(firstword $(MAKEFILE_LIST)))devkit.mk
