# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

"""The core of `asfauthz` imports only the Python standard library, so that a service can use the roles with
nothing else installed. The parts that need more are named in `EXTRAS`, with the extra that installs it."""

import ast
import pathlib
import sys

PACKAGE = pathlib.Path(__file__).resolve().parent.parent / "src" / "asfauthz"

EXTRAS: dict[str, str] = {}
"""Each subpackage that needs more than the standard library, by name, with the extra of pyproject.toml that
installs what it needs."""


def _imported(path: pathlib.Path) -> set[str]:
    """The top-level name of every module the file imports, but its own package's (relative or `asfauthz`)."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"), str(path))):
        if isinstance(node, ast.Import):
            found |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            found.add(node.module.split(".")[0])
    return found - {"asfauthz"}


def _core() -> list[pathlib.Path]:
    return [path for path in sorted(PACKAGE.rglob("*.py")) if path.relative_to(PACKAGE).parts[0] not in EXTRAS]


def test_the_core_imports_only_the_standard_library() -> None:
    outside = {str(path.relative_to(PACKAGE)): sorted(_imported(path) - sys.stdlib_module_names) for path in _core()}

    assert {path: names for path, names in outside.items() if names} == {}


def test_the_check_reads_the_package() -> None:
    """A check that finds no file to read would say nothing is wrong."""
    assert PACKAGE / "__init__.py" in _core()


def test_a_third_party_import_is_found(tmp_path: pathlib.Path) -> None:
    planted = tmp_path / "planted.py"
    planted.write_text("import json\nimport jwt\nfrom cryptography.hazmat import x\nfrom . import y\n")

    assert _imported(planted) - sys.stdlib_module_names == {"jwt", "cryptography"}
