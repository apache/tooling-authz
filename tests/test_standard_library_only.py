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
nothing else installed. The parts that need more are named in `EXTRAS`, with the extra that installs what they
need, and the core imports none of them."""

import ast
import pathlib
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "src" / "asfauthz"

EXTRAS: dict[str, str] = {"service_identity": "tokens", "quart": "quart"}
"""Each subpackage that needs more than the standard library, by name, with the extra of pyproject.toml that
installs what it needs."""


def _type_checking_only(tree: ast.Module) -> set[ast.AST]:
    """The imports under `if TYPE_CHECKING:`, which only a type checker reads."""
    guarded: set[ast.AST] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and ast.unparse(node.test) in {"TYPE_CHECKING", "typing.TYPE_CHECKING"}:
            guarded |= {inner for statement in node.body for inner in ast.walk(statement)}
    return guarded


def _within(path: pathlib.Path, level: int, module: str | None) -> str:
    """`from <dots><module> import ...` in the file at `path`, as a dotted name under `asfauthz`."""
    package = path.relative_to(PACKAGE.parent).with_suffix("").parts[:-1]
    base = package[: len(package) - (level - 1)]
    return ".".join([*base, *([module] if module else [])])


def _imported(path: pathlib.Path) -> set[str]:
    """The dotted name of every module the file at runtime imports, relative imports made absolute, and the
    target of an `importlib.import_module` or `__import__` call - `<dynamic>` where it is not a literal."""
    tree = ast.parse(path.read_text(encoding="utf-8"), str(path))
    guarded = _type_checking_only(tree)
    found: set[str] = set()
    for node in ast.walk(tree):
        if node in guarded:
            continue
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level:
            found.add(_within(path, node.level, node.module))
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
        elif isinstance(node, ast.Call) and ast.unparse(node.func) in {"importlib.import_module", "__import__"}:
            first = node.args[0] if node.args else None
            literal = isinstance(first, ast.Constant) and isinstance(first.value, str)
            found.add(first.value if literal else "<dynamic>")  # pyright: ignore[reportOptionalMemberAccess, reportAttributeAccessIssue]
    return found


def _outside(name: str) -> bool:
    """Whether the core may not import `name`: a module outside the standard library, or a part of this package
    that needs an extra."""
    top, _, rest = name.partition(".")
    if top == "asfauthz":
        return rest.split(".")[0] in EXTRAS
    return top not in sys.stdlib_module_names


def _core() -> list[pathlib.Path]:
    return [
        path
        for path in sorted([*PACKAGE.rglob("*.py"), *PACKAGE.rglob("*.pyi")])
        if path.relative_to(PACKAGE).parts[0] not in EXTRAS
    ]


def test_the_core_imports_only_the_standard_library() -> None:
    outside = {str(path.relative_to(PACKAGE)): sorted(filter(_outside, _imported(path))) for path in _core()}

    assert {path: names for path, names in outside.items() if names} == {}


def test_each_part_that_needs_more_names_an_extra_pyproject_has() -> None:
    extras = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"].get("optional-dependencies", {})

    assert {part: extra for part, extra in EXTRAS.items() if extra not in extras} == {}


def test_the_check_reads_the_package() -> None:
    """A check that finds no file to read would say nothing is wrong."""
    assert {PACKAGE / "__init__.py", PACKAGE / "roles" / "role.py", PACKAGE / "roles" / "source.py"} <= set(_core())


def test_what_the_check_finds(tmp_path: pathlib.Path, monkeypatch) -> None:
    monkeypatch.setitem(EXTRAS, "quart", "quart")
    source = tmp_path / "src" / "asfauthz" / "roles" / "planted.py"
    source.parent.mkdir(parents=True)
    source.write_text(
        "import json\nimport jwt\nfrom cryptography.hazmat import x\nfrom . import y\nfrom ..quart import app\n"
        "from asfauthz.quart.api import z\nimport importlib\nimportlib.import_module('aiohttp')\n__import__(name)\n"
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import quart\n"
    )
    monkeypatch.setattr(sys.modules[__name__], "PACKAGE", tmp_path / "src" / "asfauthz")

    assert sorted(filter(_outside, _imported(source))) == [
        "<dynamic>",
        "aiohttp",
        "asfauthz.quart",
        "asfauthz.quart.api",
        "cryptography.hazmat",
        "jwt",
    ]
