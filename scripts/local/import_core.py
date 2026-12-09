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

"""Import every module of the core of an installed `asfauthz`, as a service that pins it gets it: run with the
interpreter of a venv that holds the built wheel and nothing else, from outside the checkout. The parts that need
an extra are left out, as `tests/test_standard_library_only.py` names them (`EXTRAS`); with `--all`, the wheel is
installed with every extra, and they are imported too.

    python scripts/local/import_core.py tests/test_standard_library_only.py [--all]
"""

import ast
import importlib
import pathlib
import pkgutil
import sys


def _extras(test_file: pathlib.Path) -> dict[str, str]:
    for node in ast.parse(test_file.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "EXTRAS":
            return ast.literal_eval(node.value) if node.value else {}
    raise SystemExit(f"{test_file} names no EXTRAS")


def main() -> int:
    extras = {} if "--all" in sys.argv[2:] else _extras(pathlib.Path(sys.argv[1]).resolve())
    sys.path = [entry for entry in sys.path if entry and pathlib.Path(entry).resolve() != pathlib.Path.cwd()]
    import asfauthz

    if "site-packages" not in pathlib.Path(asfauthz.__file__).parts:
        raise SystemExit(f"asfauthz was imported from {asfauthz.__file__}, not from an installed wheel")
    imported = ["asfauthz"]
    for module in pkgutil.walk_packages(asfauthz.__path__, "asfauthz."):
        if module.name.split(".")[1] not in extras:
            importlib.import_module(module.name)
            imported.append(module.name)
    print(f"imported {len(imported)} modules from {pathlib.Path(asfauthz.__file__).parent}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
