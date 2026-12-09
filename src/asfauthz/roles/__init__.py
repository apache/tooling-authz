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

"""Who holds which role, asked by uid: the answers a service needs to check a request on the server.

It imports only the standard library (`tests/test_standard_library_only.py`), so a service asks these
questions with nothing else installed.

What it knows comes from a `RoleSource`, which the service hands to `Roles`. The Board Agenda Tool's first one
reads its in-memory roster; later ones read the roster, directory and secretary records APIs
(apache/tooling-migration#7). A service changes the source it hands to `Roles`, not the questions it asks.
"""

from .answers import Roles
from .role import Role
from .source import Holding, RoleSource

__all__ = ["Holding", "Role", "RoleSource", "Roles"]
