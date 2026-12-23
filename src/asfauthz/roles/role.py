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

from __future__ import annotations

import enum


class Role(enum.StrEnum):
    """What somebody may be, in the words a role check asks for.

    The values are stored outside this code: BAT keeps the roles a session dropped by value
    (apache/tooling-agenda), and its test login takes them in `?roles=`. Renaming one
    changes what those read.
    """

    EMERITUS_MEMBER = enum.auto()
    ASF_MEMBER = enum.auto()
    COMMITTEE_MEMBER = enum.auto()
    PMC_CHAIR = enum.auto()
    SECRETARY = enum.auto()
    SECRETARIAL_TEAM = enum.auto()
    """The members appointed to help the Secretary. Only Secretary records asks for it."""
    OFFICER = enum.auto()
    PRESIDENT = enum.auto()
    DIRECTOR = enum.auto()
    BOARD_CHAIR = enum.auto()
    ADMIN = enum.auto()

    @classmethod
    def dev_roles(cls) -> list[Role]:
        """A list of roles an admin should assume when dev_mode is enabled."""
        return [Role.ASF_MEMBER, Role.PMC_CHAIR, Role.SECRETARY, Role.OFFICER, Role.DIRECTOR, Role.BOARD_CHAIR]
