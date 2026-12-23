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

"""The questions, asked of a `RoleSource`."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .role import Role

if TYPE_CHECKING:
    from collections.abc import Iterable

    from .source import Holding, RoleSource


class Roles:
    """Who holds which role, as `source` says, less any roles dropped for this view.

    A uid the source does not know holds nothing. Whether that is a refusal of its own is the
    caller's question: BAT answers it with a 403 that names no role (`require_role`).
    """

    def __init__(self, source: RoleSource, *, dropped: Iterable[Role] = ()) -> None:
        self._source = source
        self._dropped = frozenset(dropped)

    def without(self, dropped: Iterable[Role]) -> Roles:
        """The same answers less `dropped`, for a session that has given those roles up (BAT's
        apache/tooling-agenda#329). A new view: this one, and anybody else asking it, is not changed."""
        return Roles(self._source, dropped=self._dropped | frozenset(dropped))

    def _holding(self, uid: str) -> Holding | None:
        holding = self._source.holding(uid)
        return None if holding is None else holding.without(self._dropped)

    def knows(self, uid: str) -> bool:
        return self._source.holding(uid) is not None

    def holds(self, uid: str, role: Role) -> bool:
        holding = self._holding(uid)
        return holding is not None and (role in holding.roles or role in holding.assumed)

    def holds_of_record(self, uid: str, role: Role) -> bool:
        """`holds`, without the roles a uid only assumes: for what an assumed role must never open, such as
        personal data, which an admin is never sent (docs/people-records.md)."""
        holding = self._holding(uid)
        return holding is not None and role in holding.roles

    def holds_any(self, uid: str, roles: Iterable[Role]) -> bool:
        return any(self.holds(uid, role) for role in roles)

    def unread(self, uid: str, roles: Iterable[Role]) -> str | None:
        """What to tell `uid`, who holds none of `roles`, where the source has not read who holds one of them yet
        (`Holding.unread`); None where it has - a refusal - or does not know the uid."""
        holding = self._holding(uid)
        if holding is None:
            return None
        return next((holding.unread[role] for role in roles if role in holding.unread), None)

    def is_secretary(self, uid: str) -> bool:
        return self.holds(uid, Role.SECRETARY)

    def is_director(self, uid: str) -> bool:
        return self.holds(uid, Role.DIRECTOR)

    def is_member(self, uid: str) -> bool:
        """An ASF member. An emeritus member is not one: ask for `Role.EMERITUS_MEMBER`."""
        return self.holds(uid, Role.ASF_MEMBER)

    def is_board_chair(self, uid: str) -> bool:
        return self.holds(uid, Role.BOARD_CHAIR)

    def is_admin(self, uid: str) -> bool:
        return self.holds(uid, Role.ADMIN)

    def is_pmc_chair_of(self, uid: str, committee_id: str) -> bool:
        holding = self._holding(uid)
        return holding is not None and committee_id in holding.chairs
