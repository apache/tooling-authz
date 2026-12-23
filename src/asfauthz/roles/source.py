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

"""Where the answers come from: one uid's roles, in a shape every source can produce."""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from .role import Role


def _nothing_unread() -> dict[Role, str]:
    return {}


@dataclasses.dataclass(frozen=True)
class Holding:
    """What a source knows about one uid."""

    roles: frozenset[Role] = frozenset()
    """The roles the record gives this uid."""

    assumed: frozenset[Role] = frozenset()
    """Roles held only because the service lets this uid assume them, as BAT lets an admin in
    dev mode assume `Role.dev_roles()`. A check counts them the same as `roles`."""

    chairs: frozenset[str] = frozenset()
    """The ids of the PMCs this uid chairs. Not a board committee or a President's committee: the
    Roster service gives its chair no rights over it, since one changes by resolution and the other
    by the President."""

    unread: Mapping[Role, str] = dataclasses.field(default_factory=_nothing_unread, hash=False)
    """Roles whose holders the source has not read yet, each with what to tell somebody who is refused for lack of
    it. A source that reads who holds a role from another service, at startup, has nobody to name until the first
    reading: a check that asks for such a role, of somebody who holds none it asks for, is not a refusal. It cannot
    say yet, which is not that they may not (`Roles.unread`, and 503 in `asfauthz.quart.access.refuse`). The words
    are shown to the person as they are, so they carry nothing about anybody; where a check asks for two roles that
    are not read, the first it asked for is the one told; an empty text is a default one. Not part of the hash,
    which a mapping would break: a `Holding` is a key or a set member as it was."""

    def without(self, dropped: Iterable[Role]) -> Holding:
        """This holding less the roles a session dropped, from all three kinds. The chairs stay: a
        dropped role takes away what a check may assume of somebody, not the record of what
        they chair."""
        dropped = frozenset(dropped)
        return dataclasses.replace(
            self,
            roles=self.roles - dropped,
            assumed=self.assumed - dropped,
            unread={role: said for role, said in self.unread.items() if role not in dropped},
        )


class RoleSource(Protocol):
    def holding(self, uid: str) -> Holding | None:
        """What this source knows about `uid`, or None when it does not know the uid at all.

        Read at each question, not once: a source over a record that changes must answer from
        the record as it is when the check runs."""
        ...
