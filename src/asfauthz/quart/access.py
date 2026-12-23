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

"""The gate in front of a route: who is signed in, and whether they hold a role the route wants.

The roles are the roles library's (`asfauthz.roles`), over a source this module does not name. The service
registers it at startup (`serve_roles`), and each check asks it again, so a reload of what it reads is in
the next answer. Where nothing is registered, `roles()` raises, and the route answers 500: a gate with
nothing to ask refuses, it does not open.
"""

from __future__ import annotations

import dataclasses
import functools
from typing import TYPE_CHECKING, Any

import quart
from asfquart import auth
from asfquart.auth import Requirements

from asfauthz.roles import Role

from .api import callable_by
from .service_callers import service_caller
from .session import UserSession, get_dropped_roles

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Collection, Coroutine, Sequence
    from typing import NoReturn

    from asfauthz.roles import Roles

_SERVED: list[Callable[[], Roles]] = []
"""The one registered source of the roles, or nothing before `serve_roles`."""


def serve_roles(roles: Callable[[], Roles]) -> None:
    """Answer every role check from what `roles` returns, called at each check. Registering again replaces
    it: an app is made more than once in one process, once per test."""
    _SERVED[:] = [roles]


def roles() -> Roles:
    """Who holds which role, as the registered source answers now, not less any roles a session dropped.

    Raises `RuntimeError` where nothing is registered."""
    if not _SERVED:
        raise RuntimeError("no source of roles is registered: a service registers one at startup (serve_roles)")
    return _SERVED[0]()


async def signed_in_uid_or_abort() -> str:
    """The uid of whoever is signed in, or `AuthenticationFailed` with 401 - which the `API` blueprint answers 403,
    as it answers each of asfquart's refusals (`api`)."""
    user_session = await UserSession.create()

    if not user_session.is_authenticated:
        raise auth.AuthenticationFailed(Requirements.E_NOT_LOGGED_IN, errorcode=401)

    return user_session.uid


@dataclasses.dataclass(frozen=True)
class Reader:
    """Whoever is signed in, as a route that decides for itself asks of them: the uid, and the roles they
    hold now, less those this session dropped (apache/tooling-agenda#329)."""

    uid: str
    roles: Roles

    def can_assume_role(self, role: Role) -> bool:
        return self.roles.holds(self.uid, role)


async def reader_or_abort() -> Reader:
    """Whoever is signed in, or a refusal as `signed_in_uid_or_abort` refuses; a 403 for a uid the registered roles
    do not know, which names no role. The first half of `require_role`, for a route whose rule is more than a role."""
    uid = await signed_in_uid_or_abort()
    held = roles().without(get_dropped_roles())
    if not held.knows(uid):
        quart.abort(403)
    return Reader(uid, held)


def secretary_of_record(reader: Reader) -> bool:
    """Whether `reader` is the Secretary or the Assistant Secretary, both of whom hold `Role.SECRETARY`
    (`Roster._add_office_roles`) - as the record gives the role, not where an admin assumes it in dev mode,
    and not once this session dropped it. They may read anybody's legal name."""
    return reader.roles.holds_of_record(reader.uid, Role.SECRETARY)


def may_read_personal(reader: Reader, uid: str) -> bool:
    """Whether `reader` may read the personal record of `uid` - a legal name, members.txt's addresses:
    the person themselves, and the Secretaries of record (`secretary_of_record`)."""
    return reader.uid == uid or secretary_of_record(reader)


def role_refusal(roles: Sequence[Role], to: str) -> str:
    """ "Only users with role 'secretary' can post the minutes", for any number of roles.

    Exposed because two helpers of the Board Agenda Tool's pages do their own checking - they gate on
    a config flag first and hand the user back to their caller - and the wording should not
    fork between them and the decorator below.
    """
    named = [f"'{role}'" for role in roles]
    listed = named[0] if len(named) == 1 else f"{', '.join(named[:-1])} or {named[-1]}"
    return f"Only users with role {listed} can {to}"


NOT_READ = "Who holds this role has not been read yet: try again in a minute"
"""What a 503 says where the source gave no words."""


def refuse(reader: Reader, wanted: Sequence[Role], to: str) -> NoReturn:
    """Refuse `reader`, who holds none of `wanted`: 403 naming the roles - or 503 with the source's own words, where it
    has not read yet who holds one of them (`Holding.unread`), which does not say that they may not."""
    if (said := reader.roles.unread(reader.uid, wanted)) is not None:
        quart.abort(503, description=said or NOT_READ)
    quart.abort(403, description=role_refusal(wanted, to))


def require_role[**P, R](
    *wanted: Role, to: str, callers: Collection[str] = ()
) -> Callable[[Callable[P, Awaitable[R]]], Callable[P, Coroutine[Any, Any, R]]]:
    """Refuse anyone holding none of `wanted`, before the route body runs - but the services `callers`, each
    with a JWT it signed (`asfauthz.quart.service_callers`), which the API's guard has checked before this runs.

    `to` completes the refusal - `to="post the minutes"` - so the message reads as the thing
    being refused rather than as the check that refused it.

    It aborts rather than returning a body, so that each blueprint answers in its own idiom:
    the API turns an `HTTPException` into text through `handlers.handle_http_exception`, and
    the client renders `notauthorized.html` through its own 403 handler. Returning a string
    would send that string to a browser that asked for a page.

    Innermost of a route's decorators, under any `quart_schema` ones: they inspect the
    function they wrap, and there is nothing to gain by making them inspect this instead.

    It asks the registered roles (`roles()`), less the roles this session dropped (apache/tooling-agenda#329). A uid the
    source does not know is refused without naming a role, as BAT's `get_user_or_abort` refuses it.
    """

    def decorator(func: Callable[P, Awaitable[R]]) -> Callable[P, Coroutine[Any, Any, R]]:
        @functools.wraps(func)
        async def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            if service_caller() in callers:
                return await func(*args, **kwargs)
            reader = await reader_or_abort()
            if not reader.roles.holds_any(reader.uid, wanted):
                refuse(reader, wanted, to)
            return await func(*args, **kwargs)

        return callable_by(*callers)(wrapper) if callers else wrapper

    return decorator
