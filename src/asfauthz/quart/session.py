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

"""Who is signed in, as the OAuth session says: the session itself, the two decorators that ask it, and the
roles the session has dropped (apache/tooling-agenda#329).

What the roster says of the person is not here. The Board Agenda Tool's pages read that through a session of their own,
and a route asks it through `asfauthz.quart.access`.
"""

from __future__ import annotations

import dataclasses
import functools
import logging
from typing import TYPE_CHECKING, Any, Final, Self, cast

import asfquart
import quart
from asfquart import session
from asfquart.auth import AuthenticationFailed, Requirements
from asfquart.base import ASFQuartException

from asfauthz.roles import Role

from .optional import unwrap

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Coroutine, Iterable

_LOGGER = logging.getLogger(__name__)


def require_admin[**P, R](func: Callable[P, Awaitable[R]]) -> Callable[P, Coroutine[Any, Any, R]]:
    """
    A decorator that requires a logged-in user to be a member of infrastructure root.
    """

    @functools.wraps(func)
    async def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        user_session = await UserSession.create()
        if not user_session.is_authenticated:
            raise AuthenticationFailed(Requirements.E_NOT_LOGGED_IN, errorcode=401)
        if not user_session.is_admin:
            error_list: list[str] = []
            for requirement in [Requirements.root]:
                passes, desc = requirement(unwrap(user_session.client_session))
                if not passes:
                    error_list.append(desc)

            raise AuthenticationFailed("\n".join(error_list))

        return await func(*args, **kwargs)

    return wrapper


def require_authorized[**P, R](func: Callable[P, Awaitable[R]]) -> Callable[P, Coroutine[Any, Any, R]]:
    """
    A decorator that requires a logged-in user that is either a member, a chair or a TLP or a root.
    """

    @functools.wraps(func)
    async def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        user_session = await UserSession.create()
        if not user_session.is_authenticated:
            raise AuthenticationFailed(Requirements.E_NOT_LOGGED_IN, errorcode=401)
        if not user_session.is_authorized:
            error_list: list[str] = []
            for requirement in [Requirements.member, Requirements.chair, Requirements.root]:
                passes, desc = requirement(unwrap(user_session.client_session))
                if not passes:
                    error_list.append(desc)

            raise AuthenticationFailed("\n".join(error_list))

        return await func(*args, **kwargs)

    return wrapper


@dataclasses.dataclass(frozen=True)
class UserSession:
    client_session: asfquart.session.ClientSession | None

    @property
    def uid(self) -> str:
        if self.client_session is None:
            raise ValueError("No client session")
        else:
            return str(self.client_session.uid)

    @property
    def fullname(self) -> str:
        if self.client_session is None:
            raise ValueError("No client session")
        else:
            return str(self.client_session.fullname)

    @property
    def is_authenticated(self) -> bool:
        return self.client_session is not None

    @property
    def is_authorized(self) -> bool:
        return self.client_session is not None and (
            self.client_session.is_member or self.client_session.is_chair or self.client_session.is_root
        )

    @property
    def is_admin(self) -> bool:
        return self.client_session is not None and (
            self.client_session.is_root or "tooling" in self.client_session.committees
        )

    @classmethod
    async def create(cls) -> Self:
        try:
            client_session = await session.read()
            # with no server-side session store, what is read is a ClientSession or nothing
            return cls(client_session if isinstance(client_session, asfquart.session.ClientSession) else None)
        except ASFQuartException as ex:
            # A reader with no session: credentials asfquart takes no login by - a Basic header since 0.2,
            # a 401, or a scheme it has no login for at all, a 501 - are sent by whoever sends them on
            # every page, so they are not one warning each
            if ex.errorcode not in (401, 501):
                _LOGGER.warning("failed to read client session: %s", ex.message, exc_info=ex)
            return cls(None)
        except RuntimeError:
            return cls(None)


_DROPPED_ROLES_KEY: Final[str] = "dropped_roles"


def get_dropped_roles() -> set[Role]:
    """The roles the current session has voluntarily dropped for testing purposes (see apache/tooling-agenda#329),
    stashed in the OAuth session's free-form `metadata`, so they are cleared automatically on
    logout or session expiry rather than needing separate persistence/cleanup."""
    raw_session = quart.session.get(asfquart.APP.app_id)  # pyright: ignore [reportAttributeAccessIssue]
    if not raw_session:
        return set()

    metadata = cast("dict[str, object]", raw_session.get("metadata") or {})
    dropped: set[Role] = set()
    for name in cast("Iterable[object]", metadata.get(_DROPPED_ROLES_KEY, [])):
        try:
            dropped.add(Role[str(name).upper()])
        except KeyError:
            continue
    return dropped


def set_dropped_roles(dropped: set[Role]) -> None:
    """Persists the given set of dropped roles into the current OAuth session's metadata.

    Operates on the raw session dict (rather than round-tripping through ClientSession, whose
    attribute names differ from the raw keys, e.g. `committees` vs. the raw `pmcs`) to avoid
    silently dropping unrelated session fields on write."""
    app_id = asfquart.APP.app_id  # pyright: ignore [reportAttributeAccessIssue]
    raw_session = quart.session.get(app_id)
    if raw_session is None:
        raise ValueError("No active session")

    raw_session = dict(raw_session)
    metadata = dict(raw_session.get("metadata") or {})
    metadata[_DROPPED_ROLES_KEY] = sorted(role.value for role in dropped)
    raw_session["metadata"] = metadata
    quart.session[app_id] = raw_session
