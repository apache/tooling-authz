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

"""A service as small as the Quart part of the library can stand on: an asfquart app with the `API` blueprint, the
keys of the services it runs, the refusal of a forged write, and roles from a dict. A test signs in the way a
browser does, with the session cookie asfquart reads."""

from __future__ import annotations

import dataclasses
import time
from typing import TYPE_CHECKING, Any

import asfquart
import pytest
import quart

from asfauthz.quart import access, api, same_origin, service_callers
from asfauthz.roles import Holding, Role, Roles
from asfauthz.service_identity import AGENDA, DIRECTORY, ROSTER

if TYPE_CHECKING:
    import pathlib
    from collections.abc import AsyncIterator, Sequence

    from asfquart.base import QuartApp
    from quart.typing import TestClientProtocol


@dataclasses.dataclass
class Settings:
    """What the library reads of a service's configuration (`asfauthz.quart.service_settings.Settings`): a process
    that is BAT core and runs the roster and the directory beside it, as BAT does."""

    state_dir_path: pathlib.Path
    public_url: str = "https://agenda.example"
    hosted_services: Sequence[str] = (AGENDA, ROSTER, DIRECTORY)
    acts_as: str = AGENDA
    elsewhere: frozenset[str] = frozenset()
    """Modules this process does not run."""

    def runs_here(self, module: str) -> bool:
        return module not in self.elsewhere

    def identity_of(self, module: str) -> str:
        return ROSTER if module.startswith("roster_routes") else AGENDA

    @property
    def identity(self) -> str:
        return self.acts_as

    def hosted(self) -> Sequence[str]:
        return list(self.hosted_services)

    def service_url(self, section: str) -> str | None:
        return None


class Holdings:
    def __init__(self, holdings: dict[str, Holding]) -> None:
        self._holdings = holdings

    def holding(self, uid: str) -> Holding | None:
        return self._holdings.get(uid)


UNREAD = "Who holds the Secretary's role has not been read yet: try again in a minute"

HOLDINGS = {
    "sec": Holding(roles=frozenset({Role.ASF_MEMBER, Role.SECRETARY})),
    "member": Holding(roles=frozenset({Role.ASF_MEMBER})),
    "admin": Holding(assumed=frozenset({Role.SECRETARY})),
    "unread": Holding(unread={Role.SECRETARY: UNREAD}),
    "unread-director": Holding(unread={Role.DIRECTOR: "Directors are not read yet"}),
    "unread-held": Holding(roles=frozenset({Role.SECRETARY}), unread={Role.SECRETARY: UNREAD}),
    "unread-silent": Holding(unread={Role.SECRETARY: ""}),
}
"""Who holds what: the Secretary, a member, and an admin who assumes the Secretary's role; somebody for whom who holds
the Secretary's role is not read yet, one for whom who sits on the board is, and a Secretary of an earlier reading, for
whom it is not read again yet. Any other uid is unknown."""


# The routes the tests ask, on the library's own blueprint. Added once, at import: a blueprint takes no route once an
# app has registered it.
@api.API.route("/t/public", methods=["GET", "POST"])
@api.public
async def public_route() -> dict[str, Any]:
    return {"route": "public"}


@api.API.route("/t/closed")
async def closed_route() -> dict[str, Any]:
    return {"route": "closed"}


@api.API.route("/t/secretary")
@access.require_role(Role.SECRETARY, to="read the test", callers=(DIRECTORY,))
async def secretary_route() -> dict[str, Any]:
    return {"route": "secretary"}


@api.API.route("/t/roster-may")
@api.callable_by(ROSTER)
async def callable_route() -> dict[str, Any]:
    return {"route": "callable"}


@api.API.route("/t/services-only")
@api.callable_only_by(ROSTER)
async def services_only_route() -> dict[str, Any]:
    return {"route": "services only"}


@api.API.route("/t/null")
@api.public
async def null_route() -> quart.Response:
    return api.as_written(None)


@api.API.route("/t/written")
@api.public
async def written_route() -> quart.Response:
    return api.as_written({"snake_case": None}, 201)


class ToldError(Exception):
    """An exception whose message is for the caller (`api.tell_callers`)."""


api.tell_callers(ToldError)


@api.API.route("/t/raises/<kind>")
@api.public
async def raising_route(kind: str) -> dict[str, Any]:
    from asfquart import auth, base

    raise {
        "unexpected": RuntimeError("/srv/secret/path is not readable"),
        "told": ToldError("svn: E160024: resource out of date"),
        "asfquart": base.ASFQuartException("Not this one", errorcode=409),
        "refused": auth.AuthenticationFailed("You need to be the Secretary", errorcode=401),
    }[kind]


@api.API.route("/t/aborts")
@api.public
async def aborting_route() -> dict[str, Any]:
    quart.abort(int(quart.request.args.get("status", "422")), description="the date is not a date")


@api.API.websocket("/t/socket")
async def socket_route() -> None:
    await quart.websocket.accept()
    await quart.websocket.send("open")


@pytest.fixture
def settings(tmp_path: pathlib.Path) -> Settings:
    return Settings(state_dir_path=tmp_path / "state")


@pytest.fixture
async def app(tmp_path: pathlib.Path, settings: Settings) -> AsyncIterator[QuartApp]:
    made = asfquart.construct("authz_test", app_dir=str(tmp_path), token_file=None, oauth=False, force_login=False)
    made.extensions["app_config"] = settings
    service_callers.install(made)
    same_origin.setup_same_origin(made)
    access.serve_roles(lambda: Roles(Holdings(HOLDINGS)))
    made.register_blueprint(api.API)
    yield made


async def sign_in(client: TestClientProtocol, app: QuartApp, uid: str, **raw: Any) -> None:
    """A session for `uid`, written into the cookie as asfquart writes it after OAuth: a member, unless `raw` says
    otherwise."""
    now = time.time()
    async with client.session_transaction() as session:
        session[app.app_id] = {"uid": uid, "isMember": True, "pmcs": [], "cts": now, "uts": now, **raw}


def bearer(caller: str, audience: str = AGENDA) -> dict[str, str]:
    from asfauthz import service_identity

    return {"Authorization": f"Bearer {service_identity.sign(service_callers.ring(caller), audience)}"}
