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

"""The role gate (`asfauthz.quart.access.require_role`) and the session it reads (`asfauthz.quart.session`): who
holds a role, less what the session dropped, and who `require_admin` and `require_authorized` let past."""

from __future__ import annotations

import html
from typing import TYPE_CHECKING

import pytest
from asfquart.auth import AuthenticationFailed

from asfauthz.quart import access, session
from asfauthz.roles import Role
from asfauthz.service_identity import DIRECTORY, ROSTER
from tests.conftest import UNREAD, bearer, sign_in

if TYPE_CHECKING:
    from asfquart.base import QuartApp


@pytest.mark.parametrize(
    ("uid", "dropped", "status"),
    [
        ("sec", [], 200),
        ("admin", [], 200),
        ("member", [], 403),
        ("sec", ["secretary"], 403),
        ("admin", ["secretary"], 403),
        ("stranger", [], 403),
    ],
    ids=["the role of record", "an assumed role", "no such role", "dropped", "assumed and dropped", "an unknown uid"],
)
async def test_a_role_is_held_of_record_or_assumed_and_not_once_dropped(app: QuartApp, uid, dropped, status) -> None:
    client = app.test_client()
    await sign_in(client, app, uid, metadata={"dropped_roles": dropped})

    answer = await client.get("/api/t/secretary")

    assert answer.status_code == status


async def test_a_refusal_names_the_role_and_what_was_refused(app: QuartApp) -> None:
    client = app.test_client()
    await sign_in(client, app, "member")

    answer = await client.get("/api/t/secretary")

    assert "Only users with role 'secretary' can read the test" in html.unescape(await answer.get_data(as_text=True))


@pytest.mark.parametrize(
    ("uid", "dropped", "status"),
    [
        ("unread", [], 503),
        ("unread-director", [], 403),
        ("unread-held", [], 200),
        ("unread", ["secretary"], 403),
    ],
    ids=["the role asked for is not read", "another role is not read", "held while it is read again", "dropped"],
)
async def test_a_role_not_read_yet_is_a_503_only_where_the_check_asks_for_it(
    app: QuartApp, uid, dropped, status
) -> None:
    client = app.test_client()
    await sign_in(client, app, uid, metadata={"dropped_roles": dropped})

    answer = await client.get("/api/t/secretary")

    assert answer.status_code == status


async def test_a_503_without_words_of_the_source_says_a_default(app: QuartApp) -> None:
    client = app.test_client()
    await sign_in(client, app, "unread-silent")

    answer = await client.get("/api/t/secretary")

    assert answer.status_code == 503
    assert access.NOT_READ in html.unescape(await answer.get_data(as_text=True))


async def test_a_503_says_what_the_source_says(app: QuartApp) -> None:
    client = app.test_client()
    await sign_in(client, app, "unread")

    answer = await client.get("/api/t/secretary")

    assert UNREAD in html.unescape(await answer.get_data(as_text=True))


async def test_an_unknown_uid_is_refused_without_naming_a_role(app: QuartApp) -> None:
    client = app.test_client()
    await sign_in(client, app, "stranger")

    answer = await client.get("/api/t/secretary")

    assert "secretary" not in await answer.get_data(as_text=True)


async def test_a_service_the_gate_names_is_let_past_it_without_a_session(app: QuartApp) -> None:
    client = app.test_client()

    named = await client.get("/api/t/secretary", headers=bearer(DIRECTORY))
    other = await client.get("/api/t/secretary", headers=bearer(ROSTER))

    assert (named.status_code, other.status_code) == (200, 403)


def test_without_a_source_of_roles_a_check_raises(monkeypatch) -> None:
    monkeypatch.setattr(access, "_SERVED", [])

    with pytest.raises(RuntimeError, match="no source of roles is registered"):
        access.roles()


async def test_dropped_roles_read_only_what_names_a_role(app: QuartApp) -> None:
    client = app.test_client()
    await sign_in(client, app, "sec", metadata={"dropped_roles": ["SECRETARY", "nonsense", 3, "asf_member"]})

    async with app.test_request_context("/", headers={"Cookie": _cookie_header(client.cookie_jar)}):
        assert session.get_dropped_roles() == {Role.SECRETARY, Role.ASF_MEMBER}


def _cookie_header(jar) -> str:
    """The session cookie the test client keeps, for a request context made by hand."""
    return "; ".join(f"{cookie.name}={cookie.value}" for cookie in jar)


@pytest.mark.parametrize(
    ("raw", "admin", "authorized"),
    [
        ({"isMember": True, "pmcs": ["comdev"]}, False, True),
        ({"isMember": False, "isChair": True}, False, True),
        ({"isMember": False}, False, False),
        ({"isMember": True, "pmcs": ["tooling"]}, True, True),
        ({"isMember": False, "isRoot": True}, True, True),
    ],
    ids=["a member", "a chair", "a committer", "the tooling PMC", "root"],
)
async def test_who_require_admin_and_require_authorized_let_past(app: QuartApp, raw, admin, authorized) -> None:
    client = app.test_client()
    await sign_in(client, app, "someone", **raw)

    @session.require_admin
    async def admin_only() -> str:
        return "past"

    @session.require_authorized
    async def authorized_only() -> str:
        return "past"

    async with app.test_request_context("/", headers={"Cookie": _cookie_header(client.cookie_jar)}):
        for guarded, let_past in ((admin_only, admin), (authorized_only, authorized)):
            if let_past:
                assert await guarded() == "past"
            else:
                with pytest.raises(AuthenticationFailed):
                    await guarded()


async def test_nobody_signed_in_is_refused_401_by_both(app: QuartApp) -> None:
    @session.require_admin
    async def admin_only() -> None: ...

    @session.require_authorized
    async def authorized_only() -> None: ...

    async with app.test_request_context("/"):
        for guarded in (admin_only, authorized_only):
            with pytest.raises(AuthenticationFailed) as refused:
                await guarded()
            assert refused.value.errorcode == 401
