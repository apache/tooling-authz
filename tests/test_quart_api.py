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

"""The `API` blueprint's guards (`asfauthz.quart.api`): who reaches a route - nobody signed in, a member, a service
with a JWT - and who opens a socket."""

from __future__ import annotations

import asyncio
import contextlib
from typing import TYPE_CHECKING

import pytest

from asfauthz.quart import api
from asfauthz.service_identity import DIRECTORY, ROSTER
from tests.conftest import bearer, sign_in

if TYPE_CHECKING:
    from collections.abc import Awaitable

    from asfquart.base import QuartApp


async def test_a_public_route_answers_anybody(app: QuartApp) -> None:
    answer = await app.test_client().get("/api/t/public")

    assert answer.status_code == 200


async def test_a_route_answers_nobody_signed_in_403(app: QuartApp) -> None:
    """asfquart raises 401 for it, and the blueprint answers each of asfquart's refusals 403 (`api`)."""
    answer = await app.test_client().get("/api/t/closed")

    assert answer.status_code == 403


async def test_a_route_answers_a_member(app: QuartApp) -> None:
    client = app.test_client()
    await sign_in(client, app, "member")

    answer = await client.get("/api/t/closed")

    assert answer.status_code == 200


async def test_a_route_refuses_somebody_signed_in_who_is_no_member_chair_or_root(app: QuartApp) -> None:
    client = app.test_client()
    await sign_in(client, app, "committer", isMember=False)

    answer = await client.get("/api/t/closed")

    assert answer.status_code == 403


async def test_a_service_the_route_names_is_let_in_by_its_jwt_alone(app: QuartApp) -> None:
    answer = await app.test_client().get("/api/t/roster-may", headers=bearer(ROSTER))

    assert answer.status_code == 200


async def test_a_jwt_made_for_another_audience_is_refused(app: QuartApp) -> None:
    answer = await app.test_client().get("/api/t/roster-may", headers=bearer(ROSTER, audience=DIRECTORY))

    assert answer.status_code == 401


async def test_a_jwt_is_let_in_once(app: QuartApp) -> None:
    client, headers = app.test_client(), bearer(ROSTER)

    first = await client.get("/api/t/roster-may", headers=headers)
    second = await client.get("/api/t/roster-may", headers=headers)

    assert (first.status_code, second.status_code) == (200, 401)


async def test_a_route_for_services_alone_refuses_a_member(app: QuartApp) -> None:
    client = app.test_client()
    await sign_in(client, app, "member")

    answer = await client.get("/api/t/services-only")

    assert answer.status_code == 403
    assert "only a service may call this route" in await answer.get_data(as_text=True)


async def test_a_route_for_services_alone_lets_in_the_service_it_names_and_no_other(app: QuartApp) -> None:
    client = app.test_client()

    named = await client.get("/api/t/services-only", headers=bearer(ROSTER))
    other = await client.get("/api/t/services-only", headers=bearer(DIRECTORY))

    assert (named.status_code, other.status_code) == (200, 403)


@pytest.mark.parametrize(
    ("uid", "origin", "opened"),
    [
        ("member", "https://agenda.example", True),
        ("member", None, True),
        ("member", "https://elsewhere.example", False),
        (None, "https://agenda.example", False),
    ],
    ids=["a member from this app", "a client that is no browser", "a page of another site", "nobody signed in"],
)
async def test_a_socket_opens_for_a_member_from_this_app_alone(app: QuartApp, uid, origin, opened) -> None:
    client = app.test_client()
    if uid is not None:
        await sign_in(client, app, uid)
    headers = {"Origin": origin} if origin else {}

    try:
        async with client.websocket("/api/t/socket", headers=headers) as socket:
            said = await socket.receive()
    except Exception as refused:  # quart's test client raises its WebsocketResponseError for a refusal
        said = refused

    assert (said == "open") == opened


async def test_written_as_it_is_null_and_keys_included(app: QuartApp) -> None:
    client = app.test_client()

    null = await client.get("/api/t/null")
    written = await client.get("/api/t/written")

    assert (null.status_code, await null.get_data(as_text=True), null.content_type) == (200, "null", "application/json")
    assert (written.status_code, await written.get_data(as_text=True)) == (201, '{"snake_case": null}')


async def test_work_run_to_the_end_is_not_cancelled_with_what_awaits_it(app: QuartApp) -> None:
    """Quart cancels a handler whose client disconnects; what it ran through `to_the_end` goes on."""
    started, release, finished = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def reading() -> None:
        started.set()
        await release.wait()
        finished.set()

    async with app.app_context():
        handler = asyncio.create_task(api.to_the_end(reading()))
        await asyncio.wait_for(started.wait(), 5)
        handler.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await handler
    release.set()

    await asyncio.wait_for(finished.wait(), 5)


async def _handler_gone(app: QuartApp, work: Awaitable[None], started: asyncio.Event) -> None:
    """`work` run through `to_the_end` by a handler that is then cancelled, as a client that went away leaves it."""
    async with app.app_context():
        handler = asyncio.create_task(api.to_the_end(work))
        await asyncio.wait_for(started.wait(), 5)
        handler.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await handler


async def test_work_run_to_the_end_has_ended_before_the_app_closes_what_it_uses(app: QuartApp) -> None:
    """At shutdown: waited for, then cancelled, and ended before `after_serving` runs - where a service closes its
    database."""
    app.config["BACKGROUND_TASK_SHUTDOWN_TIMEOUT"] = 0.1
    started, ended = asyncio.Event(), asyncio.Event()
    running_when_closed: list[bool] = []

    async def reading() -> None:
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0.05)
            ended.set()

    @app.after_serving
    async def close() -> None:
        running_when_closed.append(not ended.is_set())

    await app.startup()
    await _handler_gone(app, reading(), started)
    await app.shutdown()

    assert running_when_closed == [False]


async def test_work_run_to_the_end_is_waited_for_at_shutdown_before_it_is_cancelled(app: QuartApp) -> None:
    """Work that ends within Quart's wait ends as it would have: it is not cancelled when the shutdown begins."""
    started = asyncio.Event()
    ended: list[str] = []

    async def reading() -> None:
        started.set()
        await app.shutdown_event.wait()  # pyright: ignore[reportAttributeAccessIssue] - quart makes an asyncio.Event
        try:
            await asyncio.sleep(0.1)
        except asyncio.CancelledError:
            ended.append("cancelled")
            raise
        ended.append("done")

    @app.after_serving
    async def close() -> None:
        ended.append("closed")

    await app.startup()
    await _handler_gone(app, reading(), started)
    await app.shutdown()

    assert ended == ["done", "closed"]


async def test_work_run_to_the_end_outside_an_app_context_is_not_started() -> None:
    started: list[bool] = []

    async def reading() -> None:
        started.append(True)

    work = reading()
    with pytest.raises(RuntimeError, match="app context"):
        await api.to_the_end(work)
    await asyncio.sleep(0)
    work.close()

    assert started == []


async def test_work_run_to_the_end_that_fails_at_shutdown_leaves_the_app_s_other_tasks_waited_for(
    app: QuartApp,
) -> None:
    """Its error is the request's: Quart's wait for its background tasks goes on to the others."""
    started, other_ended = asyncio.Event(), asyncio.Event()
    other_ended_when_closed: list[bool] = []

    async def reading() -> None:
        started.set()
        await app.shutdown_event.wait()  # pyright: ignore[reportAttributeAccessIssue] - quart makes an asyncio.Event
        raise RuntimeError("the reading failed")

    async def other() -> None:
        await app.shutdown_event.wait()  # pyright: ignore[reportAttributeAccessIssue] - quart makes an asyncio.Event
        await asyncio.sleep(0.1)
        other_ended.set()

    @app.after_serving
    async def close() -> None:
        other_ended_when_closed.append(other_ended.is_set())

    await app.startup()
    await _handler_gone(app, reading(), started)
    app.add_background_task(other)
    await app.shutdown()

    assert other_ended_when_closed == [True]
