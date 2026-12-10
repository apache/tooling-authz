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

"""What the `API` blueprint answers to an error (`asfquart.quart.api`): plain text, a refusal with the message it was
written with, and an exception nobody expected without one."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from tests.conftest import Settings, sign_in

if TYPE_CHECKING:
    import pathlib

    from asfquart.base import QuartApp


@pytest.fixture
def settings(tmp_path: pathlib.Path) -> Settings:
    """A service that runs none of the library's modules, as a service's `runs_here` answers for a module that is not
    its own: the blueprint's answers are every service's all the same."""
    return Settings(state_dir_path=tmp_path / "state", elsewhere=frozenset({"asfauthz.quart.api"}))


@pytest.mark.parametrize(
    ("path", "status", "text"),
    [
        ("/api/t/raises/unexpected", 500, "Internal Server Error"),
        ("/api/t/raises/told", 500, "svn: E160024: resource out of date"),
        ("/api/t/raises/asfquart", 409, "Not this one"),
        ("/api/t/raises/refused", 403, "You need to be the Secretary"),
        ("/api/t/aborts", 422, "the date is not a date"),
        ("/api/t/aborts?status=404", 404, "the date is not a date"),
    ],
)
async def test_an_error_is_answered_as_plain_text(app: QuartApp, path: str, status: int, text: str) -> None:
    answer = await app.test_client().get(path)

    assert answer.status_code == status
    assert answer.content_type == "text/plain; charset=utf-8"
    assert text in await answer.get_data(as_text=True)


async def test_a_path_no_route_has_is_behind_the_guard_and_answered_as_plain_text(app: QuartApp) -> None:
    client = app.test_client()
    nobody = await client.post("/api/t/no-such-route")
    await sign_in(client, app, "member")
    member = await client.post("/api/t/no-such-route")

    assert (nobody.status_code, member.status_code) == (403, 404)
    assert {nobody.content_type, member.content_type} == {"text/plain; charset=utf-8"}


async def test_an_unexpected_error_does_not_say_what_went_wrong(app: QuartApp, caplog) -> None:
    answer = await app.test_client().get("/api/t/raises/unexpected")

    assert "/srv/secret" not in await answer.get_data(as_text=True)
    assert "/srv/secret/path is not readable" in caplog.text


async def test_a_route_s_404_is_the_blueprint_s_where_the_app_handles_404_too(app: QuartApp) -> None:
    async def the_app_s(_error: Exception) -> tuple[str, int]:
        return "<html>the app's</html>", 404

    app.register_error_handler(404, the_app_s)

    answer = await app.test_client().get("/api/t/aborts?status=404")

    assert answer.content_type == "text/plain; charset=utf-8"
    assert "the date is not a date" in await answer.get_data(as_text=True)
