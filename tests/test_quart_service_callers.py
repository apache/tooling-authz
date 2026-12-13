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

"""The refusal of a forged write (`asfauthz.quart.same_origin`), the keys a service publishes and whose code a
route is (`asfauthz.quart.service_callers`), and the blueprint that takes only the routes a process runs
(`asfauthz.quart.blueprint`)."""

from __future__ import annotations

import typing
from typing import TYPE_CHECKING

import jwt
import pytest

from asfauthz.quart import blueprint, service_callers, service_http
from asfauthz.service_identity import AGENDA, DIRECTORY, ROSTER, SECRETARY_RECORDS, keys

if TYPE_CHECKING:
    from asfquart.base import QuartApp

    from tests.conftest import Settings


@pytest.mark.parametrize(
    ("method", "headers", "refused"),
    [
        ("POST", {"Sec-Fetch-Site": "cross-site"}, True),
        ("POST", {"Sec-Fetch-Site": "same-site"}, True),
        ("POST", {"Sec-Fetch-Site": "same-origin"}, False),
        ("POST", {"Sec-Fetch-Site": "none"}, False),
        ("POST", {"Origin": "https://elsewhere.example"}, True),
        ("POST", {"Origin": "null"}, True),
        ("POST", {"Origin": "https://agenda.example"}, False),
        ("POST", {}, False),
        ("GET", {"Sec-Fetch-Site": "cross-site"}, False),
    ],
    ids=[
        "a write from another site",
        "a write from another host of this site",
        "a write from this app",
        "a write the user typed",
        "an Origin of another site",
        "an opaque Origin",
        "the Origin of the public url",
        "no browser at all",
        "a read from another site",
    ],
)
async def test_a_write_another_origin_made_is_refused(app: QuartApp, method, headers, refused) -> None:
    answer = await app.test_client().open("/api/t/public", method=method, headers=headers)

    assert (answer.status_code == 403) == refused
    if refused:
        assert await answer.get_data() == b"cross-site request refused\n"


async def test_the_keys_published_are_those_of_the_services_this_process_runs(
    app: QuartApp, settings: Settings
) -> None:
    for identity in (AGENDA, ROSTER, DIRECTORY):
        service_callers.ring(identity).signing()
    settings.hosted_services = (AGENDA, ROSTER)

    answer = await app.test_client().get("/.well-known/jwks.json")
    published = await answer.get_json()

    assert answer.content_type == "application/jwk-set+json"
    assert {keys.identity_of(key["kid"]) for key in published["keys"]} == {AGENDA, ROSTER}


def test_a_route_is_the_service_s_its_module_is(app: QuartApp) -> None:
    def view() -> None: ...

    view.__module__ = "roster_routes.people"
    other = lambda: None  # noqa: E731

    assert (service_callers.owner(view), service_callers.owner(other)) == (ROSTER, AGENDA)


async def test_a_process_that_acts_as_a_service_it_does_not_run_is_refused_at_start(app: QuartApp, settings) -> None:
    settings.hosted_services = (ROSTER,)

    with pytest.raises(RuntimeError, match=f"acts as {AGENDA}, but runs only these services: {ROSTER}"):
        await service_callers.check_identity()


async def test_outside_a_request_the_process_acts_as_its_own_service(app: QuartApp, settings) -> None:
    settings.acts_as = DIRECTORY

    async with app.app_context():
        assert service_callers.acting() == DIRECTORY


def test_the_blueprint_takes_no_route_of_a_module_that_runs_elsewhere(app: QuartApp, settings) -> None:
    shared = blueprint.SharedBlueprint("shared_test", __name__, url_prefix="/shared")

    @shared.route("/here")
    async def here() -> str:
        return "here"

    @shared.route("/elsewhere")
    async def elsewhere() -> str:
        return "elsewhere"

    elsewhere.__module__ = "elsewhere_module"
    settings.elsewhere = frozenset({"elsewhere_module"})

    app.register_blueprint(shared)
    rules = {rule.rule for rule in app.url_map.iter_rules()}

    assert ("/shared/here" in rules, "/shared/elsewhere" in rules) == (True, False)


@pytest.mark.parametrize(
    ("service", "audience"),
    [
        ("agenda", AGENDA),
        ("roster", ROSTER),
        ("directory", DIRECTORY),
        ("board_records", AGENDA),
        ("secretary_records", SECRETARY_RECORDS),
    ],
)
async def test_a_client_signs_for_the_service_it_asks(app: QuartApp, service, audience) -> None:
    """`agenda` is BAT core, which another service asks too: the directory, for a person's standing."""
    async with app.app_context():
        header = await service_callers.Credential(service)()

    claims = jwt.decode(header.removeprefix("Bearer "), options={"verify_signature": False})
    assert claims["aud"] == audience


def test_every_service_a_client_may_ask_is_one_it_can_sign_for() -> None:
    """A service the client type names and the credential does not would fail at the first request, not here."""
    assert set(typing.get_args(service_http.Service.__value__)) == set(service_callers._CALLED)
