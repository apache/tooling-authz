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

"""What every service puts around its app: a Bearer token refused unread (`bearer_token`), `/auth` sending nobody
off the site (`oauth_endpoint`), a session cookie that survives the clock stepping back (`session_cookie`), and the
security headers on every response (`security_headers`)."""

from __future__ import annotations

import datetime
import logging
import time
import urllib.parse
from typing import TYPE_CHECKING, Any
from unittest import mock

import asfquart
import asfquart.generics
import pytest
import quart

from asfauthz.quart import api, bearer_token, oauth_endpoint, security_headers, session_cookie
from tests.conftest import sign_in

if TYPE_CHECKING:
    import pathlib
    from collections.abc import AsyncIterator

    from asfquart.base import QuartApp

    from tests.conftest import Settings

_TOKEN = "authz-test-bearer-0f1e2d3c4b5a69788796a5b4c3d2e1f0"
_PUBLIC_HOST = {"Host": "service.apache.org"}
UID = "jorn"


@pytest.fixture
async def web(tmp_path: pathlib.Path, settings: Settings) -> AsyncIterator[QuartApp]:
    """A service with its `/auth`, as a service puts each part of this around its app."""
    made = asfquart.construct("authz_web_test", app_dir=str(tmp_path), token_file=None, force_login=False)
    made.extensions["app_config"] = settings
    bearer_token.install(made)
    oauth_endpoint.install(made)
    made.session_interface = session_cookie.BackwardsClockTolerantSessionInterface()
    made.extensions["report_only"] = False
    security_headers.setup_security_headers(made, lambda: made.extensions["report_only"])
    made.register_blueprint(api.API)

    @made.route("/page")
    async def page() -> str:
        return await quart.render_template_string('<script nonce="{{ csp_nonce() }}">1</script>')

    yield made


def _directives(policy: str) -> dict[str, str]:
    return dict(directive.strip().split(" ", 1) for directive in policy.split(";"))


async def test_a_bearer_token_opens_no_session_and_is_written_nowhere(web: QuartApp, capsys, caplog) -> None:
    """Nor said at all: asfquart warns of a token it has no handler for, on every request that carries one."""
    client = web.test_client()
    bearer = {"Authorization": f"Bearer {_TOKEN}"}

    with caplog.at_level(logging.WARNING):
        session = await client.get("/auth", headers=bearer)
        answer = await client.get("/api/t/closed", headers=bearer)

    assert session.status_code == 404, "the token opened a session"
    assert answer.status_code == 403
    written = capsys.readouterr()
    assert _TOKEN not in written.out + written.err + caplog.text
    assert "Bearer" not in caplog.text


async def test_a_signed_in_reader_gets_their_session_as_a_plain_dict_kept_nowhere(web: QuartApp) -> None:
    client = web.test_client()
    await sign_in(client, web, UID)

    answer = await client.get("/auth")

    assert answer.status_code == 200, await answer.get_data(as_text=True)
    assert (await answer.get_json())["uid"] == UID
    assert answer.headers["Cache-Control"] == "no-store"


TARGETS = [
    ("https://evil.example/", "/"),
    ("//evil.example", "/"),
    ("/\\evil.example", "/"),
    ("/%2F%2Fevil.example", "/"),
    ("javascript:alert(1)", "/"),
    # the provider's own url is where only the login may send a reader: the provider sends them on
    ("https://oauth.apache.org/auth?state=x&redirect_uri=https://evil.example/", "/"),
    ("https://oauth.apache.org.evil.example/auth?x", "/"),
    # a path here, but one asfquart refuses: a format character, a line separator, more than it keeps
    ("/meetings\u200b", "/"),
    ("/meetings\u2028x", "/"),
    pytest.param("/" + "a" * 2100, "/", id="longer than asfquart keeps"),
    ("/auth", "/"),
    ("/x/../auth", "/"),
    ("/meetings", "/meetings"),
]


@pytest.mark.parametrize(("target", "followed"), TARGETS)
async def test_a_logout_ends_the_session_and_stays_on_this_site(web: QuartApp, target: str, followed: str) -> None:
    client = web.test_client()
    await sign_in(client, web, UID)

    answer = await client.get("/auth", query_string={"logout": target})

    assert answer.status_code == 302
    assert answer.headers["Location"] == followed
    assert answer.headers.get("Clear-Site-Data") == '"cache", "cookies", "storage"'
    assert (await client.get("/auth")).status_code == 404, "still signed in"


def _plain_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    """The plain endpoints, as the Board Agenda Tool asks them: the OIDC ones exchange the code by POST."""
    monkeypatch.setattr(asfquart.generics, "OAUTH_URL_INIT", "https://oauth.apache.org/auth?state=%s&redirect_uri=%s")
    monkeypatch.setattr(asfquart.generics, "OAUTH_URL_CALLBACK", "https://oauth.apache.org/token?code=%s")


class _Provider:
    """The OAuth provider's token endpoint, answering every code as jorn's."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        pass

    async def __aenter__(self) -> _Provider:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def get(self, url: str) -> _Provider:
        return self

    status = 200

    async def json(self) -> dict[str, object]:
        return {"uid": UID, "fullname": UID, "email": "j@example.org", "isMember": True, "pmcs": [], "projects": []}


@pytest.mark.parametrize(("target", "followed"), TARGETS)
async def test_a_login_goes_to_the_provider_and_comes_back_to_this_site(
    web: QuartApp, monkeypatch, target: str, followed: str
) -> None:
    _plain_endpoints(monkeypatch)
    monkeypatch.setattr(asfquart.generics.aiohttp.client, "ClientSession", _Provider)
    client = web.test_client()

    answer = await client.get("/auth", query_string={"login": target})

    assert answer.status_code == 302
    location = answer.headers["Location"]
    assert location.startswith("https://oauth.apache.org/auth?state=")
    state = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)["state"][0]

    answer = await client.get("/auth", query_string={"code": "a-code", "state": state})

    assert answer.status_code == 200, await answer.get_data(as_text=True)
    assert answer.headers["Refresh"] == f"0; url={followed}"


@pytest.mark.parametrize("path", ["/auth?login=%2Fmeetings&logout=https%3A%2F%2Fevil.example%2F", "/auth?login"])
async def test_a_login_goes_to_the_provider_beside_a_logout_or_alone(web: QuartApp, monkeypatch, path: str) -> None:
    """asfquart takes the login branch when both are asked, and for a bare `?login`; that branch's redirect is the
    provider's, and is not taken for a target to keep on this site."""
    _plain_endpoints(monkeypatch)
    client = web.test_client()
    await sign_in(client, web, UID)

    answer = await client.get(path)

    assert answer.status_code == 302
    assert answer.headers["Location"].startswith("https://oauth.apache.org/auth?state=")


@pytest.mark.parametrize(
    ("header", "sent", "kept"),
    [
        ("Location", "//evil.example", "/"),
        ("Location", "/meetings", "/meetings"),
        ("Refresh", "0; url=//evil.example", "0; url=/"),
        ("Refresh", "0; url=/meetings", "0; url=/meetings"),
    ],
)
async def test_an_answer_of_asfquart_s_is_sent_on_to_this_site_alone(
    web: QuartApp, header: str, sent: str, kept: str
) -> None:
    """What asfquart answers, whatever target it was built from: the query is not the only way one gets in."""

    async def asfquart_s() -> quart.Response:
        return quart.Response("", 302, {header: sent})

    web.view_functions["oauth_endpoint"] = asfquart_s
    oauth_endpoint.install(web)

    answer = await web.test_client().get("/auth")

    assert answer.headers[header] == kept


@pytest.mark.parametrize("target", ["/meet\nings", "/\t/evil.example", "/a\\b", "/%5Cevil.example", "meetings", ""])
def test_anything_else_that_is_not_a_plain_path_goes_home(target: str) -> None:
    assert oauth_endpoint.same_site_path(target) == "/"


@pytest.mark.parametrize("target", ["/", "/meetings", "/meetings/2025-06-18?section=reports#arbustum", "/a/b%20c"])
def test_a_path_on_this_site_is_kept(target: str) -> None:
    assert oauth_endpoint.same_site_path(target) == target


def _minted_at(app: Any, instant: float) -> str:
    """A session cookie for UID, signed as if the clock read `instant`."""
    serializer = app.session_interface.get_signing_serializer(app)
    assert serializer is not None
    with mock.patch("time.time", lambda: instant):
        return str(serializer.dumps({app.app_id: {"uid": UID, "uts": instant}}))


async def _session_from(app: Any, cookie: str) -> Any:
    name = app.config["SESSION_COOKIE_NAME"]
    async with app.test_request_context("/api/t/closed", headers={"Cookie": f"{name}={cookie}"}):
        return await app.session_interface.open_session(app, quart.request)


def _uid(app: Any, session: Any) -> str | None:
    assert session is not None
    return session.get(app.app_id, {}).get("uid")


@pytest.mark.parametrize(
    ("signed", "read"),
    [
        pytest.param(lambda lifetime: 300, True, id="ahead of this machine"),
        pytest.param(lambda lifetime: -lifetime + 60, True, id="just inside the lifetime"),
        pytest.param(lambda lifetime: -lifetime - 60, False, id="older than the lifetime"),
        pytest.param(lambda lifetime: lifetime + 60, False, id="further ahead than the lifetime"),
    ],
)
async def test_a_cookie_is_read_by_its_age_in_either_direction(web: QuartApp, signed: Any, read: bool) -> None:
    lifetime = web.permanent_session_lifetime.total_seconds()

    session = await _session_from(web, _minted_at(web, time.time() + signed(lifetime)))

    assert (_uid(web, session) == UID) is read


async def test_a_clock_that_stepped_back_is_said_once_rather_than_once_per_request(web: QuartApp, caplog) -> None:
    cookie = _minted_at(web, time.time() + datetime.timedelta(minutes=5).total_seconds())

    with caplog.at_level(logging.WARNING, logger=session_cookie.__name__):
        await _session_from(web, cookie)
        await _session_from(web, cookie)

    said = [record for record in caplog.records if record.name == session_cookie.__name__]
    assert len(said) == 1, [record.getMessage() for record in said]


async def test_a_cookie_this_key_did_not_sign_is_refused_however_recent(web: QuartApp) -> None:
    genuine = _minted_at(web, time.time())
    tampered = ("x" if genuine[0] != "x" else "y") + genuine[1:]

    assert _uid(web, await _session_from(web, tampered)) is None


async def test_every_response_carries_the_headers(web: QuartApp) -> None:
    for path in ("/page", "/api/t/public", "/api/t/closed", "/no-such-page"):
        answer = await web.test_client().get(path, headers=_PUBLIC_HOST)

        assert answer.headers["X-Content-Type-Options"] == "nosniff", path
        assert answer.headers["X-Frame-Options"] == "DENY", path
        assert answer.headers["Strict-Transport-Security"] == "max-age=31536000; includeSubDomains", path
        assert "Content-Security-Policy" in answer.headers, path


async def test_a_page_s_inline_script_runs_by_its_own_nonce_alone(web: QuartApp) -> None:
    first = await web.test_client().get("/page", headers=_PUBLIC_HOST)
    second = await web.test_client().get("/page", headers=_PUBLIC_HOST)
    nonce = (await first.get_data(as_text=True)).split('nonce="')[1].split('"')[0]

    directives = _directives(first.headers["Content-Security-Policy"])
    assert directives["script-src"] == f"'self' 'nonce-{nonce}'"
    assert first.headers["Content-Security-Policy"] != second.headers["Content-Security-Policy"]
    assert directives["default-src"] == "'self'"
    assert directives["frame-ancestors"] == "'none'"
    assert directives["object-src"] == "'none'"
    assert directives["base-uri"] == "'self'"
    assert directives["form-action"] == "'self'"
    assert "https://www.apache.org" in directives["font-src"]
    assert "https://www.apache.org" in directives["connect-src"]
    assert "'unsafe-inline'" not in directives["script-src"]


async def test_a_response_that_rendered_no_nonce_allows_no_inline_script(web: QuartApp) -> None:
    answer = await web.test_client().get("/api/t/public", headers=_PUBLIC_HOST)

    assert _directives(answer.headers["Content-Security-Policy"])["script-src"] == "'self'"


async def test_hsts_is_not_sent_to_a_loopback_host(web: QuartApp) -> None:
    for host in ("localhost", "localhost:4500", "127.0.0.1:8080", "[::1]:4500"):
        answer = await web.test_client().get("/api/t/public", headers={"Host": host})

        assert "Strict-Transport-Security" not in answer.headers, host


def test_a_host_that_does_not_parse_is_not_taken_for_loopback() -> None:
    assert security_headers._is_loopback("[::1") is False


async def test_report_only_is_asked_at_each_response(web: QuartApp) -> None:
    web.extensions["report_only"] = True

    answer = await web.test_client().get("/page", headers=_PUBLIC_HOST)

    assert "Content-Security-Policy" not in answer.headers
    assert "'nonce-" in answer.headers["Content-Security-Policy-Report-Only"]
