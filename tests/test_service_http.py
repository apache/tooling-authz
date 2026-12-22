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

"""The shared HTTP layer a client asks its service over (`asfauthz.quart.service_http`), against a server on loopback:
what each answer becomes, what a service that does not answer becomes, and which path a request asks. What
the url may be is in `test_service_settings.py`."""

from __future__ import annotations

import asyncio
import contextlib
import datetime
import pathlib
import socket
import subprocess
import sys
from typing import TYPE_CHECKING, Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from asfauthz.quart.service_http import MESSAGE_CHARACTERS, RefusedError, Remote, UnavailableError

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


async def _answer(request: web.Request) -> web.StreamResponse:
    """Answers the status the path names, with the body and content type the query names."""
    return web.Response(
        status=int(request.match_info["status"]),
        text=request.query.get("body", ""),
        content_type=request.query.get("type", "application/json"),
    )


async def _echo(request: web.Request) -> web.StreamResponse:
    """What the request was: its method, path as sent, query, the headers that matter, and JSON body."""
    return web.json_response(
        {
            "method": request.method,
            "raw_path": request.raw_path,
            "query": dict(request.query),
            "accept": request.headers.get("Accept"),
            "authorization": request.headers.get("Authorization"),
            "body": await request.json() if request.can_read_body else None,
        }
    )


async def _redirect(_request: web.Request) -> web.StreamResponse:
    raise web.HTTPFound("/api/echo")


@pytest.fixture
async def service() -> AsyncIterator[tuple[str, asyncio.Event]]:
    """A service on loopback, its url, and the event that lets its slow and endless routes stop."""
    released = asyncio.Event()

    async def slow(_request: web.Request) -> web.StreamResponse:
        await released.wait()
        return web.json_response({})

    async def trickle(request: web.Request) -> web.StreamResponse:
        """A JSON list, a byte every tenth of a second for a second and a half: each read is quick, and the
        whole is not."""
        response = web.StreamResponse(headers={"Content-Type": "application/json"})
        await response.prepare(request)
        await response.write(b"[")
        for _ in range(15):
            await asyncio.sleep(0.1)
            await response.write(b"0,")
        await response.write(b"0]")
        return response

    async def endless(request: web.Request) -> web.StreamResponse:
        """The status the path names, with a body that does not end."""
        response = web.StreamResponse(status=int(request.match_info["status"]))
        await response.prepare(request)
        while not released.is_set():
            await response.write(b"x" * 1024)
        return response

    app = web.Application()
    app.router.add_get("/api/answer/{status}", _answer)
    app.router.add_get("/api/echo", _echo)
    app.router.add_post("/api/echo", _echo)
    app.router.add_get("/api/echo/{tail:.*}", _echo)
    app.router.add_get("/api/redirect", _redirect)
    app.router.add_get("/api/slow", slow)
    app.router.add_get("/api/trickle", trickle)
    app.router.add_get("/api/endless/{status}", endless)
    server = TestServer(app, host="127.0.0.1")
    await server.start_server()
    try:
        yield f"http://127.0.0.1:{server.port}", released
    finally:
        # the slow and endless routes stop before the server closes, which waits for them
        released.set()
        await server.close()


def _unused_port() -> int:
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        return unused.getsockname()[1]


@pytest.mark.parametrize(
    ("status", "body", "parsed"),
    [
        ("200", '{"id": "arbustum", "pmc": ["bt"]}', {"id": "arbustum", "pmc": ["bt"]}),
        ("201", "[1, 2]", [1, 2]),
        ("200", "null", None),
    ],
    ids=["200", "201", "a JSON null"],
)
async def test_a_2xx_answer_is_its_body_parsed(service, status: str, body: str, parsed: Any) -> None:
    url, _ = service

    assert await Remote(url).get("api", "answer", status, params={"body": body}) == parsed


async def test_a_404_is_none_where_the_call_asks_for_it(service) -> None:
    url, _ = service

    assert await Remote(url).get("api", "answer", "404", params={"body": "no such uid"}, missing_is_none=True) is None


async def test_a_404_is_otherwise_unavailable(service) -> None:
    """A call that did not ask for None reads a 404 as a service without the route."""
    url, _ = service

    with pytest.raises(UnavailableError, match=r"^no such uid$"):
        await Remote(url).get("api", "answer", "404", params={"body": "no such uid", "type": "text/plain"})


async def test_a_route_the_server_does_not_have_is_unavailable(service) -> None:
    url, _ = service

    with pytest.raises(UnavailableError):
        await Remote(url).get("api", "roster", "record")


async def test_a_400_is_a_value_error_with_the_body_as_its_message(service) -> None:
    url, _ = service

    with pytest.raises(ValueError, match=r"^since is after today$") as raised:
        await Remote(url).get("api", "answer", "400", params={"body": "since is after today", "type": "text/plain"})

    assert not isinstance(raised.value, (UnavailableError, RefusedError))


@pytest.mark.parametrize("status", [401, 403, 405, 409, 422])
async def test_any_other_4xx_is_refused(service, status: int) -> None:
    """Not unavailable: a caller that gets past an unavailable service quietly must not get past a refusal."""
    url, _ = service

    with pytest.raises(RefusedError) as raised:
        await Remote(url).get("api", "answer", str(status), params={"body": "not yours", "type": "text/plain"})

    assert (raised.value.status, raised.value.message, str(raised.value)) == (status, "not yours", "not yours")
    assert not isinstance(raised.value, UnavailableError)


@pytest.mark.parametrize("status", [503, 500, 502, 300])
async def test_a_5xx_or_3xx_is_unavailable_with_the_body_as_its_message(service, status: int) -> None:
    """503 is the route saying it cannot read what it answers from. Any other 5xx, and a 3xx, is a service not
    answering as its route does."""
    url, _ = service

    with pytest.raises(UnavailableError) as raised:
        await Remote(url).get(
            "api", "answer", str(status), params={"body": "committee-info.txt cannot be read", "type": "text/plain"}
        )

    assert str(raised.value) == "committee-info.txt cannot be read"


APACHE_503 = (
    '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n<title>503 Service Unavailable</title>\n'
    "</head><body>\n<h1>Service Unavailable</h1>\n<p>The server is temporarily unable to service your\nrequest "
    "due to maintenance downtime or capacity\nproblems. Please try again later.</p>\n</body></html>\n"
)


@pytest.mark.parametrize(
    ("body", "said"),
    [
        (APACHE_503, "503 Service Unavailable"),
        ("<html><body><h1>Bad&nbsp;gateway</h1>\n<p>try   later</p></body></html>", "Bad gateway try later"),
        ("not <b>html</b>: committee-info.txt cannot be read", "not <b>html</b>: committee-info.txt cannot be read"),
    ],
    ids=["a proxy's page is its title", "a page with no title is its text", "a body that is not a page is as it was"],
)
async def test_a_message_quotes_the_words_of_an_html_page(service, body: str, said: str) -> None:
    """A proxy answers 503 with a page while the service behind it starts; a log holds its title, not its markup."""
    url, _ = service

    with pytest.raises(UnavailableError) as raised:
        await Remote(url).get("api", "answer", "503", params={"body": body, "type": "text/html"})

    assert str(raised.value) == said


async def test_an_error_with_no_body_says_its_status(service) -> None:
    url, _ = service

    with pytest.raises(UnavailableError, match=r"^answered 500$"):
        await Remote(url).get("api", "answer", "500")


async def test_a_message_quotes_only_the_start_of_a_body_that_does_not_end(service) -> None:
    """Read in whole, the body would hold the request until its timeout, and the message would be that."""
    url, _ = service

    with pytest.raises(UnavailableError) as raised:
        await Remote(url, timeout=10).get("api", "endless", "503")

    assert str(raised.value) == "x" * MESSAGE_CHARACTERS + "..."


@pytest.mark.parametrize(
    ("body", "quoted"),
    [("<html>down</html>", "down"), ("", "")],
    ids=["a proxy's error page in front of the service", "no body, which no route answers with a 2xx"],
)
async def test_a_body_that_does_not_parse_is_unavailable(service, body: str, quoted: str) -> None:
    url, _ = service

    with pytest.raises(UnavailableError) as raised:
        await Remote(url).get("api", "answer", "200", params={"body": body, "type": "text/html"})

    assert str(raised.value) == "answered 200 with a body that is not JSON" + (f": {quoted}" if quoted else "")


async def test_a_redirect_is_not_followed(service) -> None:
    """Followed, it would answer the echo's JSON, from a route the call did not ask."""
    url, _ = service

    with pytest.raises(UnavailableError):
        await Remote(url).get("api", "redirect")


async def test_a_request_that_outlasts_its_timeout_is_unavailable(service) -> None:
    url, _ = service

    with pytest.raises(UnavailableError, match=r"^GET http://127\.0\.0\.1:\d+/api/slow: "):
        await Remote(url, timeout=0.2).get("api", "slow")


async def test_the_timeout_is_for_the_whole_answer_and_not_each_read(service) -> None:
    url, _ = service

    with pytest.raises(UnavailableError, match=r"/api/trickle: "):
        await Remote(url, timeout=0.5).get("api", "trickle")


async def test_a_refused_connection_is_unavailable() -> None:
    port = _unused_port()

    with pytest.raises(UnavailableError, match=rf"^GET http://127\.0\.0\.1:{port}/api/echo: "):
        await Remote(f"http://127.0.0.1:{port}").get("api", "echo")


@contextlib.asynccontextmanager
async def _raw(reply: bytes) -> AsyncIterator[str]:
    """A server on loopback that reads a request's head, writes `reply` as it is - nothing, to close the
    connection unanswered - and closes the connection; and its url."""

    async def answer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(reply)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(answer, "127.0.0.1", 0)
    try:
        yield f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    finally:
        server.close()
        await server.wait_closed()


async def test_a_refused_connection_has_not_answered() -> None:
    """A caller need not ask again what got no answer: asked again, it could wait as long."""
    with pytest.raises(UnavailableError) as raised:
        await Remote(f"http://127.0.0.1:{_unused_port()}").get("api", "echo")

    assert raised.value.answered is False


async def test_a_connection_closed_with_nothing_written_has_not_answered() -> None:
    async with _raw(b"") as url:
        with pytest.raises(UnavailableError) as raised:
            await Remote(url).get("api", "echo")

    assert raised.value.answered is False


async def test_a_request_that_outlasts_its_timeout_has_not_answered(service) -> None:
    url, _ = service

    with pytest.raises(UnavailableError) as raised:
        await Remote(url, timeout=0.2).get("api", "slow")

    assert raised.value.answered is False


@pytest.mark.parametrize(
    "reply",
    [
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 4\r\n\r\ndown",
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\ncut short",
        b"not an answer in HTTP\r\n\r\n",
    ],
    ids=["a-whole-503", "a-body-that-is-not-json", "a-503-cut-short", "not-http"],
)
async def test_a_service_that_answers_has_answered_however_badly(reply: bytes) -> None:
    """A 503 with its body cut short says the service is there, as a whole one does."""
    async with _raw(reply) as url:
        with pytest.raises(UnavailableError) as raised:
            await Remote(url).get("api", "echo")

    assert raised.value.answered is True


async def test_a_get_sends_its_params_and_asks_for_json(service) -> None:
    url, _ = service

    echoed = await Remote(url).get("api", "echo", params={"after": 3, "limit": "10"})

    assert echoed["method"] == "GET"
    assert echoed["query"] == {"after": "3", "limit": "10"}
    assert echoed["accept"] == "application/json"


async def test_a_post_sends_its_body_as_json(service) -> None:
    url, _ = service

    echoed = await Remote(url).post("api", "echo", body={"uid": "bt", "pmcs": ["arbustum"]})

    assert (echoed["method"], echoed["body"]) == ("POST", {"uid": "bt", "pmcs": ["arbustum"]})


async def test_a_body_json_cannot_hold_is_a_type_error_and_not_unavailable(service) -> None:
    url, _ = service

    with pytest.raises(TypeError):
        await Remote(url).post("api", "echo", body={"at": datetime.date(2026, 11, 22)})


@pytest.mark.parametrize(
    ("segment", "sent"),
    [
        ("a/b?c#d", "a%2Fb%3Fc%23d"),
        ("%2e%2e", "%252e%252e"),
        ("Zoë", "Zo%C3%AB"),
        ("a..b", "a..b"),
    ],
    ids=["a slash, a query and a fragment", "a step up, already escaped", "not ASCII", "dots inside"],
)
async def test_a_segment_stays_one_segment(service, segment: str, sent: str) -> None:
    """A uid with `/`, `?` or `#` in it, or an escaped step up, cannot reach another route."""
    url, _ = service

    echoed = await Remote(url).get("api", "echo", segment)

    assert (echoed["raw_path"], echoed["query"]) == (f"/api/echo/{sent}", {})


@pytest.mark.parametrize("segments", [("api", "echo", ".."), ("api", "echo", "."), ("api", "", "echo"), ()])
async def test_a_path_that_is_not_segments_of_a_route_is_refused_before_it_is_sent(segments) -> None:
    """Sent, `..` would be resolved to the route above it."""
    with pytest.raises(ValueError, match="path"):
        await Remote(f"http://127.0.0.1:{_unused_port()}").get(*segments)


async def test_no_credential_is_presented_until_one_is_set(service) -> None:
    """A `Remote` made by hand presents nothing; `remote` sets one (`asfauthz.quart.service_callers.Credential`)."""
    url, _ = service

    assert (await Remote(url).get("api", "echo"))["authorization"] is None


async def test_a_credential_set_is_presented(service) -> None:
    url, _ = service

    async def token() -> str:
        return "Bearer roster-to-directory"

    assert (await Remote(url, credential=token).get("api", "echo"))["authorization"] == "Bearer roster-to-directory"


@pytest.mark.parametrize(
    ("status", "error", "message"),
    [
        ("400", ValueError, "answered 400"),
        ("403", RefusedError, "answered 403"),
        ("503", UnavailableError, "answered 503"),
        ("200", UnavailableError, "answered 200 with a body that is not JSON"),
    ],
)
async def test_a_discreet_remote_quotes_nothing_the_service_answered(
    service, status: str, error: type[Exception], message: str
) -> None:
    """Secretary records answers legal names."""
    url, _ = service

    with pytest.raises(error) as raised:
        await Remote(url, discreet=True).get(
            "api", "answer", status, params={"body": "Zoë Q. Public", "type": "text/plain"}
        )

    assert str(raised.value) == message


async def test_a_discreet_remote_names_no_path_when_it_cannot_reach_the_service() -> None:
    port = _unused_port()

    with pytest.raises(UnavailableError) as raised:
        await Remote(f"http://127.0.0.1:{port}", discreet=True).get("api", "people", "Zoë Q. Public")

    assert str(raised.value).startswith(f"GET http://127.0.0.1:{port}: ")
    assert "Zo" not in str(raised.value)


# In a subprocess: by the time a test runs, pytest has imported aiohttp already.
_PROBE = """
import sys
import asfauthz.quart.service_http
print(asfauthz.quart.service_http.Remote.__name__, "aiohttp" in sys.modules)
"""


def test_importing_the_layer_imports_no_http_library() -> None:
    """A client imports it, and importing a client must cost its importer no HTTP library."""
    result = subprocess.run([sys.executable, "-c", _PROBE], capture_output=True, text=True, check=False, cwd=_REPO_ROOT)

    assert (result.returncode, result.stdout.strip()) == (0, "Remote False"), result.stderr
