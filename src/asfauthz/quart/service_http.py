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

"""How a service's client asks the service over HTTP: one request, and the outcome its answer means.

Each client of a service - in the Board Agenda Tool, those of the roster, the directory, the board records and
Secretary records; in a service apart, BAT core's (`agenda`) too - answers in process, and over HTTP where its
service's `url` is set (`remote`). Unset is the default. A request presents a JWT signed as the service whose code
is running (D-2, `asfauthz.quart.service_callers`).

An answer becomes one outcome (`outcome`), the same for every service, so that a caller handles a service
that does not answer once and not once per transport:

- 2xx: the body, parsed as JSON.
- 404: `UnavailableError`, unless the call asks for None (`missing_is_none`). A 404 is also what a server
  answers for a route it does not have - a route registered only in tests, a fake without it, BAT's `/api`
  catch-all - so only a call whose route is known to answer 404 for something absent may read it as None.
- 400: `ValueError` - what the call raises in process for an argument it refuses.
- Any other 4xx - 401, 403, 409: `RefusedError`.
- Anything else - 503, any other 5xx, a redirect - and a body that does not parse: `UnavailableError`. So is
  a connection refused or broken off, or a request that outlasts its timeout, with `answered` false.

A message quotes the start of what the service answered (`MESSAGE_CHARACTERS`), as the words of it where it is
an HTML page, and a `discreet` remote quotes nothing of it: Secretary records answers legal names.

`aiohttp` is imported inside the request: importing a client must cost its importer no HTTP library
(`tests/roster/test_roster_client.py`).
"""

from __future__ import annotations

import dataclasses
import html
import http
import json
import re
import urllib.parse
from typing import TYPE_CHECKING, Any, Final, Literal

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Mapping

    import aiohttp

__all__ = [
    "MESSAGE_CHARACTERS",
    "TIMEOUT_SECONDS",
    "RefusedError",
    "Remote",
    "Service",
    "UnavailableError",
    "outcome",
    "remote",
]

type Service = Literal["agenda", "roster", "directory", "board_records", "secretary_records"]
"""The services a client asks: each is the key of its section in the configuration."""

TIMEOUT_SECONDS: Final[float] = 30.0
"""How long one request may take in all, connecting and reading included, before the service counts as not
answering."""

MESSAGE_CHARACTERS: Final[int] = 300
"""How much of what a service answered an error's message quotes."""

_ERROR_BODY_BYTES: Final[int] = 4096
"""How much of an error's body is read: enough to quote, and no more of a body that does not end."""

_DISCREET: Final[frozenset[Service]] = frozenset({"secretary_records"})
"""The services whose answers and paths no message quotes: Secretary records answers legal names, and a call
may name a person in its path."""


class UnavailableError(Exception):
    """The service did not answer what its route answers: it said so (503), failed, could not be reached, has
    no such route, or answered something that does not parse.

    It is the roster client's `UnavailableError` too, the same class, so that every caller that falls back
    when the roster cannot answer falls back whichever way it was asked. In process the roster raises it
    where what it reads - committee-info, the Incubator's register - cannot be read, or where a `Trial` is
    laid over once the roster is no longer of record. The directory client's is the same class too, and the
    directory's `NotReadError` - LDAP not read yet, which its route answers 503 - is one. The board records
    feed's client raises it over HTTP alone: in process it reads BAT core's own database. What Secretary
    records' client raises for a service that does not answer joins it as that client answers over HTTP."""

    answered: bool = True
    """False where nothing answered: the connection was refused or broke off (`aiohttp.ClientConnectionError`),
    or the request outlasted its timeout. A caller that would fall back on a second request to the same service
    need not send it, which could wait as long again. A service that answers, even 503 with a body cut short,
    or with something that is not HTTP, answered. An attribute and not a subclass: a log and the server status
    page name the error by its class."""


class RefusedError(Exception):
    """The service refused the request: 401, 403, 409, or another 4xx that no call asks for.

    Not an `UnavailableError`, which a reader may get past quietly with what it had: a refusal says the
    request is wrong or not allowed, and getting past it would hide that. The write calls handle it as they
    come over HTTP - a 409 is a write that conflicts - and a read meets it only where the two services
    disagree about who may ask, which is for the caller to see."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


_HTML_PAGE: Final = re.compile(r"\s*<(?:!doctype\s+html|html)\b", re.IGNORECASE)
_TITLE: Final = re.compile(r"<title\b[^>]*>(.*?)</title\s*>", re.IGNORECASE | re.DOTALL)
_TAG: Final = re.compile(r"<[^>]*>")


def _plain(text: str) -> str:
    """The words of an HTML page, which a proxy answers in the place of a service that is not up: its title where it
    has one, as `503 Service Unavailable`, or else its text. Anything that is not a page is as it was."""
    if not _HTML_PAGE.match(text):
        return text
    title = _TITLE.search(text)
    words = html.unescape(title.group(1) if title else _TAG.sub(" ", text))
    return " ".join(words.split())


def _quoted(body: bytes, *, discreet: bool) -> str:
    if discreet:
        return ""
    text = _plain(body.decode("utf-8", errors="replace"))
    return text if len(text) <= MESSAGE_CHARACTERS else f"{text[:MESSAGE_CHARACTERS]}..."


def outcome(status: int, body: bytes, *, missing_is_none: bool = False, discreet: bool = False) -> Any:
    """What an answer with this status and body means to a caller: see the module's docstring."""
    quoted = _quoted(body, discreet=discreet)
    said = quoted or f"answered {status}"
    if status == http.HTTPStatus.NOT_FOUND:
        if missing_is_none:
            return None
        raise UnavailableError(said)
    if status == http.HTTPStatus.BAD_REQUEST:
        raise ValueError(said)
    if http.HTTPStatus.BAD_REQUEST <= status < http.HTTPStatus.INTERNAL_SERVER_ERROR:
        raise RefusedError(status, said)
    if not http.HTTPStatus.OK <= status < http.HTTPStatus.MULTIPLE_CHOICES:
        raise UnavailableError(said)
    try:
        return json.loads(body)
    except ValueError as error:
        raise UnavailableError(
            f"answered {status} with a body that is not JSON" + (f": {quoted}" if quoted else "")
        ) from error


def _path(segments: tuple[str, ...]) -> str:
    """`/a/b/c`, each segment quoted whole: a `/`, `?` or `#` in a uid stays in its segment, and a segment that
    would be read as a step up the path is refused rather than sent."""
    if not segments:
        raise ValueError("a request names its route's path")
    for segment in segments:
        if segment in {"", ".", ".."}:
            raise ValueError(f"{segment!r} is not a segment of a route's path")
    return "".join(f"/{urllib.parse.quote(segment, safe='')}" for segment in segments)


@dataclasses.dataclass(frozen=True)
class Remote:
    """A service at `url`, asked one request at a time."""

    url: str
    """Where the service answers, with no path: a request names the route's own, `("api", "roster", ...)`."""

    timeout: float = TIMEOUT_SECONDS

    credential: Callable[[], Awaitable[str]] | None = None
    """What a request presents as its `Authorization` header, or None to present nothing. `remote` sets a
    JWT made for the request alone (`asfauthz.quart.service_callers.Credential`)."""

    discreet: bool = False
    """Whether a message leaves out what the service answered and the path asked."""

    async def get(
        self, *segments: str, params: Mapping[str, str | int] | None = None, missing_is_none: bool = False
    ) -> Any:
        """`GET <url>/<segments>?<params>`, as its `outcome`."""
        return await self._request("GET", segments, missing_is_none=missing_is_none, params=params)

    async def post(self, *segments: str, body: Any) -> Any:
        """`POST <url>/<segments>` with `body` as JSON, as its `outcome`. A body JSON cannot hold raises
        `TypeError`, before anything is sent."""
        return await self._request("POST", segments, missing_is_none=False, json=body)

    async def _request(self, method: str, segments: tuple[str, ...], *, missing_is_none: bool, **kwargs: Any) -> Any:
        import aiohttp

        path = _path(segments)
        asked = f"{method} {self.url}" if self.discreet else f"{method} {self.url}{path}"
        headers = {"Accept": "application/json"}
        if self.credential is not None:
            headers["Authorization"] = await self.credential()
        try:
            async with (
                aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout)) as session,
                # a redirect is not an answer of the route, and would take the credential somewhere else
                session.request(
                    method, f"{self.url}{path}", headers=headers, allow_redirects=False, **kwargs
                ) as answer,
            ):
                status = answer.status
                body = await answer.read() if status < http.HTTPStatus.MULTIPLE_CHOICES else await _start(answer)
        except (aiohttp.ClientError, TimeoutError) as error:
            unavailable = UnavailableError(f"{asked}: {error!r}")
            # a body cut short, or an answer that is not HTTP, still came from something that answered
            unavailable.answered = not isinstance(error, (aiohttp.ClientConnectionError, TimeoutError))
            raise unavailable from error
        return outcome(status, body, missing_is_none=missing_is_none, discreet=self.discreet)


async def _start(answer: aiohttp.ClientResponse) -> bytes:
    """The first `_ERROR_BODY_BYTES` of an answer's body, or all of it where it is shorter."""
    read = bytearray()
    while len(read) < _ERROR_BODY_BYTES and (chunk := await answer.content.read(_ERROR_BODY_BYTES - len(read))):
        read += chunk
    return bytes(read)


def remote(service: Service) -> Remote | None:
    """The service as a `Remote`, where its `url` is set; None, to ask it in process, where it is not."""
    from . import service_callers, service_settings

    url = service_settings.get().service_url(service)
    if url is None:
        return None
    return Remote(url, credential=service_callers.Credential(service), discreet=service in _DISCREET)
