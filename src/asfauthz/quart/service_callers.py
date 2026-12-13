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

"""One service calling another in this process's name: `asfauthz.service_identity`, wired into a Quart app (D-2).

Each service this process runs (`Settings.hosted`) has a key pair of its own, in the state directory under
`service-keys/`, and publishes it at `/.well-known/jwks.json` (`install`).
A client asking a service over HTTP presents a JWT signed as the service whose code is running (`Credential`):
the one a job is marked as (`asfauthz.service_identity.acting_as`), or else the one whose route the request is,
read from the module the route is in (`owner`, `Settings.identity_of`), or else the process's own
(`Settings.identity`).

A route that a service may call names the services that may (`asfauthz.quart.api.callable_by`, or
`require_role(..., callers=...)` on a route that wants a role), and only such a route reads a bearer JWT
(`caller_or_abort`). It checks the JWT against the keys of the service that signed it: read here for one this
process runs, and from the service's `url` for one it does not - BAT core's in the `agenda` section, for a
service that runs apart from it.
"""

from __future__ import annotations

import dataclasses
import functools
import logging
from typing import TYPE_CHECKING, Any, Final, Literal

import quart

from asfauthz import service_identity
from asfauthz.service_identity import AGENDA, DIRECTORY, ROSTER, SECRETARY_RECORDS, tokens

from . import service_settings
from .service_http import Remote

if TYPE_CHECKING:
    import pathlib
    from collections.abc import Awaitable, Collection

    from asfquart.base import QuartApp

    from .service_http import Service

_LOGGER: Final = logging.getLogger(__name__)

_CALLED: Final[dict[Service, str]] = {
    "agenda": AGENDA,
    "roster": ROSTER,
    "directory": DIRECTORY,
    "board_records": AGENDA,
    "secretary_records": SECRETARY_RECORDS,
}
"""Each service a client asks, by the name of its section in the configuration: the name it is called by. `agenda` is
BAT core, for what another service asks of it; the board records feed is BAT core's own too - it stores the
records - so its client asks BAT core."""

_JWKS_SECONDS: Final = 10.0
"""How long reading another service's keys may take."""


def owner(view: object) -> str:
    """The service a route is part of, as its module is (`Settings.identity_of`)."""
    return service_settings.get().identity_of(getattr(view, "__module__", ""))


_SECTION_OF: Final[dict[str, Service | Literal["agenda"]]] = {
    AGENDA: "agenda",
    ROSTER: "roster",
    DIRECTORY: "directory",
    SECRETARY_RECORDS: "secretary_records",
}
"""The section of the configuration that says where each service answers. The board records feed's section says
where BAT core's feed is read, and is not where BAT core is: that is `agenda`."""


def _url_of(identity: str) -> str | None:
    """Where the service `identity` answers, as this process's configuration says."""
    section = _SECTION_OF.get(identity)
    return None if section is None else service_settings.get().service_url(section)


def ring(identity: str) -> service_identity.KeyRing:
    return _ring(service_settings.get().state_dir_path / "service-keys" / identity.removeprefix("svc:"), identity)


@functools.cache
def _ring(directory: pathlib.Path, identity: str) -> service_identity.KeyRing:
    """One ring to a directory, so that each key is read from its file once."""
    return service_identity.KeyRing(directory, identity)


def acting() -> str:
    """The service the running code acts as: a marked job's, else the service whose route the request is, else this
    process's (`Settings.identity`)."""
    if (marked := service_identity.marked()) is not None:
        return marked
    if quart.has_request_context():
        view = quart.current_app.view_functions.get(quart.request.endpoint or "")
        if view is not None:
            return owner(view)
    return service_settings.get().identity


@dataclasses.dataclass(frozen=True)
class Credential:
    """What a request to `service` presents (`service_http.Remote.credential`): a JWT made for that request
    alone, signed as the service whose code asks (`acting`). A value, so that two `Remote`s of one service
    compare equal."""

    service: Service

    async def __call__(self) -> str:
        return f"Bearer {service_identity.sign(ring(acting()), _CALLED[self.service])}"


def _published(identity: str) -> Awaitable[object] | None:
    """The keys `identity` publishes: read from the rings here for a service this process runs, and at its url
    for one it does not."""
    if identity in service_settings.get().hosted():
        return _here()
    url = _url_of(identity)
    return None if url is None else Remote(url, timeout=_JWKS_SECONDS).get(*tokens.JWKS_PATH.strip("/").split("/"))


async def _here() -> dict[str, Any]:
    return tokens.jwks(*map(ring, service_settings.get().hosted()))


async def _jwks() -> quart.Response:
    """The public keys of every service this process runs (RFC 7517): open to anyone, as a public key is."""
    return quart.Response(quart.json.dumps(await _here()), content_type="application/jwk-set+json")


def install(quart_app: QuartApp) -> None:
    """Serve the keys, and keep the checker of the JWTs sent to this app: its own, with the JWTs it took - in
    memory, so a JWT is taken once in this process, and a restart forgets it (docs/service-identity.md)."""
    quart_app.extensions["service_verifier"] = service_identity.Verifier(_published)
    quart_app.add_url_rule(tokens.JWKS_PATH, "service_keys", _jwks)
    quart_app.before_serving(check_identity)


async def check_identity() -> None:
    """Refuse to serve as a service this process does not run: it would sign with keys it does not publish, and every
    service it called outside a request would refuse it."""
    settings = service_settings.get()
    if settings.identity not in settings.hosted():
        hosted = ", ".join(settings.hosted()) or "none"
        raise RuntimeError(f"this process acts as {settings.identity}, but runs only these services: {hosted}")


def callers_of(view: object) -> Collection[str]:
    """The services that may call `view`, as `asfauthz.quart.api.callable_by` named them."""
    return getattr(view, "service_callers", ())


async def caller_or_abort(view: object) -> str | None:
    """The service a request to `view` comes from; None where `view` names no caller, or the request carries no
    bearer token. A 401 where the token does not prove a service sent it for this route's service, and a 403
    where it does but `view` does not name that service."""
    authorization = quart.request.authorization
    if not callers_of(view) or authorization is None or authorization.type != "bearer" or not authorization.token:
        return None
    verifier: service_identity.Verifier = quart.current_app.extensions["service_verifier"]
    try:
        caller = await verifier.verify(authorization.token, owner(view))
    except service_identity.CallerNotProvenError as refused:
        _LOGGER.warning("refused a call to %s: %s", quart.request.path, refused)
        quart.abort(401)
    if caller not in callers_of(view):
        quart.abort(403, description=f"{caller} may not call this route")
    quart.g.service_caller = caller
    return caller


def service_caller() -> str | None:
    """The service this request comes from, as `caller_or_abort` proved it, or None."""
    return quart.g.get("service_caller")
