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

"""The `API` blueprint every service's routes are on, at `/api`, and the guard in front of it.

The guard comes with the blueprint: a route on it is behind `check_authorization` (a socket behind
`check_websocket`) wherever it was added, unless it is marked `public`. A route that names the services that
may call it lets them in without a session (`callable_by`, `asfauthz.quart.service_callers`).

An error comes with it too, as plain text. A route that refuses on purpose wrote its message for the caller, and it
is sent as it was written. An exception nobody expected has a message written for the developer - a path, a host, a
query - so the caller is told only that something broke, and the log has the rest; unless the service said its
message is for the caller (`tell_callers`).
"""

import asyncio
import json
from typing import TYPE_CHECKING, Any, cast

import quart
from asfquart import auth, base
from werkzeug.exceptions import HTTPException

from . import same_origin, service_callers
from .blueprint import SharedBlueprint
from .session import UserSession, require_authorized

if TYPE_CHECKING:
    from collections.abc import Awaitable

API = SharedBlueprint("api", __name__, url_prefix="/api")

_TOLD: set[type[Exception]] = set()
"""The exceptions whose message is for the caller (`tell_callers`)."""


def public(func: Any) -> Any:
    """Mark an API route open to anybody, without a session: the one way past `check_authorization`. Each
    is a decision taken for a route that serves what is published already, and
    tests/api/test_api_authentication.py lists them, so that another is not added unseen."""
    func.public = True
    return func


def callable_by(*callers: str) -> Any:
    """Let the services `callers` call an API route that wants no role, each with a JWT it signed
    (`asfauthz.quart.service_callers`), as well as anyone signed in. tests/api/test_service_callers.py lists each route
    a service may call, and which."""

    def mark(func: Any) -> Any:
        func.service_callers = frozenset(callers)
        return func

    return mark


def callable_only_by(*callers: str) -> Any:
    """Let the services `callers` call an API route, each with a JWT it signed, and nobody signed in: for a
    route that answers what the service serves no reader (the Board Agenda Tool's service groups of LDAP).
    `check_authorization` refuses anyone else 403, before a session is read."""

    def mark(func: Any) -> Any:
        func.services_only = True
        return callable_by(*callers)(func)

    return mark


async def to_the_end[T](work: Awaitable[T]) -> T:
    """`work`, run to its end even where the request that awaits it goes away: Quart cancels a handler whose
    client disconnects, and a reading cancelled half way has swapped in what it read without logging what
    changed (the Board Agenda Tool's reading of LDAP). Among the app's background tasks, which Quart waits for at
    shutdown and then cancels, before `after_serving` closes what the work uses: held anywhere else, it could write
    after its database had closed (#14). For a request, which the server has stopped before the app shuts down: work
    started once that wait has begun is not among what it waits for, as with Quart's own `add_background_task`.

    Outside an app context it raises before the work starts."""
    # Quart types the set as `set[asyncio.Task]`, with no parameter
    background = cast("set[asyncio.Future[Any]]", quart.current_app.background_tasks)  # pyright: ignore[reportUnknownMemberType]
    task = asyncio.ensure_future(work)
    kept = asyncio.ensure_future(_until_done(task))
    background.add(kept)
    kept.add_done_callback(background.discard)
    return await asyncio.shield(task)


async def _until_done(task: asyncio.Future[Any]) -> None:
    """Until `task` has ended, and it cancelled where this is: what Quart holds for `to_the_end`. It raises nothing of
    the task's own, which is the request's to answer: Quart's wait at shutdown gathers its background tasks, and one
    that raised would end `shutdown` there, before `after_serving`."""
    try:
        await asyncio.wait({task})
    except asyncio.CancelledError:
        task.cancel()
        await asyncio.wait({task})
        raise


def as_written(answer: object, status: int = 200) -> quart.Response:
    """`answer` as JSON with its keys as written - null included, which a route cannot return as itself. The
    app camel-cases every key it serialises (`convert_casing`), which a client's model does not read."""
    return quart.Response(json.dumps(answer), status, content_type="application/json")


@API.before_request
async def check_authorization() -> None:
    view = quart.current_app.view_functions.get(quart.request.endpoint or "")
    if getattr(view, "public", False):
        return
    if await service_callers.caller_or_abort(view) is not None:
        return
    if getattr(view, "services_only", False):
        quart.abort(403, description="only a service may call this route")

    @require_authorized
    async def check_logged_in() -> None:
        user_session = await UserSession.create()

        if not user_session.is_authenticated:
            raise base.ASFQuartException("Not authenticated", errorcode=401)

    await check_logged_in()


@API.before_websocket
async def check_websocket() -> None:
    """`check_authorization`, for a socket, which Quart runs no `before_request` for: a member, a chair or
    root, as `require_authorized` asks. And the page it is opened from, which a socket has no CORS
    preflight to ask: a browser sends the handshake the session cookie from any page on the same site -
    any *.apache.org host, the cookie being Lax - so one opened from another host is refused by its
    `Origin`. Both before the handshake is accepted, so that nothing is sent and nothing received:
    received, a frame can start a meeting or move every screen in one."""
    if not _opened_here(quart.websocket.headers.get("Origin")):
        quart.abort(403)
    if not (await UserSession.create()).is_authorized:
        quart.abort(403)


def _opened_here(origin: str | None) -> bool:
    """Whether a socket's `Origin` is this app (`same_origin.is_this_app`). None is a client that is not a browser,
    which carries no cookie it was not given."""
    return origin is None or same_origin.is_this_app(origin, quart.websocket.host)


# This blueprint grants no cross-origin access, and a wildcard grant would open nothing either:
# `check_authorization` is what every HTTP route here is behind, but those marked `public`, and
# `check_websocket` what the socket is behind, which also asks for its `Origin`; a session reaches
# them two ways.
#
# A session cookie is one, and a browser does not send it to a response granting `*`. The other is an
# `Authorization` header, which `asfquart.session.read` also reads - though here neither kind opens a
# session: the bearer-token handler (`bearer_token`) refuses every token, and asfquart takes no
# basic login unless `construct` is asked to - and which `Access-Control-Allow-Headers: *` would read
# as an invitation to send. It is not: sending one cross-origin is preflighted, and the preflight is a
# request to this blueprint like any other. On a route behind `check_authorization` it is refused
# before it reaches the route, with 403 - not that check's 401, but `answer_not_authorized` below, which
# answers 403 whatever code it was given (apache/tooling-agenda#758).
# On a `public` route it answers 200, with no `Access-Control-Allow-*` header, which a browser reads as a
# refusal all the same. Either way the browser never sends what it was asking about.
#
# So a grant would describe this API as open to any page anywhere without opening it. The app's
# own frontend is served from this origin and asks for none of it. Both legs are asserted in
# tests/api/test_api_authentication.py rather than left as reasoning.


def plain(text: str, status: int) -> quart.Response:
    """A reply to be read as text. The caller of the API is a script or a page's own fetch, never a browser rendering
    the body, so it must not be sent as HTML."""
    return quart.Response(text, status, content_type="text/plain; charset=utf-8")


def tell_callers(*kinds: type[Exception]) -> None:
    """Send the message of an exception of `kinds` to the caller, with 500, where a route lets it through: one the
    service raises with what the caller must read, as the Board Agenda Tool lets svn's stderr through its routes that
    commit, since it is what tells a change that conflicts from a login that lapsed."""
    _TOLD.update(kinds)


def unexpected(error: Exception) -> quart.Response:
    """The reply to an exception the route did not choose to raise."""
    if isinstance(error, tuple(_TOLD)):
        return plain(str(error), 500)
    return plain("Internal Server Error", 500)


@API.errorhandler(Exception)
async def answer_any_exception(error: Exception) -> Any:
    quart.current_app.logger.exception("Unhandled exception", exc_info=error)
    return unexpected(error)


@API.errorhandler(HTTPException)
async def answer_http_exception(error: HTTPException) -> Any:
    """`quart.abort(403)` and the like raise this. Without a handler of its own, Werkzeug's lookup walks the
    exception's class hierarchy for the most specific match, and finds `answer_any_exception`: every `abort()`
    would answer 500, whatever code was asked for."""
    return plain(str(error), error.code or 500)


@API.errorhandler(base.ASFQuartException)
async def answer_asfquart_exception(error: base.ASFQuartException) -> Any:
    return plain(str(error), error.errorcode)


@API.errorhandler(auth.AuthenticationFailed)
async def answer_not_authorized(error: auth.AuthenticationFailed) -> Any:
    """A refusal of `asfquart`'s, 403 whatever code it carries."""
    return plain(str(error), 403)


@API.errorhandler(404)
async def answer_not_found(error: HTTPException) -> Any:
    """`answer_http_exception` answers it too, but a handler for a code is looked up before one for a class, the
    app's before the blueprint's: an app that handles 404 itself would otherwise answer a route's `abort(404)`."""
    return plain(str(error), 404)


# HEAD comes with GET.
@API.route("/<path:_path>", methods=["GET", "POST", "PUT", "DELETE"])
async def catch_all(_path: str) -> quart.Response:
    """A path under the blueprint that no route has, answered by the blueprint: behind its guard, and as plain
    text. Without it the router answers before the blueprint sees the request, with Werkzeug's HTML."""
    quart.abort(404)
