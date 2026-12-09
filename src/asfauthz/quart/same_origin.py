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

"""A request that changes something is answered only when this app's own pages made it.

The session cookie is `SameSite=Lax`, so a page on another site cannot use it - but every `*.apache.org` host is
the same site as this one, and a page there can send a `POST` the cookie goes with. A request with no body, or
with a body of a type that needs no CORS preflight, is one the browser sends without asking, and many routes read
no body. So a request that is not a read is refused when the browser says another origin made it: through
`Sec-Fetch-Site`, which a script cannot set, or else through `Origin`. One that says neither is not a browser's,
and carries no cookie it was not given.

`/integration` is called from other origins, with the credentials it checks itself, and is left out.
"""

import urllib.parse
from typing import Final

import quart

from . import service_settings

_READS: Final[frozenset[str]] = frozenset({"GET", "HEAD", "OPTIONS"})

_OTHER_ORIGINS_CALL: Final[frozenset[str]] = frozenset({"integration"})
"""The blueprints answered whoever made the request."""

_OURS: Final[frozenset[str]] = frozenset({"same-origin", "none"})
"""What `Sec-Fetch-Site` says of a request from this app's own page, or one the user made by hand."""

_REFUSAL: Final[bytes] = b"cross-site request refused\n"


def is_this_app(origin: str, host: str) -> bool:
    """Whether an `Origin` is this app: the host it was asked for, or the one `public_url` names, which a proxy in
    front may differ from. `null` is a sandboxed or opaque page, which is not this app, and neither is a value that
    is not a url. The scheme is not compared: behind a proxy that ends TLS this app is asked over http and the
    browser's `Origin` says https."""
    ours = {host, urllib.parse.urlsplit(service_settings.get().public_url).netloc} - {""}
    try:
        return urllib.parse.urlsplit(origin).netloc in ours
    except ValueError:
        return False


def came_from_elsewhere(site: str | None, origin: str | None, host: str) -> bool:
    """Whether a request's `Sec-Fetch-Site` and `Origin` say another origin made it, the first being believed
    where there is one."""
    if site is not None:
        return site not in _OURS
    return origin is not None and not is_this_app(origin, host)


def setup_same_origin(quart_app: quart.Quart) -> None:
    @quart_app.before_request
    async def _refuse_forged_request() -> quart.Response | None:
        if quart.request.method in _READS or quart.request.blueprint in _OTHER_ORIGINS_CALL:
            return None
        if came_from_elsewhere(
            quart.request.headers.get("Sec-Fetch-Site"), quart.request.headers.get("Origin"), quart.request.host
        ):
            return quart.Response(_REFUSAL, status=403, mimetype="text/plain")
        return None
