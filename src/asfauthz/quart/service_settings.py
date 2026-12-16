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

"""What the modules every service shares read of the configuration of the app they run in (docs/kit-modules.md).
Each service's app keeps its own under `EXTENSION`, an object with the members of `Settings`; the Board Agenda Tool's is
`app.config.AppConfig` (apache/tooling-agenda)."""

from __future__ import annotations

import ipaddress
import re
import socket
import urllib.parse
from typing import TYPE_CHECKING, Final, Protocol, cast

if TYPE_CHECKING:
    import pathlib
    from collections.abc import Sequence

    from .service_http import Service

EXTENSION: Final = "app_config"
"""Where in `app.extensions` an app keeps its configuration."""


class Settings(Protocol):
    def runs_here(self, module: str) -> bool:
        """Whether this process runs the code of `module`, rather than asking the service it is part of."""
        ...

    def identity_of(self, module: str) -> str:
        """The service whose code `module` is (`asfauthz.service_identity.names`): its routes are that service's, and
        so is the JWT a request they make presents."""
        ...

    @property
    def identity(self) -> str:
        """The service this process acts as where no route and no marked job says which: a job started at startup,
        say."""
        ...

    def hosted(self) -> Sequence[str]:
        """The services this process runs, whose keys it publishes: one, where a service runs alone."""
        ...

    def service_url(self, section: Service) -> str | None:
        """Where the service of configuration section `section` answers, or None to ask it in this process: a url
        `origin` has read."""
        ...

    @property
    def state_dir_path(self) -> pathlib.Path:
        """Where this process keeps its state: its service keys among it."""
        ...

    @property
    def public_url(self) -> str:
        """The url this app is reached at, or empty where it is only asked at the host it was asked for."""
        ...


# a DNS label: letters, digits and hyphens, not at either end
_LABEL: Final[re.Pattern[str]] = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")

_PORTS: Final[range] = range(1, 65536)

_NAME_LENGTH: Final = 253
"""The longest a DNS name may be, written without its trailing dot."""


def origin(url: str) -> str:
    """`url`, where a service answers, as `scheme://host[:port]`, rebuilt from what it was read as; a ValueError for
    anything else. Plain `http` only to a loopback address (`127.0.0.1`, `[::1]`), for development and tests. A
    service's configuration reads each service's url through this, in a pydantic validator, which reports the
    ValueError as the field's."""
    # No refusal quotes the url: it is the configuration's error, which may be logged, and a url can carry a secret
    # anywhere - a password, a token in its query, text where its port goes (#15). pydantic names the field.
    if "@" in url:
        raise ValueError("the url holds a credential, which no request sends in its url")
    if any(character.isspace() for character in url):
        raise ValueError("the url holds whitespace")
    if not url.isascii():
        # a host name is written as its A-label (xn--): urlsplit lowercases, and a character such as the Kelvin sign
        # lowercases to an ASCII letter, so a name that is not ASCII could otherwise be read as another
        raise ValueError("the url is not ASCII: write a host name as its A-label")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("the url is not an http or https url with a host")
    if parts.path not in {"", "/"} or parts.query or parts.fragment:
        raise ValueError("the url is more than a scheme, a host and a port: each request names its route's path")
    port = _port(parts.netloc)
    host = _host(parts.hostname, bracketed=parts.netloc.startswith("["))
    if parts.scheme == "http" and not _loopback(host):
        # a service's keys are read at its url (`service_callers`), and only TLS proves that what answers there is
        # the service: over plain HTTP, whoever answers for the name could publish keys of their own
        raise ValueError(f"the url is plain http to {host}, which is not a loopback address: use https")
    return f"{parts.scheme}://{host}" + ("" if port is None else f":{port}")


def https_origin(url: str, linked_from: str) -> str:
    """`url` as `origin` reads it, and https besides: where readers are sent, and not where a service asks another,
    which may be a loopback address. `linked_from` is what sends them, as the subject of "link to it" in the refusal:
    "the roster's pages and mail". A service's configuration reads the `public_url` of each service it links to
    through this, as each `url` through `origin`."""
    # before `origin`, which refuses plain http to a host that is not a loopback address as if a loopback one would do
    if url[:5].lower() == "http:":
        raise ValueError(f"the url is not https: {linked_from} link to it")
    checked = origin(url)
    if not checked.startswith("https://"):
        raise ValueError(f"the url is not https: {linked_from} link to it")
    return checked


def _loopback(host: str) -> bool:
    """Whether `host`, as `_host` writes it, is a loopback address: an IP address, which no lookup can send
    elsewhere - not `localhost`, a name the resolver looks up, which can reach DNS."""
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _host(hostname: str, *, bracketed: bool) -> str:
    """An IP address, bracketed where it is IPv6, or a name made of DNS labels. Brackets hold an IPv6 address only, and
    a name is none that the resolver reads as an IPv4 address (`0x7f.1`): what a client connects to is what is kept."""
    if "%" not in hostname:
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            pass
        else:
            if isinstance(address, ipaddress.IPv6Address):
                return f"[{address.compressed}]"
            if not bracketed:
                return address.compressed
        labels = hostname.split(".")
        if (
            not bracketed
            and len(hostname) <= _NAME_LENGTH
            and all(_LABEL.fullmatch(label) for label in labels)
            and not labels[-1].isdigit()
            and not _an_ipv4_address(hostname)
        ):
            return hostname
    raise ValueError("the url names no host: an IP address, or a name of letters, digits, hyphens and dots")


def _an_ipv4_address(hostname: str) -> bool:
    """Whether the resolver reads `hostname` as an IPv4 address, in one of the forms `inet_aton` takes besides the
    dotted four: `0x7f000001`, `0x7f.0.0.0x1`."""
    try:
        socket.inet_aton(hostname)
    except OSError:
        return False
    return True


def _port(netloc: str) -> int | None:
    """The port after the host, None where there is no colon; a ValueError for a colon with no port from 1 to
    65535 after it."""
    after_host = netloc.rpartition("]")[2] if netloc.startswith("[") else netloc
    if ":" not in after_host:
        return None
    if after_host.count(":") > 1:
        raise ValueError("the url has more than one port")
    text = after_host.rpartition(":")[2]
    if not (text.isascii() and text.isdigit() and int(text) in _PORTS):
        raise ValueError("the url has no port from 1 to 65535 after its colon")
    return int(text)


def get() -> Settings:
    """The configuration of the app this process runs."""
    import asfquart

    return cast("Settings", asfquart.APP.extensions[EXTENSION])  # pyright: ignore [reportAttributeAccessIssue]
