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

"""What a service's url may be (`asfauthz.quart.service_settings.origin`): an origin only, and plain http only to a
loopback address. Each service's configuration reads the url of each other service through it."""

from __future__ import annotations

import pytest

from asfauthz.quart.service_settings import https_origin, origin


@pytest.mark.parametrize(
    ("url", "kept"),
    [
        ("http://127.0.0.1:8081", "http://127.0.0.1:8081"),
        ("http://127.0.0.1:8081/", "http://127.0.0.1:8081"),
        ("HTTP://127.0.0.1:8081", "http://127.0.0.1:8081"),
        ("http://127.0.0.1:08081", "http://127.0.0.1:8081"),
        ("https://roster.internal", "https://roster.internal"),
        ("https://Roster.Internal:443", "https://roster.internal:443"),
        ("http://[::1]:8081", "http://[::1]:8081"),
        ("http://[0:0::1]:8081", "http://[::1]:8081"),
        ("http://127.0.0.2:8081", "http://127.0.0.2:8081"),
        ("https://10.0.0.5", "https://10.0.0.5"),
    ],
)
def test_a_url_is_kept_as_its_origin(url: str, kept: str) -> None:
    assert origin(url) == kept


@pytest.mark.parametrize(
    "url",
    [
        "127.0.0.1:8081",
        "ftp://127.0.0.1",
        "http://",
        "http://:8081",
        "http://bat:secret@127.0.0.1:8081",
        "http://bat@127.0.0.1:8081",
        "http://@127.0.0.1",
        "http://127.0.0.1:8081/api/roster",
        "http://127.0.0.1:8081?after=3",
        "http://127.0.0.1:8081#people",
        "http://127.0.0.1:",
        "http://127.0.0.1:0",
        "http://127.0.0.1:65536",
        "http://127.0.0.1:port",
        "https://host:١٢",
        " http://127.0.0.1:8081",
        "http://127.0.0.1 :8081",
        "http://exa mple.com",
        "https://ho%73t",
        "https://bücher.example",
        "https://[fe80::1%25eth0]:8081",
        "http://[::1",
        "https://127.0.0.1;x=y",
        "https://roster.internal.",
        "https://-roster.internal",
        "https://127.0.0.256",
        # urlsplit drops a tab or a newline wherever it is, so only the whitespace check sees one
        "http://127.0.0.1\t:8081",
        "https://exa\nmple.com",
        # a second port, which would otherwise win over the first
        "http://127.0.0.1:8081:9090",
        "https://roster.internal:443:8443",
        "http://[::1]:80:90",
        # brackets hold an IPv6 address, not a name
        "https://[v1.roster.internal]",
        # IPv4 addresses that the resolver reads, but that are not written as one
        "https://0x7f.0.0.0x1",
        "https://0x7f000001",
        # the Kelvin sign, which lowercases to an ASCII k
        "https://\u212aey.example",
        # longer than a DNS name may be
        "https://" + ".".join(["a" * 63] * 5),
    ],
)
def test_a_url_that_is_not_an_origin_is_refused(url: str) -> None:
    """Refused for what it is, not as plain http: each of these is refused over https too. `urlsplit` refuses an
    unclosed bracket itself, as an "Invalid IPv6 URL"."""
    with pytest.raises(ValueError, match=r"url|URL|whitespace|credential|scheme|host|port") as refused:
        origin(url)
    assert "plain http" not in str(refused.value)


@pytest.mark.parametrize(
    "url",
    [
        "https://bat:secret@roster.internal",
        "https://bat:secret@roster.internal x",
        "https://bat:secret\u00e9@roster.internal",
        "ftp://bat:secret@roster.internal",
        "https://bat:secret@",
        "https://roster.internal/?token=secret",
        "https://roster.internal#secret",
        "https://roster.internal/?token=secret x",
        "https://roster.internal:secret",
        "https://bat:secret%40roster.internal",
        "https://bat%3Asecret%40roster.internal",
        "https://bat:secret\uff20roster.internal",
        "http://roster.internal:8081/secret",
    ],
)
def test_a_refusal_repeats_nothing_of_the_url(url: str) -> None:
    """A refusal is the configuration's error, which a service may log at startup, and a url can carry a secret
    anywhere: a password, a token in its query, text where its port goes (#15)."""
    with pytest.raises(ValueError) as refused:
        origin(url)
    assert "secret" not in str(refused.value)


def test_a_credential_is_refused_as_one() -> None:
    with pytest.raises(ValueError, match="credential"):
        origin("ftp://bat:secret@roster.internal x")


@pytest.mark.parametrize(
    "url",
    [
        "http://roster.internal",
        "http://roster.apache.org:8081",
        "http://10.0.0.5:8081",
        "http://[2001:db8::1]",
        "http://localhost:8081",
    ],
)
def test_plain_http_is_refused_but_on_this_host(url: str) -> None:
    """A service's keys are read at its url, and only TLS proves that what answers there is that service: over
    plain HTTP, whoever answers for the name - by spoofed DNS, say - could publish keys of their own. Plain HTTP
    is for a loopback address alone, which no name is resolved to: a service run on this host, in tests and
    development. Not `localhost`, a name the resolver looks up, which can reach DNS."""
    with pytest.raises(ValueError, match="plain http"):
        origin(url)


@pytest.mark.parametrize(
    ("url", "kept"),
    [
        ("https://Roster.Apache.org/", "https://roster.apache.org"),
        ("https://roster.apache.org:8443", "https://roster.apache.org:8443"),
        ("https://[2001:db8::1]", "https://[2001:db8::1]"),
    ],
)
def test_a_url_readers_are_sent_to_is_kept_as_its_https_origin(url: str, kept: str) -> None:
    assert https_origin(url, "the roster's pages") == kept


@pytest.mark.parametrize("url", ["http://127.0.0.1:8081", "http://[::1]"])
def test_a_url_readers_are_sent_to_is_refused_over_plain_http_even_on_this_host(url: str) -> None:
    """`origin` takes plain http to a loopback address, where a service asks another; a reader's browser is sent to
    a public url, and over http a link could be read and changed on its way."""
    assert origin(url)
    with pytest.raises(ValueError, match="not https: the roster's pages link to it"):
        https_origin(url, "the roster's pages")


@pytest.mark.parametrize("url", ["http://roster.apache.org", "HTTP://roster.apache.org:8081"])
def test_a_url_readers_are_sent_to_over_plain_http_is_refused_for_what_links_to_it(url: str) -> None:
    """Not as `origin` refuses it, which says that the host is not a loopback address, as if one would do."""
    with pytest.raises(ValueError, match="not https: the roster's pages link to it"):
        https_origin(url, "the roster's pages")


def test_a_url_readers_are_sent_to_is_refused_as_origin_refuses_it() -> None:
    with pytest.raises(ValueError, match="credential"):
        https_origin("https://bat:secret@roster.apache.org", "the roster's pages")
