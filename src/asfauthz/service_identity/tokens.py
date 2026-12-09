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

"""A JWT for each call (`sign`), and the check of one (`Verifier`), as RFC 8725 has it: one algorithm, fixed in
advance; `iss`, `aud`, `exp` and `iat` required and checked; the key named by `kid` belonging to the service
named by `iss`; and each `jti` taken once.

A JWT is a bearer token: who holds one that was made can present it. So each is good at one service (`aud`),
for `LIFETIME`, and once - the checker remembers each `jti` until it expires. The caller signs a new one for each
call, so that costs it nothing.
"""

from __future__ import annotations

import asyncio
import datetime
import time
import uuid
from typing import TYPE_CHECKING, Any, Final, cast

import jwt

from .keys import identity_of
from .names import ALGORITHM, IDENTITIES, check

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from .keys import KeyRing

LIFETIME: Final = datetime.timedelta(minutes=5)
LEEWAY: Final = datetime.timedelta(seconds=60)
"""How far apart two services' clocks may be."""

REFRESH_AFTER: Final = 30.0
"""Seconds before an unknown key id makes a checker read a caller's keys again: a JWT naming a key that does not
exist cannot make it read them on every request."""

RETRY_AFTER: Final = 5.0
"""Seconds before a checker tries again where it could not read a caller's keys: sooner than `REFRESH_AFTER`, since
nothing was read, and not at once, so that a caller that does not answer is not asked on every request."""

KEYS_KEPT_FOR: Final = 3600.0
"""Seconds a checker trusts the keys it read before it reads them again, though every key id it meets is among
them: a key the caller deleted - after its day, or by hand after a leak - is trusted no longer than this."""

JWKS_PATH: Final = "/.well-known/jwks.json"
"""Where under its origin a service publishes its JWK Set."""

_CLAIMS: Final = ["iss", "sub", "aud", "iat", "exp", "jti"]


class CallerNotProvenError(Exception):
    """A request that does not prove it comes from a service. The reason is for the log, and holds nothing of the
    token, which is a credential until it expires."""


def sign(ring: KeyRing, audience: str, now: datetime.datetime | None = None) -> str:
    """A JWT naming `ring`'s service as the caller and `audience` as the service it calls, good once, for
    `LIFETIME`."""
    check(audience)
    now = now or datetime.datetime.now(datetime.UTC)
    key = ring.signing(now)
    claims = {
        "iss": ring.identity,
        "sub": ring.identity,
        "aud": audience,
        "iat": int(now.timestamp()),
        "exp": int((now + LIFETIME).timestamp()),
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(claims, key.private, algorithm=ALGORITHM, headers={"kid": key.kid})


type Published = Callable[[str], Awaitable[object] | None]
"""The JWK Set a service publishes, read: what `Verifier` reads a caller's keys with. None where this process
does not know the service as a caller; an awaitable that raises where its keys cannot be read."""


class Verifier:
    """Checks the JWTs sent to the services this process runs, against the keys `published` reads."""

    def __init__(
        self,
        published: Published,
        clock: Callable[[], float] = time.monotonic,
        wall: Callable[[], datetime.datetime] = lambda: datetime.datetime.now(datetime.UTC),
    ) -> None:
        self._published = published
        self._clock = clock
        self._wall = wall
        self._keys: dict[str, dict[str, jwt.PyJWK]] = {}
        """Each caller's public keys, by key id."""
        self._read_after: dict[str, float] = {}
        """When each caller's keys may be read next (`REFRESH_AFTER`, `RETRY_AFTER`)."""
        self._read_until: dict[str, float] = {}
        """When the keys read of each caller grow too old to trust (`KEYS_KEPT_FOR`)."""
        self._reading: dict[str, asyncio.Future[dict[str, jwt.PyJWK]]] = {}
        """Each caller's keys being read now, which a check that arrives meanwhile waits for."""
        self._taken: dict[str, int] = {}
        """Each jti taken, with when it expires, in the order taken."""

    async def verify(self, token: str, audience: str, now: datetime.datetime | None = None) -> str:
        """The service that signed `token` for `audience`; `CallerNotProvenError` where it does not prove one did."""
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as error:
            raise CallerNotProvenError("not a JWT") from error
        kid = header.get("kid")
        if header.get("alg") != ALGORITHM or not isinstance(kid, str):
            raise CallerNotProvenError("not signed as a service signs")
        caller = identity_of(kid)
        if caller not in IDENTITIES:
            raise CallerNotProvenError("signed with a key of no service")
        public = await self._key(caller, kid)
        # read after the keys, which may take as long as a reading's timeout: a JWT that expired meanwhile is refused
        now = now or self._wall()
        try:
            claims = jwt.decode(
                token,
                public.key,
                algorithms=[ALGORITHM],
                audience=audience,
                issuer=caller,
                # the times are checked below, against `now`: PyJWT would read the wall clock
                options={"require": _CLAIMS, "verify_exp": False, "verify_iat": False, "strict_aud": True},
            )
        except jwt.PyJWTError as error:
            raise CallerNotProvenError(f"refused: {type(error).__name__}") from error
        issued, expires, stamp, leeway = claims["iat"], claims["exp"], now.timestamp(), LEEWAY.total_seconds()
        if type(issued) is not int or type(expires) is not int:
            raise CallerNotProvenError("its times are not numbers of seconds")
        if expires + leeway < stamp:
            raise CallerNotProvenError("expired")
        if expires - issued > LIFETIME.total_seconds():
            raise CallerNotProvenError("good for longer than a call")
        if claims["sub"] != caller or issued > stamp + leeway:
            raise CallerNotProvenError("not a JWT the caller signed for itself, now")
        self._take(str(claims["jti"]), expires, stamp)
        return caller

    async def _key(self, caller: str, kid: str) -> jwt.PyJWK:
        fresh = self._clock() < self._read_until.get(caller, float("-inf"))
        known = self._keys.get(caller, {}) if fresh else {}
        if kid not in known:
            reading = self._reading.get(caller)
            if reading is None and self._clock() >= self._read_after.get(caller, float("-inf")):
                reading = self._reading[caller] = asyncio.ensure_future(self._read(caller))
                reading.add_done_callback(lambda _: self._reading.pop(caller, None))
            if reading is not None:
                # shielded: a check that is cancelled does not cancel the reading the others wait for
                known = await asyncio.shield(reading)
            elif not fresh and caller in self._read_after:
                # waiting out `RETRY_AFTER`: nothing is trusted of a caller whose keys could not be read again
                raise CallerNotProvenError("its service's keys could not be read")
        if kid not in known:
            raise CallerNotProvenError("signed with a key its service does not publish")
        return known[kid]

    async def _read(self, caller: str) -> dict[str, jwt.PyJWK]:
        reading = self._published(caller)
        if reading is None:
            raise CallerNotProvenError("from a service this one does not know as a caller")
        try:
            published = await reading
        except Exception as error:
            self._read_after[caller] = self._clock() + RETRY_AFTER
            raise CallerNotProvenError("its service's keys could not be read") from error
        read = self._clock()
        self._read_after[caller], self._read_until[caller] = read + REFRESH_AFTER, read + KEYS_KEPT_FOR
        # what a service publishes is JSON from elsewhere: each level is checked before it is read
        listed: object = cast("dict[str, object]", published).get("keys") if isinstance(published, dict) else None
        keys: dict[str, jwt.PyJWK] = {}
        for entry in cast("list[object]", listed) if isinstance(listed, list) else []:
            if not isinstance(entry, dict):
                continue
            fields = cast("dict[str, object]", entry)
            if fields.get("crv") != "Ed25519" or not isinstance(kid := fields.get("kid"), str):
                continue
            try:
                keys[kid] = jwt.PyJWK(fields, algorithm=ALGORITHM)
            except jwt.PyJWTError:
                continue
        self._keys[caller] = keys
        return keys

    def _take(self, jti: str, expires: int, stamp: float) -> None:
        # taken in about the order they expire, so the expired are at the front
        while self._taken and next(iter(self._taken.values())) + LEEWAY.total_seconds() < stamp:
            del self._taken[next(iter(self._taken))]
        if jti in self._taken:
            raise CallerNotProvenError("a JWT that was used already")
        self._taken[jti] = expires


def jwks(*rings: KeyRing) -> dict[str, Any]:
    """The JWK Set (RFC 7517) of `rings`: what `JWKS_PATH` answers."""
    return {"keys": [entry for ring in rings for entry in ring.published()]}
