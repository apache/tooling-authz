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

"""The session cookie, and the one thing that must not end a session: a clock that steps back.

A session cookie carries the wall-clock second it was signed at, and the default reading of it
refuses a signature from the future as readily as one that is too old - Quart asks its signer
for an age check by handing it `PERMANENT_SESSION_LIFETIME`, and the signer treats a negative
age as an expiry. Quart then treats every refusal alike: the request is handed an empty
session, and every route behind a login check answers "You need to be logged in".

Nothing is wrong with such a cookie. It was signed with this key, it is not old, and the only
thing that changed is that this machine's clock moved backwards over a second boundary. The age
is compared in whole seconds, so twenty milliseconds is enough to refuse a session as long as
it crosses one, which is what the Board Agenda Tool's `tests/test_session_cookie.py` arranges.

What a step refuses is not every live session but every session signed inside the interval it
rewound, and only until real time catches back up: a step of a second takes out whoever signed
in during that second. That is a handful of people at once, or - in a suite running six
processes that each log in and then act - a handful of unrelated tests in one run, all fine on
the next try (apache/tooling-agenda#612).

So the age is measured here instead, against the same lifetime, and in the one direction that
means something. Older than the lifetime is refused, as before. Signed ahead of now is honoured
rather than ending the session, because only this key can sign a cookie and a clock that
disagrees with the one that signed it is this machine's problem, not the cookie's. Ahead of now
by more than the lifetime is refused too: a clock that was wildly fast when it signed would
otherwise mint a session that outlives every expiry there is, which is worse than asking
somebody to log in again.
"""

import datetime
import logging
import time
from typing import Final

import quart
import quart.sessions
import quart.wrappers

_LOGGER: Final[logging.Logger] = logging.getLogger(__name__)

_SKEW_LOG_INTERVAL_SECONDS: Final[float] = 60.0


class BackwardsClockTolerantSessionInterface(quart.sessions.SecureCookieSessionInterface):
    """Quart's cookie session, with the age of the signature judged here."""

    def __init__(self) -> None:
        super().__init__()
        self._skew_last_said: float | None = None

    def _say_the_clock_stepped_back(self, skew: datetime.timedelta) -> None:
        """Say so, at most once a minute.

        Every request carrying a cookie signed inside the rewound interval comes through here,
        for as long as real time takes to catch up - so one line per request is a flood at
        exactly the moment somebody would be reading the log. The first line is the one that
        says anything; the rest repeat it.

        Timed on `time.monotonic`, which is the one clock a step in the wall clock does not
        move, and so the only one that can measure an interval across the thing being reported.
        """
        said_at = time.monotonic()
        if self._skew_last_said is not None and said_at - self._skew_last_said < _SKEW_LOG_INTERVAL_SECONDS:
            return

        self._skew_last_said = said_at
        _LOGGER.warning(
            "a session cookie was signed %.3fs ahead of this machine's clock, which has stepped "
            "backwards: honouring it rather than ending the session",
            skew.total_seconds(),
        )

    async def open_session(
        self, app: quart.Quart, request: quart.wrappers.BaseRequestWebsocket
    ) -> quart.sessions.SecureCookieSession | None:
        serializer = self.get_signing_serializer(app)
        if serializer is None:
            return None

        cookie = request.cookies.get(self.get_cookie_name(app))
        if cookie is None:
            return self.session_class()

        try:
            # No max_age: asking for one is what makes a signature from the future an expiry.
            payload, signed_at = serializer.loads(cookie, return_timestamp=True)
        except quart.sessions.BadSignature:  # pyright: ignore [reportPrivateImportUsage]
            # The same exception Quart's own reading catches, reached through Quart's module
            # rather than through itsdangerous, which this project does not declare - Quart
            # imports it without re-exporting it, hence the ignore. Narrow on purpose: a signer
            # that stopped answering with a (payload, timestamp) pair should raise where
            # somebody sees it, not log every user out quietly.
            return self.session_class()

        now = datetime.datetime.now(datetime.UTC)
        lifetime = app.permanent_session_lifetime
        if signed_at < now - lifetime:
            return self.session_class()
        if signed_at > now + lifetime:
            return self.session_class()

        if signed_at > now:
            self._say_the_clock_stepped_back(signed_at - now)

        return self.session_class(payload)
