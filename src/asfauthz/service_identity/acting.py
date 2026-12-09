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

"""Which service the code running now acts as, so that a call it makes is signed as that service.

Several services run in one process until each moves out, and one client - the roster's, say - is asked by
BAT core and by the directory alike. The client cannot tell them apart; the code that runs can. A job is the
service whose job it is, marked `acting_as`; what is not marked is for the application to decide (`marked`),
which for a request is the service whose route it is (`asfauthz.quart.service_callers`).
"""

from __future__ import annotations

import functools
from contextvars import ContextVar
from typing import TYPE_CHECKING, Final

from .names import check

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

_ACTING: Final[ContextVar[str | None]] = ContextVar("service_identity_acting", default=None)


def marked() -> str | None:
    """The service the running job is marked as (`acting_as`), or None outside one."""
    return _ACTING.get()


def acting_as[**P, R](identity: str) -> Callable[[Callable[P, Awaitable[R]]], Callable[P, Awaitable[R]]]:
    """Run a coroutine function as `identity`: each call it makes to another service is signed as that one.
    The setting is the task's own, so what runs beside it acts as itself. The wrapper names the service as
    its `acting_as`, so that a test can list the jobs and whom each acts as."""
    check(identity)

    def decorate(func: Callable[P, Awaitable[R]]) -> Callable[P, Awaitable[R]]:
        @functools.wraps(func)
        async def acting(*args: P.args, **kwargs: P.kwargs) -> R:
            token = _ACTING.set(identity)
            try:
                return await func(*args, **kwargs)
            finally:
                _ACTING.reset(token)

        acting.acting_as = identity  # pyright: ignore [reportAttributeAccessIssue]
        return acting

    return decorate
