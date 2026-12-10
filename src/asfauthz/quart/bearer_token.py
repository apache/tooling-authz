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

"""A Bearer token is not a login here, and its value is never written anywhere.

`asfquart.session.read` hands a request's Bearer token to `app.token_handler`, and takes a dict back
as the session, or nothing for none. With no handler it logs a warning instead, on every request that
carries one (asfquart 0.2, `session.py`). The services issue no tokens - one service calls another with a
JWT, which `service_callers` reads before a session is - so the handler here refuses them all, and says nothing
of what it was given.
"""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from asfquart.base import QuartApp


async def _refuse(_token: str) -> None:
    return None


def install(quart_app: QuartApp) -> None:
    # asfquart sets it to None in __init__, which is all pyright knows of its type
    quart_app.token_handler = _refuse  # pyright: ignore [reportAttributeAccessIssue]
