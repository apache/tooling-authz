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

"""How one service proves to another who it is (apache/tooling-migration#14, decisions.md D-2).

Each service has a key pair of its own (`KeyRing`), made at its first start and rotated by itself, and
publishes the public half as a JWK Set (RFC 7517). For each call it signs a JWT (RFC 7519) naming itself and
the service it calls, good for five minutes (`sign`). The service that is called checks it against the keys
of the caller, read from where its configuration says the caller is (`Verifier`), and accepts each one once.
Nothing is minted for another service, so nothing has to be handed to it, and nothing renews by hand.

It imports PyJWT, `cryptography` and the standard library, which the extra `tokens` installs. A service wires it
into its web layer - the Board Agenda Tool in `app/web/service_callers.py` - and hands the `Verifier` the way to
read another service's keys.
"""

from .acting import acting_as, marked
from .keys import KeyRing
from .names import AGENDA, DIRECTORY, ROSTER, SECRETARY_RECORDS
from .tokens import CallerNotProvenError, Verifier, sign

__all__ = [
    "AGENDA",
    "DIRECTORY",
    "ROSTER",
    "SECRETARY_RECORDS",
    "CallerNotProvenError",
    "KeyRing",
    "Verifier",
    "acting_as",
    "marked",
    "sign",
]
