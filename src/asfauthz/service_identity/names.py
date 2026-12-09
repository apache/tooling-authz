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

"""The services, by the name each signs as and is called by."""

from typing import Final

AGENDA: Final = "svc:agenda"
"""BAT core: the agendas, the minutes, everything not one of the services below."""
ROSTER: Final = "svc:roster"
DIRECTORY: Final = "svc:directory"
SECRETARY_RECORDS: Final = "svc:secretary-records"

IDENTITIES: Final = frozenset({AGENDA, ROSTER, DIRECTORY, SECRETARY_RECORDS})

ALGORITHM: Final = "EdDSA"
"""The one algorithm a service signs with, and the one a checker accepts (RFC 8725)."""


def check(identity: str) -> str:
    """`identity`, where it is a service; a ValueError where it is not."""
    if identity not in IDENTITIES:
        raise ValueError(f"{identity!r} is no service")
    return identity
