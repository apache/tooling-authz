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

from typing import TYPE_CHECKING, Final, Literal, Protocol, cast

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

    def service_url(self, section: Service | Literal["agenda"]) -> str | None:
        """Where the service of configuration section `section` answers, or None to ask it in this process."""
        ...

    @property
    def state_dir_path(self) -> pathlib.Path:
        """Where this process keeps its state: its service keys among it."""
        ...

    @property
    def public_url(self) -> str:
        """The url this app is reached at, or empty where it is only asked at the host it was asked for."""
        ...


def get() -> Settings:
    """The configuration of the app this process runs."""
    import asfquart

    return cast("Settings", asfquart.APP.extensions[EXTENSION])  # pyright: ignore [reportAttributeAccessIssue]
