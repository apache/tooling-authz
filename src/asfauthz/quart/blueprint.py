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

"""A blueprint that more than one service adds routes to, and that an app takes only the routes of the services
running in it from.

A service's routes go onto the blueprint when its modules are imported, once per process, and the blueprint
takes no route after its first registration. So an app cannot leave a service's routes out by not importing
them: another app in the same process, a test's, may have imported them already, or import them after. It
leaves them out as it registers the blueprint instead, by the module each view is defined in
(`Settings.runs_here`). The library's own routes - the catch-all of `api` - are every service's, and kept by every
app.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import quart
from flask.sansio.blueprints import BlueprintSetupState  # pyright: ignore[reportMissingTypeStubs]

from . import service_settings

if TYPE_CHECKING:
    from flask.sansio.app import App  # pyright: ignore[reportMissingTypeStubs]


class SharedBlueprint(quart.Blueprint):
    """A blueprint whose routes an app takes only where the module of the view runs in it."""

    def make_setup_state(self, app: App, options: dict[str, Any], first_registration: bool = False) -> _SetupState:
        return _SetupState(self, app, options, first_registration)


class _SetupState(BlueprintSetupState):
    def add_url_rule(self, rule: str, endpoint: str | None = None, view_func: Any = None, **options: Any) -> None:
        # an app made without settings is told of nothing that runs elsewhere, and keeps every route
        app_config: service_settings.Settings | None = self.app.extensions.get(service_settings.EXTENSION)
        if (
            view_func is None
            or app_config is None
            or view_func.__module__.startswith(f"{__package__}.")
            or app_config.runs_here(view_func.__module__)
        ):
            super().add_url_rule(rule, endpoint, view_func, **options)
