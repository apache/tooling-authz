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

"""The Quart integration every service stands on: who is signed in, the gate in front of a route that wants a role
or a service, the `API` blueprint and its answers to an error, the keys a service publishes, the client one service
asks another with, and what each service puts around its app: `bearer_token`, `oauth_endpoint`, `session_cookie` and
`security_headers`.

It needs Quart, asfquart and aiohttp, which the extra `quart` installs. What it needs to know of a service - its
settings (`service_settings`) and whose roles to ask (`access.serve_roles`) - the service hands it at startup;
none of it is imported.

Import a module by its own name: this `__init__` binds none of them.
"""
