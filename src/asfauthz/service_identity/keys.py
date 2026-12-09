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

"""A service's own key pairs: made when there is none, rotated when the newest is old, and published.

Each key is an Ed25519 private key in PKCS#8 PEM, one file to a key, named for when it was made, in a directory
of the service's own that nobody else may read (`0700`, each file `0600`). The newest signs. One that a newer
key replaced is still published for `KEPT`, so that a JWT it signed while it was the newest can still be
checked; after that it is deleted. A key's id names the service and the key's thumbprint (RFC 7638), so that
a checker can tell whose key it is from the id alone.
"""

from __future__ import annotations

import dataclasses
import datetime
import hashlib
import itertools
import json
import logging
import os
from typing import TYPE_CHECKING, Final

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from jwt.algorithms import OKPAlgorithm
from jwt.utils import base64url_encode

from .names import ALGORITHM, check

if TYPE_CHECKING:
    import pathlib

ROTATE_AFTER: Final = datetime.timedelta(days=30)
"""How old the newest key may grow before a new one replaces it."""

KEPT: Final = datetime.timedelta(days=1)
"""How long a replaced key is still published: far beyond the life of anything it signed."""

ANNOUNCED: Final = datetime.timedelta(minutes=2)
"""How long a new key is published before it signs: longer than a checker waits before it reads a caller's keys
again for a key it does not know (`tokens.REFRESH_AFTER`), so that none refuses the first JWT it signs."""

_LOGGER: Final = logging.getLogger(__name__)

_STAMP: Final = "%Y%m%dT%H%M%SZ"


def public_jwk(public: Ed25519PublicKey) -> dict[str, str]:
    """The public key as a JWK (RFC 8037): `kty`, `crv` and `x`, and nothing private."""
    return OKPAlgorithm.to_jwk(public, as_dict=True)


def thumbprint(public: Ed25519PublicKey) -> str:
    """RFC 7638: the SHA-256 of the JWK's required members, in order, with no whitespace."""
    canonical = json.dumps(public_jwk(public), sort_keys=True, separators=(",", ":"))
    return base64url_encode(hashlib.sha256(canonical.encode("ascii")).digest()).decode("ascii")


def identity_of(kid: str) -> str:
    """The service a key id names: what comes before its last `/`."""
    return kid.rpartition("/")[0]


@dataclasses.dataclass(frozen=True)
class Key:
    kid: str
    private: Ed25519PrivateKey
    made: datetime.datetime
    path: pathlib.Path


class KeyRing:
    """The keys of one service, in `directory` - which `KeyRing` makes, and keeps private. A key is read from its
    file once, and the directory listed again for each use, so that a key made or deleted by another ring on the
    same directory is seen."""

    def __init__(self, directory: pathlib.Path, identity: str) -> None:
        self.identity = check(identity)
        self._directory = directory
        self._read: dict[pathlib.Path, Key] = {}

    def signing(self, now: datetime.datetime | None = None) -> Key:
        """The key to sign with: the newest, made first where there is none or the newest has grown old - but the
        one before it while the newest is published for less than `ANNOUNCED`, as it is just after it is made.
        The first key there is signs at once. Keys replaced longer ago than `KEPT` are deleted on the way."""
        now = now or datetime.datetime.now(datetime.UTC)
        keys = self._keys()
        if not keys or now - keys[-1].made >= ROTATE_AFTER:
            keys.append(self._make(now))
        for key, newer in itertools.pairwise(keys):
            if now - newer.made >= KEPT:
                key.path.unlink(missing_ok=True)
        return keys[-2] if len(keys) > 1 and now - keys[-1].made < ANNOUNCED else keys[-1]

    def published(self, now: datetime.datetime | None = None) -> list[dict[str, str]]:
        """The JWKs to publish: the newest key, and each it replaced less than `KEPT` ago."""
        now = now or datetime.datetime.now(datetime.UTC)
        keys = self._keys()
        listed = [key for key, newer in itertools.pairwise(keys) if now - newer.made < KEPT] + keys[-1:]
        return [
            public_jwk(key.private.public_key()) | {"kid": key.kid, "alg": ALGORITHM, "use": "sig"} for key in listed
        ]

    def _keys(self) -> list[Key]:
        paths = sorted(self._directory.glob("*.pem")) if self._directory.is_dir() else []
        read = {path: self._read.get(path) or self._key(path) for path in paths}
        self._read = {path: key for path, key in read.items() if key is not None}
        return list(self._read.values())

    def _key(self, path: pathlib.Path) -> Key | None:
        """The key in `path`, or None - logged - where it holds none it can read, or is not named as the ring names
        a key."""
        try:
            made = datetime.datetime.strptime(path.stem, _STAMP).replace(tzinfo=datetime.UTC)
            private = serialization.load_pem_private_key(path.read_bytes(), password=None)
        except (ValueError, TypeError, OSError) as error:
            # TypeError: a key behind a password, which the ring is not given (`load_pem_private_key`)
            _LOGGER.warning("service keys: passing over %s, which is no key of the ring: %s", path, error)
            return None
        if not isinstance(private, Ed25519PrivateKey):
            _LOGGER.warning("service keys: passing over %s, which holds no Ed25519 key", path)
            return None
        return Key(f"{self.identity}/{thumbprint(private.public_key())}", private, made, path)

    def _make(self, now: datetime.datetime) -> Key:
        self._directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._directory.chmod(0o700)
        private = Ed25519PrivateKey.generate()
        pem = private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        path = self._directory / f"{now.strftime(_STAMP)}.pem"
        # written whole under a name no ring reads, then linked to its own, which fails rather than replace a key;
        # created readable by the owner alone, rather than chmod-ed after: no moment where others could read it
        writing = path.with_suffix(f".{os.getpid()}.writing")
        descriptor = os.open(writing, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as file:
                file.write(pem)
                file.flush()
                os.fsync(file.fileno())
            os.link(writing, path)
        except FileExistsError:
            # another ring on this directory made a key this second: sign with that one
            if (made := self._key(path)) is None:
                raise
            self._read[path] = made
            return made
        finally:
            writing.unlink(missing_ok=True)
        key = Key(f"{self.identity}/{thumbprint(private.public_key())}", private, now, path)
        self._read[path] = key
        return key
