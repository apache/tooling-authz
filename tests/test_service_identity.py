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

"""The service identity library (`asfauthz.service_identity`): a service's keys, the JWT it signs for a call, and the
check of one - above all, every way a JWT that does not prove its caller is refused."""

from __future__ import annotations

import asyncio
import datetime
import json
import pathlib
import stat
from typing import TYPE_CHECKING

import jwt
import jwt.utils
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jwt.algorithms import OKPAlgorithm

from asfauthz import service_identity as identity
from asfauthz.service_identity import keys as key_module
from asfauthz.service_identity import tokens

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

NOW = datetime.datetime(2026, 11, 27, 12, tzinfo=datetime.UTC)
ROSTER_AT = "https://roster.example"


def _ring(tmp_path: pathlib.Path, name: str = identity.ROSTER) -> identity.KeyRing:
    return identity.KeyRing(tmp_path / name.replace(":", "-"), name)


class _Published:
    """The JWK Sets of the rings each origin publishes, read as a checker reads them, counted."""

    def __init__(self, at: dict[str, list[identity.KeyRing]]) -> None:
        self.at = at
        self.reads = 0

    async def __call__(self, origin: str) -> object:
        self.reads += 1
        return tokens.jwks(*self.at[origin])


class _Clock:
    def __init__(self) -> None:
        self.at = 0.0

    def __call__(self) -> float:
        return self.at


def _verifier(
    published: Callable[[str], Awaitable[object]], where: dict[str, str], clock: _Clock | None = None
) -> identity.Verifier:
    """A checker that knows each service in `where` at its origin, and reads its keys there with `published`."""
    return identity.Verifier(lambda caller: published(where[caller]) if caller in where else None, clock or _Clock())


def _claims(**changed: object) -> dict[str, object]:
    """The claims the roster signs for the directory, as `sign` makes them, but for what is `changed`."""
    return {
        "iss": identity.ROSTER,
        "sub": identity.ROSTER,
        "aud": identity.DIRECTORY,
        "iat": int(NOW.timestamp()),
        "exp": int((NOW + tokens.LIFETIME).timestamp()),
        "jti": "x",
    } | changed


def _signed(claims: dict[str, object], key: key_module.Key) -> str:
    return jwt.encode(claims, key.private, algorithm="EdDSA", headers={"kid": key.kid})


@pytest.fixture
def roster(tmp_path: pathlib.Path) -> identity.KeyRing:
    return _ring(tmp_path)


@pytest.fixture
def published(roster: identity.KeyRing) -> _Published:
    return _Published({ROSTER_AT: [roster]})


@pytest.fixture
def directory_checks(published: _Published) -> identity.Verifier:
    """The directory, which knows the roster as a caller at `ROSTER_AT`."""
    return _verifier(published, {identity.ROSTER: ROSTER_AT})


# --- what is accepted -------------------------------------------------------------------------


async def test_a_jwt_the_caller_signed_names_the_caller(roster, directory_checks) -> None:
    token = identity.sign(roster, identity.DIRECTORY, NOW)

    assert await directory_checks.verify(token, identity.DIRECTORY, NOW) == identity.ROSTER


async def test_each_call_gets_a_jwt_of_its_own(roster) -> None:
    assert identity.sign(roster, identity.DIRECTORY, NOW) != identity.sign(roster, identity.DIRECTORY, NOW)


# --- what is refused ---------------------------------------------------------------------------


async def test_a_jwt_for_another_service_is_refused(roster, directory_checks) -> None:
    token = identity.sign(roster, identity.AGENDA, NOW)

    with pytest.raises(identity.CallerNotProvenError):
        await directory_checks.verify(token, identity.DIRECTORY, NOW)


async def test_a_jwt_used_once_is_refused_the_second_time(roster, directory_checks) -> None:
    token = identity.sign(roster, identity.DIRECTORY, NOW)
    await directory_checks.verify(token, identity.DIRECTORY, NOW)

    with pytest.raises(identity.CallerNotProvenError, match="used already"):
        await directory_checks.verify(token, identity.DIRECTORY, NOW)


async def test_an_expired_jwt_is_refused_and_one_within_the_leeway_is_not(roster, directory_checks) -> None:
    late = NOW + tokens.LIFETIME + tokens.LEEWAY + datetime.timedelta(seconds=1)
    within = NOW + tokens.LIFETIME + tokens.LEEWAY - datetime.timedelta(seconds=1)

    with pytest.raises(identity.CallerNotProvenError):
        await directory_checks.verify(identity.sign(roster, identity.DIRECTORY, NOW), identity.DIRECTORY, late)
    assert await directory_checks.verify(identity.sign(roster, identity.DIRECTORY, NOW), identity.DIRECTORY, within)


async def test_a_jwt_signed_with_a_key_the_service_does_not_publish_is_refused(
    tmp_path, roster, directory_checks
) -> None:
    """Another key pair calling itself the roster: right claims, right key id shape, wrong key."""
    impostor = identity.KeyRing(tmp_path / "impostor", identity.ROSTER)
    roster.signing(NOW)

    with pytest.raises(identity.CallerNotProvenError, match="does not publish"):
        await directory_checks.verify(identity.sign(impostor, identity.DIRECTORY, NOW), identity.DIRECTORY, NOW)


async def test_a_service_cannot_sign_as_another_whose_keys_it_publishes_beside_its_own(tmp_path) -> None:
    """Two services in one process publish their keys at one origin. The directory's key, under a JWT that says
    it is the roster, is refused: a key belongs to the service its id names."""
    roster, directory = _ring(tmp_path), _ring(tmp_path, identity.DIRECTORY)
    where = {identity.ROSTER: ROSTER_AT, identity.DIRECTORY: ROSTER_AT}
    checks = _verifier(_Published({ROSTER_AT: [roster, directory]}), where)
    key = directory.signing(NOW)
    forged = _signed(_claims(aud=identity.AGENDA), key)

    with pytest.raises(identity.CallerNotProvenError, match="InvalidIssuer"):
        await checks.verify(forged, identity.AGENDA, NOW)


async def test_a_caller_this_service_does_not_know_is_refused(tmp_path, published) -> None:
    checks = _verifier(published, {})

    with pytest.raises(identity.CallerNotProvenError, match="does not know"):
        await checks.verify(identity.sign(_ring(tmp_path), identity.DIRECTORY, NOW), identity.DIRECTORY, NOW)


@pytest.mark.parametrize("alg", ["none", "HS256"])
async def test_a_jwt_under_another_algorithm_is_refused(roster, directory_checks, alg) -> None:
    """RFC 8725: the algorithm is fixed in advance, not read from the token."""
    kid = roster.signing(NOW).kid
    token = jwt.encode(_claims(), None if alg == "none" else "a-secret-of-thirty-two-bytes-or-more", algorithm=alg,
                       headers={"kid": kid})  # fmt: skip

    with pytest.raises(identity.CallerNotProvenError):
        await directory_checks.verify(token, identity.DIRECTORY, NOW)


@pytest.mark.parametrize("missing", ["iss", "sub", "aud", "iat", "exp", "jti"])
async def test_a_jwt_without_a_required_claim_is_refused(roster, directory_checks, missing) -> None:
    key = roster.signing(NOW)
    claims = _claims()
    del claims[missing]

    with pytest.raises(identity.CallerNotProvenError):
        await directory_checks.verify(_signed(claims, key), identity.DIRECTORY, NOW)


async def test_a_changed_claim_breaks_the_signature(roster, directory_checks) -> None:
    head, body, signature = identity.sign(roster, identity.AGENDA, NOW).split(".")
    claims = json.loads(jwt.utils.base64url_decode(body))
    claims["aud"] = identity.DIRECTORY
    changed = jwt.utils.base64url_encode(json.dumps(claims).encode()).decode()

    with pytest.raises(identity.CallerNotProvenError):
        await directory_checks.verify(f"{head}.{changed}.{signature}", identity.DIRECTORY, NOW)


async def test_a_jwt_about_another_subject_is_refused(roster, directory_checks) -> None:
    """RFC 7523 section 3: the caller asserts itself, so `sub` is `iss`."""
    key = roster.signing(NOW)
    token = _signed(_claims(sub="someone"), key)

    with pytest.raises(identity.CallerNotProvenError, match="for itself"):
        await directory_checks.verify(token, identity.DIRECTORY, NOW)


async def test_a_key_id_naming_no_service_is_refused_before_anything_is_read(published) -> None:
    checks = _verifier(published, {"nobody": ROSTER_AT})
    token = jwt.encode({"iss": "nobody"}, Ed25519PrivateKey.generate(), algorithm="EdDSA", headers={"kid": "nobody/x"})

    with pytest.raises(identity.CallerNotProvenError, match="no service"):
        await checks.verify(token, identity.DIRECTORY, NOW)
    assert published.reads == 0


async def test_a_jwt_good_for_longer_than_a_call_is_refused(roster, directory_checks) -> None:
    """Only a key holder can make one, but a JWT that leaked should be worth minutes, not years."""
    key = roster.signing(NOW)
    years = int((NOW + datetime.timedelta(days=3650)).timestamp())

    with pytest.raises(identity.CallerNotProvenError, match="longer"):
        await directory_checks.verify(_signed(_claims(exp=years), key), identity.DIRECTORY, NOW)


async def test_a_jwt_may_live_its_lifetime_and_not_a_second_more(roster, directory_checks) -> None:
    """`iat` and `exp` are both the signer's clock, so no leeway for two clocks applies to the time between them."""
    key = roster.signing(NOW)
    issued = int(NOW.timestamp())
    lifetime = int(tokens.LIFETIME.total_seconds())

    accepted = _signed(_claims(iat=issued, exp=issued + lifetime, jti="a"), key)
    assert await directory_checks.verify(accepted, identity.DIRECTORY, NOW) == identity.ROSTER
    with pytest.raises(identity.CallerNotProvenError, match="longer"):
        await directory_checks.verify(
            _signed(_claims(iat=issued, exp=issued + lifetime + 1, jti="b"), key), identity.DIRECTORY, NOW
        )


async def test_a_jwt_for_several_services_is_refused(roster, directory_checks) -> None:
    key = roster.signing(NOW)

    with pytest.raises(identity.CallerNotProvenError):
        await directory_checks.verify(
            _signed(_claims(aud=[identity.DIRECTORY, identity.AGENDA]), key), identity.DIRECTORY, NOW
        )


async def test_a_key_the_caller_no_longer_publishes_is_refused_once_the_keys_read_are_old(tmp_path, roster) -> None:
    """A key deleted after its day, or by hand after a leak, is not trusted for as long as no new key shows up."""
    clock = _Clock()
    published = _Published({ROSTER_AT: [roster]})
    checks = _verifier(published, {identity.ROSTER: ROSTER_AT}, clock)
    await checks.verify(identity.sign(roster, identity.DIRECTORY, NOW), identity.DIRECTORY, NOW)
    replaced = identity.KeyRing(tmp_path / "replaced", identity.ROSTER)
    replaced.signing(NOW)
    published.at[ROSTER_AT] = [replaced]
    clock.at += tokens.KEYS_KEPT_FOR - 1
    assert await checks.verify(identity.sign(roster, identity.DIRECTORY, NOW), identity.DIRECTORY, NOW)
    assert published.reads == 1, "trusted, and not read again, until the hour is up"
    clock.at += 1

    with pytest.raises(identity.CallerNotProvenError, match="does not publish"):
        await checks.verify(identity.sign(roster, identity.DIRECTORY, NOW), identity.DIRECTORY, NOW)


async def test_a_caller_called_all_the_time_has_its_keys_read_once_in_half_an_hour(roster, published) -> None:
    """The keys expire to drop a deleted one, not to be read on every call: steady traffic reads them rarely."""
    clock = _Clock()
    checks = _verifier(published, {identity.ROSTER: ROSTER_AT}, clock)

    for _ in range(30 * 60 // 10):
        await checks.verify(identity.sign(roster, identity.DIRECTORY, NOW), identity.DIRECTORY, NOW)
        clock.at += 10

    assert published.reads == 1


async def test_keys_that_could_not_be_read_are_read_again_soon(roster) -> None:
    """A failed reading is no reading: the caller is not refused for `REFRESH_AFTER` because its keys could not
    be read once."""
    clock = _Clock()
    answers: list[object] = [ConnectionError("down"), None]

    async def flaky(_origin: str) -> object:
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return tokens.jwks(roster)

    checks = _verifier(flaky, {identity.ROSTER: ROSTER_AT}, clock)
    with pytest.raises(identity.CallerNotProvenError, match="could not be read"):
        await checks.verify(identity.sign(roster, identity.DIRECTORY, NOW), identity.DIRECTORY, NOW)
    clock.at += tokens.RETRY_AFTER - 1
    with pytest.raises(identity.CallerNotProvenError, match="could not be read"):
        await checks.verify(identity.sign(roster, identity.DIRECTORY, NOW), identity.DIRECTORY, NOW)
    assert len(answers) == 1, "not asked again before `RETRY_AFTER`, and refused for the reason it was"
    clock.at += 1

    assert await checks.verify(identity.sign(roster, identity.DIRECTORY, NOW), identity.DIRECTORY, NOW)


async def test_keys_read_an_hour_ago_are_not_trusted_where_they_cannot_be_read_again(roster) -> None:
    """Refused rather than trusted on: a key the caller deleted must not outlive the hour by the caller being down."""
    clock = _Clock()
    down = False

    async def answering(_origin: str) -> object:
        if down:
            raise ConnectionError("down")
        return tokens.jwks(roster)

    checks = _verifier(answering, {identity.ROSTER: ROSTER_AT}, clock)
    await checks.verify(identity.sign(roster, identity.DIRECTORY, NOW), identity.DIRECTORY, NOW)
    down = True
    clock.at += tokens.KEYS_KEPT_FOR

    for _ in range(2):
        with pytest.raises(identity.CallerNotProvenError, match="could not be read"):
            await checks.verify(identity.sign(roster, identity.DIRECTORY, NOW), identity.DIRECTORY, NOW)
        clock.at += tokens.RETRY_AFTER


async def test_calls_that_arrive_while_the_keys_are_read_wait_for_the_reading(roster) -> None:
    """The first calls after a start, or after a new key, come together; none is refused for arriving second."""
    release = asyncio.Event()
    reads = []

    async def slow(origin: str) -> object:
        reads.append(origin)
        await release.wait()
        return tokens.jwks(roster)

    checks = _verifier(slow, {identity.ROSTER: ROSTER_AT})
    calls = [checks.verify(identity.sign(roster, identity.DIRECTORY, NOW), identity.DIRECTORY, NOW) for _ in range(3)]
    waiting = asyncio.gather(*calls, return_exceptions=True)
    await asyncio.sleep(0)
    release.set()

    assert await waiting == [identity.ROSTER] * 3
    assert reads == [ROSTER_AT], "one reading, which each waited for"


async def test_a_jwt_that_expires_while_its_keys_are_read_is_refused(roster) -> None:
    """The time is read once the keys are in hand: a reading may take as long as its timeout, and a JWT that
    expires meanwhile is no better for having arrived in time."""
    late = NOW + tokens.LIFETIME + tokens.LEEWAY + datetime.timedelta(seconds=1)
    times = [NOW]

    async def slow(_origin: str) -> object:
        times[0] = late
        return tokens.jwks(roster)

    checks = identity.Verifier(
        lambda caller: slow(caller) if caller == identity.ROSTER else None, _Clock(), wall=lambda: times[0]
    )

    with pytest.raises(identity.CallerNotProvenError, match="expired"):
        await checks.verify(identity.sign(roster, identity.DIRECTORY, NOW), identity.DIRECTORY)


async def test_a_jwt_issued_in_the_future_is_refused(roster, directory_checks) -> None:
    ahead = NOW + tokens.LEEWAY + datetime.timedelta(seconds=1)

    with pytest.raises(identity.CallerNotProvenError, match="now"):
        await directory_checks.verify(identity.sign(roster, identity.DIRECTORY, ahead), identity.DIRECTORY, NOW)


async def test_a_jwt_whose_times_are_not_whole_seconds_is_refused(roster, directory_checks) -> None:
    """RFC 7519 has them as NumericDate; checked here, since PyJWT is not asked to check the times."""
    key = roster.signing(NOW)

    with pytest.raises(identity.CallerNotProvenError, match="numbers of seconds"):
        await directory_checks.verify(_signed(_claims(iat=NOW.timestamp() + 0.5), key), identity.DIRECTORY, NOW)


async def test_a_key_on_another_curve_proves_nothing(roster) -> None:
    """EdDSA names Ed448 too; a service signs with Ed25519 alone, so a JWK Set listing another curve lists no key."""
    other = Ed448PrivateKey.generate()
    entry = OKPAlgorithm.to_jwk(other.public_key(), as_dict=True) | {"kid": f"{identity.ROSTER}/x"}

    async def answered(_origin: str) -> object:
        return {"keys": [entry]}

    checks = _verifier(answered, {identity.ROSTER: ROSTER_AT})
    token = jwt.encode(_claims(), other, algorithm="EdDSA", headers={"kid": f"{identity.ROSTER}/x"})

    with pytest.raises(identity.CallerNotProvenError, match="does not publish"):
        await checks.verify(token, identity.DIRECTORY, NOW)


async def test_a_jwt_id_is_forgotten_once_its_jwt_has_expired(roster, directory_checks) -> None:
    """Remembered only for as long as the JWT could be presented, so the memory holds a few minutes of calls."""
    await directory_checks.verify(identity.sign(roster, identity.DIRECTORY, NOW), identity.DIRECTORY, NOW)
    later = NOW + tokens.LIFETIME + tokens.LEEWAY + datetime.timedelta(seconds=1)

    await directory_checks.verify(identity.sign(roster, identity.DIRECTORY, later), identity.DIRECTORY, later)

    assert len(directory_checks._taken) == 1


async def test_something_that_is_no_jwt_is_refused(directory_checks) -> None:
    with pytest.raises(identity.CallerNotProvenError, match="not a JWT"):
        await directory_checks.verify("a-noisy-secret-perhaps", identity.DIRECTORY, NOW)


async def test_keys_it_cannot_read_refuse_the_call(roster) -> None:
    async def unreachable(_origin: str) -> object:
        raise ConnectionError("down")

    checks = _verifier(unreachable, {identity.ROSTER: ROSTER_AT})

    with pytest.raises(identity.CallerNotProvenError, match="could not be read"):
        await checks.verify(identity.sign(roster, identity.DIRECTORY, NOW), identity.DIRECTORY, NOW)


# --- the keys ----------------------------------------------------------------------------------


def test_a_key_is_made_once_and_kept_private(tmp_path, roster) -> None:
    first = roster.signing(NOW)

    assert roster.signing(NOW + datetime.timedelta(days=1)).kid == first.kid
    files = list((tmp_path / "svc-roster").glob("*.pem"))
    assert len(files) == 1
    assert stat.S_IMODE(files[0].stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "svc-roster").stat().st_mode) == 0o700


def test_an_old_key_is_replaced_still_published_for_a_day_then_deleted(tmp_path, roster) -> None:
    roster_keys = tmp_path / "svc-roster"
    old = roster.signing(NOW)
    rotated = NOW + key_module.ROTATE_AFTER
    roster.signing(rotated)
    new = roster.signing(rotated + key_module.ANNOUNCED)

    assert new.kid != old.kid
    assert [entry["kid"] for entry in roster.published(rotated)] == [old.kid, new.kid]
    later = rotated + key_module.KEPT
    assert [entry["kid"] for entry in roster.published(later)] == [new.kid]
    roster.signing(later)
    assert len(list(roster_keys.glob("*.pem"))) == 1, "and deleted once a new key is wanted"


async def test_a_rotated_key_is_read_again_when_it_is_first_used(roster, published) -> None:
    clock = _Clock()
    checks = _verifier(published, {identity.ROSTER: ROSTER_AT}, clock)
    await checks.verify(identity.sign(roster, identity.DIRECTORY, NOW), identity.DIRECTORY, NOW)
    roster.signing(NOW + key_module.ROTATE_AFTER)
    signing = NOW + key_module.ROTATE_AFTER + key_module.ANNOUNCED
    clock.at += key_module.ANNOUNCED.total_seconds()

    assert await checks.verify(identity.sign(roster, identity.DIRECTORY, signing), identity.DIRECTORY, signing)
    assert published.reads == 2


async def test_key_ids_nobody_published_do_not_make_it_read_the_keys_for_each_request(roster, published) -> None:
    """Anyone can send a JWT naming a key id; reading the caller's keys again for each would let them make this
    service read another's keys as often as they like."""
    clock = _Clock()
    checks = _verifier(published, {identity.ROSTER: ROSTER_AT}, clock)
    impostors = [identity.KeyRing(pathlib.Path(roster._directory.parent) / f"x{n}", identity.ROSTER) for n in range(5)]

    for impostor in impostors:
        with pytest.raises(identity.CallerNotProvenError):
            await checks.verify(identity.sign(impostor, identity.DIRECTORY, NOW), identity.DIRECTORY, NOW)

    assert published.reads == 1


@pytest.mark.parametrize("answer", [[], {"keys": {}}, {"keys": ["x"]}, "keys"])
async def test_a_jwk_set_that_lists_no_key_proves_nothing(roster, answer) -> None:
    async def answered(_origin: str) -> object:
        return answer

    checks = _verifier(answered, {identity.ROSTER: ROSTER_AT})

    with pytest.raises(identity.CallerNotProvenError, match="does not publish"):
        await checks.verify(identity.sign(roster, identity.DIRECTORY, NOW), identity.DIRECTORY, NOW)


def test_two_rings_on_one_directory_that_make_a_key_in_one_second_sign_with_the_same(tmp_path) -> None:
    """Two processes sharing a state directory: the second finds the name taken, and uses the key under it."""
    first, second = _ring(tmp_path), _ring(tmp_path)
    made = first.signing(NOW)

    assert second._make(NOW).kid == made.kid


def test_a_key_is_read_from_its_file_once(roster, monkeypatch) -> None:
    roster.signing(NOW)
    read = []
    load = key_module.serialization.load_pem_private_key
    monkeypatch.setattr(
        key_module.serialization, "load_pem_private_key", lambda *a, **k: read.append(1) or load(*a, **k)
    )

    for _ in range(3):
        roster.signing(NOW)
        roster.published(NOW)

    assert read == []


async def test_a_new_key_signs_only_once_a_checker_that_read_the_keys_just_before_would_read_it(
    roster, published
) -> None:
    """A checker reads a caller's keys again for an unknown key at most every `REFRESH_AFTER`. A key that signed
    the moment it was made could be refused for that long; so the key it replaces signs until then."""
    clock = _Clock()
    checks = _verifier(published, {identity.ROSTER: ROSTER_AT}, clock)
    rotated = NOW + key_module.ROTATE_AFTER
    await checks.verify(identity.sign(roster, identity.DIRECTORY, NOW), identity.DIRECTORY, NOW)
    old = roster.signing(NOW)

    assert roster.signing(rotated).kid == old.kid, "made, published, and not yet signing"
    assert await checks.verify(identity.sign(roster, identity.DIRECTORY, rotated), identity.DIRECTORY, rotated)
    announced = rotated + key_module.ANNOUNCED
    assert roster.signing(announced).kid != old.kid
    assert datetime.timedelta(seconds=tokens.REFRESH_AFTER) < key_module.ANNOUNCED


_ENCRYPTED: bytes = Ed25519PrivateKey.generate().private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"secret")
)


@pytest.mark.parametrize(
    ("name", "content"),
    [("20260101T000000Z.pem", b""), ("backup.pem", b"not a key"), ("20260101T000000Z.pem", _ENCRYPTED)],
    ids=["half-written", "another-name", "encrypted"],
)
def test_a_file_that_is_no_key_of_the_ring_is_passed_over(tmp_path, roster, name, content) -> None:
    """A key half written when the process stopped, a file somebody left, or a key behind a password the ring is
    not given: the ring and what it publishes go on."""
    first = roster.signing(NOW)
    (tmp_path / "svc-roster" / name).write_bytes(content)

    assert roster.signing(NOW).kid == first.kid
    assert [entry["kid"] for entry in roster.published(NOW)] == [first.kid]


def test_a_service_with_no_key_yet_publishes_none(roster) -> None:
    assert roster.published(NOW) == []


def test_a_key_id_names_its_service(roster) -> None:
    assert key_module.identity_of(roster.signing(NOW).kid) == identity.ROSTER


def test_published_keys_are_public_only(roster) -> None:
    roster.signing(NOW)
    (entry,) = roster.published(NOW)

    assert set(entry) == {"kty", "crv", "x", "kid", "alg", "use"}, "no `d`: the private part is never published"


# --- the acting service ------------------------------------------------------------------------


async def test_a_marked_job_acts_as_its_service_while_it_runs() -> None:
    @identity.acting_as(identity.DIRECTORY)
    async def as_directory() -> str | None:
        return identity.marked()

    assert identity.marked() is None
    assert await as_directory() == identity.DIRECTORY
    assert identity.marked() is None, "and only while the marked function runs"
    assert as_directory.acting_as == identity.DIRECTORY  # pyright: ignore [reportFunctionMemberAccess]


def test_no_service_is_refused() -> None:
    with pytest.raises(ValueError, match="no service"):
        identity.acting_as("svc:nobody")
