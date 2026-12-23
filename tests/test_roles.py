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

"""The roles on their own: the questions, and a source that says what it likes. That the package imports only
the standard library is `tests/test_standard_library_only.py`'s, for the whole core."""

from asfauthz.roles import Holding, Role, Roles


class Holdings:
    """A source that answers from a dict: the least a source can be."""

    def __init__(self, holdings: dict[str, Holding]) -> None:
        self._holdings = holdings

    def holding(self, uid: str) -> Holding | None:
        return self._holdings.get(uid)


def test_a_uid_the_source_does_not_know_holds_nothing() -> None:
    roles = Roles(Holdings({}))

    assert not roles.knows("nobody")
    assert not any(roles.holds("nobody", role) for role in Role)
    assert not roles.is_pmc_chair_of("nobody", "arbustum")


def test_a_uid_known_with_no_roles_is_known_and_holds_nothing() -> None:
    roles = Roles(Holdings({"jane": Holding()}))

    assert roles.knows("jane")
    assert not any(roles.holds("jane", role) for role in Role)


def test_each_question_asks_for_its_own_role() -> None:
    """Each named question against a holding of exactly its role, and of every other one: a
    question that asked for the wrong role passes the first half and fails the second."""
    questions = {
        Role.SECRETARY: Roles.is_secretary,
        Role.DIRECTOR: Roles.is_director,
        Role.ASF_MEMBER: Roles.is_member,
        Role.BOARD_CHAIR: Roles.is_board_chair,
        Role.ADMIN: Roles.is_admin,
    }
    for role, question in questions.items():
        only = Roles(Holdings({"jane": Holding(roles=frozenset({role}))}))
        others = Roles(Holdings({"jane": Holding(roles=frozenset(Role) - {role})}))

        assert question(only, "jane"), role
        assert not question(others, "jane"), role


def test_an_assumed_role_is_held_like_a_given_one() -> None:
    roles = Roles(Holdings({"admin": Holding(roles=frozenset({Role.ADMIN}), assumed=frozenset({Role.SECRETARY}))}))

    assert roles.is_secretary("admin")
    assert roles.holds("admin", Role.ADMIN)
    assert not roles.is_director("admin")


def test_a_dropped_role_is_not_held_whether_given_or_assumed() -> None:
    holding = Holding(roles=frozenset({Role.SECRETARY, Role.ASF_MEMBER}), assumed=frozenset({Role.DIRECTOR}))
    roles = Roles(Holdings({"jane": holding}))

    dropped = roles.without({Role.SECRETARY, Role.DIRECTOR})

    assert not dropped.is_secretary("jane")
    assert not dropped.is_director("jane")
    assert dropped.is_member("jane")
    # a new view: the one it was made from, and anybody else asking that, still sees both
    assert roles.is_secretary("jane")
    assert roles.is_director("jane")


def test_drops_add_up() -> None:
    roles = Roles(Holdings({"jane": Holding(roles=frozenset({Role.SECRETARY, Role.DIRECTOR}))}))

    dropped = roles.without({Role.SECRETARY}).without({Role.DIRECTOR})

    assert not dropped.is_secretary("jane")
    assert not dropped.is_director("jane")


def test_holding_any_one_of_several_roles_is_enough_and_none_is_not() -> None:
    roles = Roles(Holdings({"jane": Holding(roles=frozenset({Role.BOARD_CHAIR}))}))

    assert roles.holds_any("jane", [Role.SECRETARY, Role.BOARD_CHAIR])
    assert not roles.holds_any("jane", [Role.SECRETARY, Role.DIRECTOR])
    assert not roles.holds_any("jane", [])


def test_the_chair_of_one_committee_is_not_the_chair_of_another() -> None:
    roles = Roles(Holdings({"bt": Holding(roles=frozenset({Role.PMC_CHAIR}), chairs=frozenset({"arbustum"}))}))

    assert roles.is_pmc_chair_of("bt", "arbustum")
    assert not roles.is_pmc_chair_of("bt", "zeppelin")


def test_a_dropped_role_leaves_what_somebody_chairs() -> None:
    roles = Roles(Holdings({"bt": Holding(roles=frozenset({Role.PMC_CHAIR}), chairs=frozenset({"arbustum"}))}))

    assert roles.without({Role.PMC_CHAIR}).is_pmc_chair_of("bt", "arbustum")


def test_the_values_of_the_roles_are_those_services_store() -> None:
    """A service keeps a role by its value - the Board Agenda Tool keeps the roles a session dropped, and its test
    login takes them in `?roles=` - so a renamed member or a new value is a change every service must make too.
    Change this list only together with them."""
    assert [role.value for role in Role] == [
        "emeritus_member",
        "asf_member",
        "committee_member",
        "pmc_chair",
        "secretary",
        "secretarial_team",
        "officer",
        "president",
        "director",
        "board_chair",
        "admin",
    ]


def test_a_role_not_read_yet_is_told_to_the_one_who_asks_for_it() -> None:
    said = "Who sits on the board has not been read yet"
    roles = Roles(Holdings({"jane": Holding(unread={Role.DIRECTOR: said})}))

    assert roles.unread("jane", [Role.SECRETARY, Role.DIRECTOR]) == said
    twice = Roles(Holdings({"jane": Holding(unread={Role.SECRETARY: "the Secretary", Role.DIRECTOR: "the board"})}))
    assert twice.unread("jane", [Role.DIRECTOR, Role.SECRETARY]) == "the board", "the first asked for is told"
    assert roles.unread("jane", [Role.SECRETARY]) is None, "a role that is read is a refusal"
    assert roles.unread("nobody", [Role.DIRECTOR]) is None, "an unknown uid is none of its business"


def test_a_dropped_role_is_not_one_that_is_not_read_yet() -> None:
    roles = Roles(Holdings({"jane": Holding(unread={Role.DIRECTOR: "not read"})}))

    assert roles.without({Role.DIRECTOR}).unread("jane", [Role.DIRECTOR]) is None
    assert roles.unread("jane", [Role.DIRECTOR]) == "not read", "the view it was dropped for is a new one"


def test_a_holding_is_hashable_whether_or_not_it_has_roles_not_read_yet() -> None:
    """A service may keep a `Holding` as a key or in a set, or hand one to a cache."""
    assert hash(Holding()) == hash(Holding(unread={Role.DIRECTOR: "not read"}))
    assert {Holding(roles=frozenset({Role.SECRETARY})): 1}[Holding(roles=frozenset({Role.SECRETARY}))] == 1
