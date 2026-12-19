"""Hypothesis property tests for the firewall/switch ARP resolver.

Target module: ``arp_resolver.resolve_arp_for_vlan``.

Properties:

  P1. Never returns a candidate that is not in the input list.
      The resolver picks the winner from the candidates; it must not
      synthesise one.

  P2. When there is exactly one candidate, resolve_arp_for_vlan returns it
      verbatim (fast path).

  P3. When no priority rules exist, the returned entry has the greatest
      ``observed_at`` among the candidates for the same VLAN.

  P4. When a priority rule matches at least one candidate, the returned
      entry's source_kind is present in the priority table and no other
      candidate has a strictly better (lower-number) priority.

  P5. Empty candidate list -> None.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from hypothesis import HealthCheck, given, settings, strategies as st

from netmapper.arp_resolver import ArpEntry, resolve_arp_for_vlan
from netmapper.database import Base, VlanArpSourcePriority
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

# ---------------------------------------------------------------------------
# Isolated SQLite session builder - one per generated example.
# The test does not care about the containing FastAPI app; it only needs a
# schema that Base.metadata.create_all can materialise.
# ---------------------------------------------------------------------------


def _fresh_session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False)()


def _close_session(db: Session) -> None:
    """Close the session and dispose of its engine.

    Session.close() alone hands the connection back to the engine's pool,
    which keeps the in-memory database open until garbage collection. With
    about 550 examples per run under coverage, those databases (about 1.5 MB
    each) stayed alive, and this file added about 800 MB to a full run.
    """
    engine = db.get_bind()
    db.close()
    engine.dispose()


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

_MAC_STRATEGY = st.from_regex(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", fullmatch=True)
_IP_STRATEGY = st.one_of(
    st.none(),
    st.integers(min_value=0, max_value=(1 << 32) - 1).map(
        lambda n: f"{(n >> 24) & 0xff}.{(n >> 16) & 0xff}.{(n >> 8) & 0xff}.{n & 0xff}"
    ),
)
_SOURCE_KIND_STRATEGY = st.sampled_from(
    [
        "switch:core-1",
        "switch:core-2",
        "firewall:checkpoint-1",
        "firewall:fortinet-1",
        "firewall:paloalto-1",
        # An "unknown" source that never has a priority rule.
        "switch:leaf-99",
    ]
)


def _observed_at() -> st.SearchStrategy[datetime]:
    """Datetime in a 24 h window ending at a fixed epoch (deterministic)."""
    base = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    return st.integers(min_value=0, max_value=86400).map(
        lambda s: base + timedelta(seconds=s)
    )


def _entry_strategy() -> st.SearchStrategy[ArpEntry]:
    return st.builds(
        ArpEntry,
        mac_address=_MAC_STRATEGY,
        ip_address=_IP_STRATEGY,
        vlan_id=st.just(10),  # fixed VLAN keeps priority-table rows shared
        source_kind=_SOURCE_KIND_STRATEGY,
        observed_at=_observed_at(),
    )


_CANDIDATE_LIST = st.lists(_entry_strategy(), min_size=0, max_size=8)

_PRIORITY_ROWS = st.lists(
    st.tuples(
        _SOURCE_KIND_STRATEGY,
        st.integers(min_value=1, max_value=100),
    ),
    min_size=0,
    max_size=5,
    unique_by=lambda t: t[0],  # each source_kind may appear only once
)


# ---------------------------------------------------------------------------
# Properties
# ---------------------------------------------------------------------------


class TestArpResolverProperties:
    @given(candidates=_CANDIDATE_LIST, priorities=_PRIORITY_ROWS)
    @settings(
        max_examples=200,
        deadline=None,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_winner_is_always_in_candidates(self, candidates, priorities):
        """P1. Return value (when non-None) is object-identity in candidates."""
        db = _fresh_session()
        try:
            for source_kind, priority in priorities:
                db.add(
                    VlanArpSourcePriority(
                        vlan_id=10,
                        source_kind=source_kind,
                        priority=priority,
                    )
                )
            db.commit()

            winner = resolve_arp_for_vlan(db, 10, candidates)

            if candidates:
                assert winner is not None
                assert any(
                    c is winner for c in candidates
                ), "resolver returned an entry that was not in the input list"
            else:
                assert winner is None
        finally:
            _close_session(db)

    @given(entry=_entry_strategy())
    @settings(
        max_examples=50,
        deadline=None,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_single_candidate_short_circuits(self, entry):
        """P2. One candidate -> that candidate is returned unchanged."""
        db = _fresh_session()
        try:
            winner = resolve_arp_for_vlan(db, 10, [entry])
            assert winner is entry
        finally:
            _close_session(db)

    @given(candidates=st.lists(_entry_strategy(), min_size=2, max_size=8))
    @settings(
        max_examples=100,
        deadline=None,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_no_priority_rules_picks_most_recent(self, candidates):
        """P3. With no priority rows the winner has max(observed_at)."""
        db = _fresh_session()
        try:
            winner = resolve_arp_for_vlan(db, 10, candidates)
            expected_max = max(c.observed_at for c in candidates)
            assert winner is not None
            assert winner.observed_at == expected_max
        finally:
            _close_session(db)

    @given(
        candidates=st.lists(_entry_strategy(), min_size=2, max_size=8),
        priorities=st.lists(
            st.tuples(
                _SOURCE_KIND_STRATEGY,
                st.integers(min_value=1, max_value=100),
            ),
            min_size=1,
            max_size=5,
            unique_by=lambda t: t[0],
        ),
    )
    @settings(
        max_examples=200,
        deadline=None,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    def test_no_candidate_beats_the_winner_on_priority(self, candidates, priorities):
        """P4. Winner's priority rank <= any other candidate's priority rank.

        Sources not in the priority table use the fallback rank 10_000.
        """
        db = _fresh_session()
        try:
            for source_kind, priority in priorities:
                db.add(
                    VlanArpSourcePriority(
                        vlan_id=10,
                        source_kind=source_kind,
                        priority=priority,
                    )
                )
            db.commit()

            winner = resolve_arp_for_vlan(db, 10, candidates)
            assert winner is not None

            rank = {sk: pr for sk, pr in priorities}
            fallback = 10_000

            winner_rank = rank.get(winner.source_kind, fallback)
            for c in candidates:
                c_rank = rank.get(c.source_kind, fallback)
                assert winner_rank <= c_rank, (
                    f"winner rank {winner_rank} for {winner.source_kind!r} "
                    f"beaten by candidate rank {c_rank} for {c.source_kind!r}"
                )
        finally:
            _close_session(db)

    def test_empty_candidates_returns_none(self):
        """P5. Empty candidate list -> None."""
        db = _fresh_session()
        try:
            assert resolve_arp_for_vlan(db, 10, []) is None
        finally:
            _close_session(db)
