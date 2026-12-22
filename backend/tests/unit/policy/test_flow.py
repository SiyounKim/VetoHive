"""What carries over from an agent's other sessions, and for how long (ADR-0006, RR-5)."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from honeybee.domain import DataClassification
from honeybee.policy.document import PolicySettings
from honeybee.policy.facts import CarriedFacts
from honeybee.policy.flow import Exposure, carried_over
from tests.unit.policy.factories import NOW

UNTRUSTED, INJECTION = "untrusted_content", "injection_observed"
INTERNAL, CONFIDENTIAL, RESTRICTED = (
    DataClassification.INTERNAL,
    DataClassification.CONFIDENTIAL,
    DataClassification.RESTRICTED,
)
NOTHING = CarriedFacts()


def ago(**kw: float) -> datetime:
    return NOW - timedelta(**kw)


def test_everything_within_the_window_counts_and_nothing_older() -> None:
    exposure = Exposure(
        labels={UNTRUSTED: ago(minutes=59, seconds=59), INJECTION: ago(minutes=60)},
        classifications={INTERNAL: ago(minutes=1), CONFIDENTIAL: ago(minutes=30), RESTRICTED: ago(hours=2)},
    )
    carried = carried_over(exposure, PolicySettings(), signed=False, now=NOW)
    # The restricted read is too long ago; the confidential one, after it, still counts.
    assert carried == CarriedFacts(frozenset({UNTRUSTED}), CONFIDENTIAL)
    longer = PolicySettings(label_carryover_minutes=121)
    assert carried_over(exposure, longer, signed=False, now=NOW) == CarriedFacts(
        frozenset({UNTRUSTED, INJECTION}), RESTRICTED
    )
    assert carried_over(Exposure(), longer, signed=False, now=NOW) == NOTHING


def test_who_named_the_session_decides_unless_the_tenant_says_otherwise() -> None:
    exposure = Exposure(labels={UNTRUSTED: NOW}, classifications={RESTRICTED: NOW})
    everything = CarriedFacts(frozenset({UNTRUSTED}), RESTRICTED)
    defaults, strict = PolicySettings(), PolicySettings(label_carryover_signed_sessions=True)
    assert carried_over(exposure, defaults, signed=False, now=NOW) == everything
    assert carried_over(exposure, defaults, signed=True, now=NOW) == NOTHING
    assert carried_over(exposure, strict, signed=True, now=NOW) == everything
    off = PolicySettings(label_carryover_minutes=0, label_carryover_signed_sessions=True)
    for signed in (True, False):
        assert carried_over(exposure, off, signed=signed, now=NOW) == NOTHING


def test_the_window_has_bounds() -> None:
    PolicySettings(label_carryover_minutes=7 * 24 * 60)
    for bad in (-1, 7 * 24 * 60 + 1):
        with pytest.raises(ValidationError):
            PolicySettings(label_carryover_minutes=bad)


minutes = st.integers(0, 300)


@given(
    st.dictionaries(st.sampled_from([UNTRUSTED, INJECTION]), minutes),
    st.dictionaries(st.sampled_from([INTERNAL, CONFIDENTIAL, RESTRICTED]), minutes),
    minutes,
    minutes,
)
def test_a_longer_window_never_drops_anything(
    labels: dict[str, int], reads: dict[DataClassification, int], window: int, more: int
) -> None:
    exposure = Exposure(
        labels={name: NOW - timedelta(minutes=m) for name, m in labels.items()},
        classifications={level: NOW - timedelta(minutes=m) for level, m in reads.items()},
    )
    short, long = (
        carried_over(exposure, PolicySettings(label_carryover_minutes=m), signed=False, now=NOW)
        for m in (window, window + more)
    )
    assert short.labels <= long.labels <= set(labels)
    assert short.max_classification <= long.max_classification
