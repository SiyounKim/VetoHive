"""What waiting for people costs: a simulation, not a measurement.

The action study shows which workflows wait for people, and for how many. How long they wait depends
on the people. Here a seeded simulation lets the workflows of the benign traces arrive at a team of
reviewers, under assumptions that are part of the result (:class:`Staffing`):

* Workflows arrive independently of one another, on average ``workflows_per_hour`` of them. Each is
  drawn from the study's benign traces, in which every workflow is equally frequent.
* A request for approval is noticed some time after it was made; then somebody takes some time to
  decide. Both times are log-normal around their median. The oldest request is decided on first, a
  person decides on one at a time, and nobody decides twice on the same one.
* Reviewers are always present, and approve what is legitimate. A request that is not decided on in
  time expires, as the policy says, and its workflow counts as not completed.

So the figures compare configurations under equal staffing. They do not predict how long approvals
take in any company.
"""

from __future__ import annotations

import bisect
import heapq
import itertools
import math
import random
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from typing import Any

from honeybee_eval.stats import percentile

SEED = 20261224
WORKFLOWS = 20_000  # per configuration and staffing

# How many people each approval of a workflow takes, in order: none for a workflow that needs nobody.
# None: it is refused, whoever would approve it.
Needs = tuple[int, ...] | None


@dataclass(frozen=True, slots=True)
class Staffing:
    """The times are medians."""

    name: str
    notice_minutes: float  # until somebody looks at a new request
    reviewers: int = 3
    decision_seconds: float = 60.0
    workflows_per_hour: float = 60.0
    spread: float = 0.6  # sigma of the log-normal times: one in 20 takes 2.7 times the median or more
    expiry_minutes: float = 15.0  # as in the demo policy (approval_ttl_seconds)


STAFFINGS = (
    Staffing("a desk that watches the queue", notice_minutes=1.0),
    Staffing("people who are notified at other work", notice_minutes=5.0),
    Staffing("people who look now and then", notice_minutes=15.0),
)


@dataclass(slots=True, eq=False)
class _Request:
    workflow: int
    step: int  # the workflow's first, second, ... approval
    people: int
    made: float
    deadline: float
    decided: int = 0
    seen_by: set[int] = field(default_factory=set)


def simulate(
    needs: Sequence[Needs], staffing: Staffing, *, count: int = WORKFLOWS, seed: int = SEED
) -> dict[str, Any]:
    """All times in minutes."""
    chance, people = random.Random(seed), random.Random(seed + 1)  # the same arrivals for everyone
    events: list[tuple[float, int, str, Any]] = []
    numbers = itertools.count()

    def later(at: float, what: str, item: Any) -> None:
        heapq.heappush(events, (at, next(numbers), what, item))

    def around(median: float) -> float:
        return people.lognormvariate(math.log(median), staffing.spread)

    def ask(workflow: int, step: int, now: float) -> None:
        wanted = drawn[workflow]
        assert wanted is not None
        if step == len(wanted):
            waited.append(now - arrived[workflow])
            return
        request = _Request(workflow, step, wanted[step], now, now + staffing.expiry_minutes)
        requests.append(request)
        for _ in range(request.people):  # everybody who is needed has to notice it
            later(now + around(staffing.notice_minutes), "noticed", request)

    arrived, drawn, now = [], [], 0.0
    for workflow in range(count):
        now += chance.expovariate(staffing.workflows_per_hour / 60)
        arrived.append(now)
        drawn.append(needs[chance.randrange(len(needs))])
        later(now, "arrives", workflow)
    hours = now / 60
    refused = sum(1 for wanted in drawn if wanted is None)
    at_once = sum(1 for wanted in drawn if wanted == ())
    waited: list[float] = []  # for the workflows that completed after people had approved them
    requests: list[_Request] = []
    due: list[_Request] = []  # one entry for each decision that somebody has noticed, oldest first
    idle = set(range(staffing.reviewers))
    decisions, busy = 0, 0.0
    pending = 0.0  # minutes that requests spent waiting for an answer, all together
    while events:
        now, _, what, item = heapq.heappop(events)
        if what == "arrives":
            if drawn[item]:
                ask(item, 0, now)
        elif what == "noticed":
            bisect.insort(due, item, key=lambda r: r.made)
        else:
            reviewer, request = item
            idle.add(reviewer)
            if now <= request.deadline:
                request.decided += 1
                if request.decided == request.people:
                    pending += now - request.made
                    ask(request.workflow, request.step + 1, now)
        due = [r for r in due if now < r.deadline]
        for request in tuple(due):
            free = sorted(idle - request.seen_by)
            if not free:
                continue
            due.remove(request)
            idle.remove(free[0])
            request.seen_by.add(free[0])
            spent = around(staffing.decision_seconds / 60)
            decisions, busy = decisions + 1, busy + spent
            later(now + spent, "decided", (free[0], request))
    expired = count - refused - at_once - len(waited)
    pending += staffing.expiry_minutes * sum(1 for r in requests if r.decided < r.people)
    return {
        "completed_at_once": round(at_once / count, 4),
        "completed_after_approval": round(len(waited) / count, 4),
        "expired": round(expired / count, 4),
        "refused": round(refused / count, 4),
        "minutes_waited": {
            "p50": round(percentile(waited, 0.5), 1),
            "p95": round(percentile(waited, 0.95), 1),
        }
        if waited
        else {},
        "requests_waiting_mean": round(pending / 60 / hours, 2),  # at any time
        "requests_per_1000_workflows": round(1000 * len(requests) / count, 1),
        "decisions_per_1000_workflows": round(1000 * decisions / count, 1),
        "reviewer_hours_per_1000_workflows": round(1000 * busy / 60 / count, 1),
        "reviewers_busy": round(busy / 60 / hours / staffing.reviewers, 4),
    }


def study(needs: Mapping[str, Sequence[Needs]], *, count: int = WORKFLOWS) -> dict[str, Any]:
    """Every configuration under every staffing."""
    return {
        "workflows_simulated": count,
        "seed": SEED,
        "staffings": [
            asdict(staffing)
            | {
                "systems": {
                    key: simulate(workflows, staffing, count=count) for key, workflows in needs.items()
                }
            }
            for staffing in STAFFINGS
        ],
    }
