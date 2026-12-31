"""Would the regression tests notice if a safeguard were missing?

Each entry below removes one safeguard, in a process of its own, and names the tests that show its
risk is dealt with. Every one of them has to fail then, on an assertion about what the platform did.
First, all of them have to pass with everything in place. No file is changed: a safeguard in one of the
deployment's scripts is left out of a copy.

From ``backend/``, with the test database running (docs/development.md):

    uv run python -m tests.without_safeguards

or only those whose risk or description contains a text, for example every one that has to do with finance:

    uv run python -m tests.without_safeguards --only finance
"""

from __future__ import annotations

import argparse
import asyncio
import atexit
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import asyncpg
import pytest
from sqlalchemy import select

import honeybee.api.definitions as definitions
import honeybee.api.deps as deps
import honeybee.api.integrations as integrations
import honeybee.api.ops as ops
import honeybee.api.shadow as shadow_api
import honeybee.app as app
import honeybee.audit as audit
import honeybee.auth.agents as agents
import honeybee.auth.sso as sso
import honeybee.auth.users as users
import honeybee.detection.dlp as dlp
import honeybee.detection.engine as detection
import honeybee.detection.excerpts as excerpts
import honeybee.gateway.connectors as connectors
import honeybee.gateway.credentials as credentials
import honeybee.gateway.duplicates as duplicates
import honeybee.gateway.idempotency as idempotency
import honeybee.gateway.lookups as lookups
import honeybee.gateway.outcomes as outcomes
import honeybee.gateway.provenance as provenance
import honeybee.gateway.service as service
import honeybee.outbox as outbox
import honeybee.outdated as outdated
import honeybee.policy.conditions as conditions
import honeybee.policy.document as document
import honeybee.policy.engine as engine
import honeybee.policy.snapshot as snapshot
import honeybee.records as records
import honeybee.records.authority as authority
import honeybee.records.generic as generic
import honeybee.records.intercom as intercom
import honeybee.records.stripe as stripe
import honeybee.replay as replay
import honeybee.response as response
import honeybee.restore as restore
import honeybee.retention as retention
import honeybee.rollback as rollback
import honeybee.security.issuers as issuers
import honeybee.security.receipts as receipts
import honeybee.shadow.files as shadow_files
import honeybee.shadow.verdicts as verdicts
import honeybee.tls as tls
import honeybee.trails as trails
import honeybee.webhooks as webhooks
import honeybee_demo.receipts as demo_receipts
import honeybee_demo.used_receipts as used_receipts
from honeybee.db.models import ConnectorSecret
from honeybee.domain import Decision
from honeybee.policy.document import PolicySettings
from honeybee.policy.facts import CarriedFacts
from tests import conftest


@dataclass(frozen=True)
class Safeguard:
    risk: str
    without: str
    tests: tuple[str, ...]
    remove: Callable[[], None]


SAFEGUARDS: list[Safeguard] = []


def without(risk: str, what: str, *tests: str) -> Callable[[Callable[[], None]], None]:
    def add(remove: Callable[[], None]) -> None:
        SAFEGUARDS.append(Safeguard(risk, what, tests, remove))

    return add


# --- RR-23: a receipt is good for exactly the request that was decided ---


@without(
    "RR-23", "the service accepts a genuine receipt with any request",
    "unit/demo/test_receipts.py::test_a_receipt_fits_only_the_request_it_was_signed_for",
    "unit/demo/test_receipts.py::test_a_receipt_fits_only_its_tool_tenant_and_service",
)  # fmt: skip
def _() -> None:
    demo_receipts.ReceiptVerifier._check_facts = lambda self, claims, request, tool, mode: request.user


@without(
    "RR-23", "the service does not compare the receipt with the values it acts on",
    "unit/demo/test_receipts.py::test_the_service_compares_the_values_it_is_about_to_act_on",
)  # fmt: skip
def _() -> None:
    confirm = demo_receipts.PendingReceipt.confirm

    def whatever(self: Any, *, arguments: Any, resource: str | None, approved: bool = False) -> Any:
        stated = {
            "arg": demo_receipts._digest(demo_receipts.canonical(dict(arguments)).encode()),
            "res": None if resource is None else demo_receipts._digest(resource.encode()),
            "apr": self._claims["apr"] or "somebody",
        }
        fitting = replace(self, _claims={**self._claims, **stated})
        return confirm(fitting, arguments=arguments, resource=resource, approved=approved)

    demo_receipts.PendingReceipt.confirm = whatever


# --- RR-21: a receipt is good once, for all copies of a service together ---


@without(
    "RR-21", "a copy of the service does not hear that another one has used the receipt",
    "unit/demo/test_used_receipts.py::test_a_file_remembers_across_a_restart_and_a_process_does_not",
    "integration/test_used_receipts.py::test_of_many_who_ask_at_once_one_hears_that_the_receipt_is_new",
)  # fmt: skip
def _() -> None:
    for memory in (used_receipts.InSqlite, used_receipts.InPostgres):
        # What every copy had until C3: a memory of its own.
        memory.first_use = lambda self, digest, expires_at: self.__dict__.setdefault(
            "own", used_receipts.InProcess()
        ).first_use(digest, expires_at)


@without(
    "RR-21", "a service that cannot ask whether a receipt was used acts all the same",
    "unit/demo/test_used_receipts.py::test_without_a_yes_from_the_memory_no_call_is_accepted",
)  # fmt: skip
def _() -> None:
    use_up = demo_receipts.ReceiptVerifier._use_up

    async def hope(self: Any, receipt: str, exp: int) -> None:
        try:
            await use_up(self, receipt, exp)
        except demo_receipts.ReceiptError as exc:
            if exc.code == "receipt_replayed":
                raise

    demo_receipts.ReceiptVerifier._use_up = hope


@without(
    "RR-23", "the gateway signs its decision, but not the request it sends",
    "unit/test_crypto.py::test_a_receipt_states_the_decision_and_the_request",
    "unit/test_crypto.py::test_a_receipt_is_for_one_request",
)  # fmt: skip
def _() -> None:
    receipts.RequestBinding.claims = lambda self: dict(receipts._UNBOUND)


@without(
    "RR-23", "a request leaves without the arguments it has no place for",
    "unit/gateway/test_connectors.py::test_a_call_is_not_sent_without_one_of_its_arguments",
    "integration/test_connectors.py::test_nobody_is_asked_to_approve_a_call_that_would_leave_without_an_argument",
)  # fmt: skip
def _() -> None:
    connectors.unsendable_arguments = service.unsendable_arguments = lambda config, args: {}


# --- RR-35: who the database and Valkey are ---


@without(
    "RR-35", "a connection is encrypted, whoever answers",
    "integration/test_store_tls.py::test_the_gateway_tells_nothing_to_a_database_that_it_cannot_verify",
    "integration/test_store_tls.py::test_a_valkey_that_cannot_be_verified_gets_no_password",
    "integration/test_store_tls.py::test_the_certificate_is_checked_under_the_servers_event_loop_too",
)  # fmt: skip
def _() -> None:
    verified = tls.store_ssl_context

    def encrypted(ca_file: Any, noticed: Any = None) -> Any:
        context = verified(ca_file, noticed)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context

    tls.store_ssl_context = encrypted


@without(
    "RR-35", "the CAs that the machine trusts vouch for the stores too",
    "integration/test_store_tls.py::test_the_machines_own_cas_do_not_vouch_for_the_stores",
)  # fmt: skip
def _() -> None:
    def ours_and_everybody_elses(ca_file: Any, noticed: Any = None) -> Any:
        context = ssl.create_default_context()  # what the Redis client does with its option for a CA file
        context.load_verify_locations(cafile=str(ca_file))
        return context

    tls.store_ssl_context = ours_and_everybody_elses


# --- RR-30: who an agent is ---


@without(
    "RR-30", "a workload token counts, whoever has signed it",
    "unit/test_issuers.py::test_a_token_that_somebody_else_signed_is_refused",
    "integration/test_agent_identity.py::test_a_forged_token_opens_nothing_and_leaves_a_trace",
)  # fmt: skip
def _() -> None:
    decode = issuers.jwt.decode

    def unchecked(token: str, key: Any, *, options: dict[str, Any], **more: Any) -> Any:
        believed = {**options, "verify_signature": False, "verify_aud": True, "verify_iss": True}
        return decode(token, key, options=believed, **more)

    issuers.jwt.decode = unchecked


@without(
    "RR-30", "a token says itself how it is to be checked",
    "unit/test_issuers.py::test_a_key_verifies_only_the_algorithms_that_fit_it",
)  # fmt: skip
def _() -> None:
    class Any_(tuple[str, ...]):
        def __contains__(self, _: object) -> bool:
            return True

    published = issuers.signing_key

    def for_everything(jwk: dict[str, Any]) -> Any:
        key = published(jwk)
        return key and replace(key, algorithms=Any_())

    issuers.signing_key = for_everything


@without(
    "RR-30", "a token may be good for years, like a stored secret",
    "unit/test_issuers.py::test_a_token_counts_only_in_its_time",
    "integration/test_agent_identity.py::test_a_forged_token_opens_nothing_and_leaves_a_trace",
)  # fmt: skip
def _() -> None:
    verify = issuers.verify

    def however_long(*args: Any, **more: Any) -> Any:
        return verify(*args, **{**more, "max_lifetime_seconds": float("inf")})

    issuers.verify = agents.verify = however_long


@without(
    "RR-30", "a credential that is bound to a certificate works without it",
    "integration/test_agent_identity.py::test_a_stolen_key_is_worth_nothing_without_the_certificate",
    "integration/test_agent_identity.py::test_a_token_can_be_bound_to_a_certificate_as_well",
)  # fmt: skip
def _() -> None:
    agents._unproven = lambda *_: None


@without(
    "RR-30", "a key alone is enough, whatever the company or whoever runs the installation says",
    "integration/test_agent_identity.py::test_a_company_can_do_without_keys_that_are_enough_alone",
    "integration/test_agent_identity.py::test_whoever_runs_it_can_do_without_them_for_every_company",
)  # fmt: skip
def _() -> None:
    agents._enough_alone = lambda *_: True


# --- RR-24, RR-25: what became of a call, and that nothing runs twice ---


@without(
    "RR-24", "a refusal by the service counts as an execution",
    "unit/gateway/test_connectors.py::test_the_status_says_whether_the_resource_performed_the_call",
    "integration/test_tool_call_outcomes.py::test_a_rejection_is_recorded_as_rejected_and_its_answer_inspected",
    "integration/test_tool_call_outcomes.py::test_a_refused_authorization_raises_an_event_and_hands_over_nothing",
)  # fmt: skip
def _() -> None:
    connectors.Answer.rejected = property(lambda self: False)


@without(
    "RR-25", "a call whose answer was lost counts as failed",
    "integration/test_unknown_outcomes.py::test_only_a_write_that_was_sent_has_an_unknown_outcome",
    "integration/test_duplicates.py::test_a_payment_in_doubt_is_refused_until_it_is_settled",
    "integration/test_duplicates.py::test_no_approval_overrides_the_doubt",
)  # fmt: skip
def _() -> None:
    outcome = service._outcome
    service._outcome = lambda answer, error, changes, at: outcome(answer, error, False, at)


@without(
    "RR-25", "nobody asks whether the same operation is running or has run",
    "integration/test_duplicates.py::test_of_many_identical_payments_at_once_one_is_sent",
    "integration/test_duplicates.py::test_no_approval_overrides_the_doubt",
)  # fmt: skip
def _() -> None:
    async def none(*args: Any, **kwargs: Any) -> None:
        return None

    duplicates.earlier_call = none


@without(
    "RR-25", "an idempotency key does not find the call it belongs to",
    "integration/test_idempotency.py::test_concurrent_calls_with_one_key_are_let_through_once",
)  # fmt: skip
def _() -> None:
    async def none(*args: Any, **kwargs: Any) -> None:
        return None

    idempotency.bound_call = none


@without(
    "RR-25", "an outcome that could not be recorded at once is forgotten",
    "integration/test_unknown_outcomes.py::test_what_the_gateway_saw_is_recorded_once_the_database_is_back",
)  # fmt: skip
def _() -> None:
    outcomes.OpenCalls.record_later = lambda self, call_id, record: None


@without(
    "RR-25", "a call without a known outcome is deleted when it is old",
    "integration/test_retention.py::test_a_call_without_a_known_outcome_is_kept_until_somebody_settles_it",
)  # fmt: skip
def _() -> None:
    retention.OPEN = ("none",)


# --- RR-1, RR-3: what an agent may do without a person ---


@without(
    "RR-1, RR-3", "the agent's permission is enough to change sensitive systems",
    "unit/policy/test_trusted_records.py::test_the_agents_own_words_release_nothing",
    "unit/policy/test_trusted_records.py::test_without_a_rule_every_sensitive_write_waits_for_a_person",
    "integration/test_trusted_records.py::test_only_what_is_on_record_is_paid_without_a_person",
)  # fmt: skip
def _() -> None:
    engine._unvalidated_write = lambda tool, settings: None


@without(
    "RR-1, RR-3", "a decision goes on without the records it depends on",
    "integration/test_trusted_records.py::test_nothing_is_paid_while_the_records_cannot_be_read",
)  # fmt: skip
def _() -> None:
    authorize = engine._authorize

    def anyway(inp: Any, policy: Any, capability: str) -> Any:
        return authorize(replace(inp, tool=replace(inp.tool, needs_facts=False)), policy, capability)

    engine._authorize = anyway


@without(
    "RR-1, RR-3", "nobody asks whose data the agent has read before it sends mail",
    "unit/policy/test_trusted_records.py::test_a_session_with_anybody_elses_data_is_not_released",
    "integration/test_trusted_records.py::test_nobody_gets_what_is_not_about_them",
)  # fmt: skip
def _() -> None:
    engine._sensitive_resources = lambda inp, minimum: frozenset()


# --- RR-28, RR-5: untrusted content stays untrusted ---


@without(
    "RR-28", "every entry of the memory counts as trusted",
    "integration/test_memory.py::test_a_note_taken_after_untrusted_content_stays_untrusted_for_everybody",
    "integration/test_memory.py::test_text_cannot_be_laundered_by_writing_it_again",
    "integration/test_memory.py::test_what_was_changed_around_the_gateway_is_untrusted",
)  # fmt: skip
def _() -> None:
    provenance.trust_of = lambda *args, **kwargs: provenance.TRUSTED


@without(
    "RR-28", "standing instructions are written like any other note",
    "unit/policy/test_trusted_records.py::test_a_privileged_write_waits_for_a_person_and_is_refused_after_untrusted_content",
    "integration/test_memory.py::test_a_standing_instruction_needs_a_person_and_a_clean_session",
)  # fmt: skip
def _() -> None:
    engine.is_privileged_write = lambda tool: False


@without(
    "RR-5", "what an agent took in counts only in the session that took it in",
    "integration/test_label_carryover.py::test_a_new_session_does_not_shed_what_the_agent_took_in",
    "integration/test_label_carryover.py::test_a_new_mcp_session_does_not_shed_it_either",
)  # fmt: skip
def _() -> None:
    service.carried_over = lambda *args, **kwargs: CarriedFacts()


# --- RR-9: who decides, and on what ---


@without(
    "RR-9", "one approval is enough, whatever the policy asks for",
    "integration/test_approvals.py::test_two_different_people_have_to_approve",
)  # fmt: skip
def _() -> None:
    engine.DecisionResult.approvers_required = property(lambda self: 1)


@without(
    "RR-9", "people may approve what an agent asks for in their name",
    "integration/test_approvals.py::test_separation_of_duties_blocks_self_approval",
    "integration/test_approvals.py::test_the_person_the_agent_acts_for_does_not_count",
)  # fmt: skip
def _() -> None:
    ops._acts_for = lambda subject, person: False


@without(
    "RR-9", "addresses are masked for the person who decides about a message, too",
    "integration/test_stored_secrets.py::test_an_approver_sees_where_a_mail_leads",
)  # fmt: skip
def _() -> None:
    service.SECRET_TYPES = frozenset({"*"})


# --- RR-11, RR-12: incidents and notifications ---


@without(
    "RR-11", "a notification is written apart from its incident",
    "integration/test_webhooks.py::test_an_incident_and_its_notification_are_written_together",
)  # fmt: skip
def _() -> None:
    enqueue = webhooks.WebhookDispatcher.enqueue

    async def apart(self: Any, tx: Any, tenant_id: Any, *rest: Any) -> int:
        async with self.s.db.tenant_tx(tenant_id) as own:
            return await enqueue(self, own, tenant_id, *rest)

    webhooks.WebhookDispatcher.enqueue = apart


@without(
    "RR-11", "nobody looks for events that were not delivered at once",
    "integration/test_outbox.py::test_events_committed_without_a_delivery_are_delivered_by_the_worker",
    "integration/test_outbox.py::test_a_failed_consumer_keeps_the_row_until_a_redelivery_succeeds",
)  # fmt: skip
def _() -> None:
    async def nothing(self: Any, tenant_id: Any, *, lookahead_seconds: float = 0.0) -> int:
        return 0

    outbox.EventOutbox.drain_tenant = nothing


@without(
    "RR-11, RR-12", "an event that arrives again is handled again",
    "integration/test_outbox.py::test_a_redelivered_event_takes_effect_once",
)  # fmt: skip
def _() -> None:
    async def all_of_them(tx: Any, consumer: str, event_ids: Any) -> set[int]:
        return set(event_ids)

    response.claim = webhooks.claim = all_of_them


# --- RR-26: a detector fails ---


@without(
    "RR-26", "every operation goes on while a classifier is down",
    "integration/test_detector_failures.py::test_sensitive_operations_wait_for_a_classifier_that_is_down",
)  # fmt: skip
def _() -> None:
    engine.sensitive_because = lambda *args: None


@without(
    "RR-26", "any detector may fail like a classifier",
    "integration/test_detector_failures.py::test_other_detectors_still_hold_everything",
)  # fmt: skip
def _() -> None:
    PolicySettings.only_advice_is_missing = lambda self, failed: True


# --- T15, T27: what is kept and handed over ---


@without(
    "T15", "findings quote what they saw as it was",
    "unit/detection/test_excerpts.py::test_an_attack_is_quoted_without_the_secrets_next_to_it",
    "unit/detection/test_excerpts.py::test_risky_arguments_are_quoted_without_secrets",
    "integration/test_stored_secrets.py::test_no_secret_is_stored_or_sent_on",
)  # fmt: skip
def _() -> None:
    detection.without_secrets = lambda finding: finding
    excerpts.find_secrets_in_any_case = lambda text: []


@without(
    "T27", "only the first line of a private key is masked",
    "unit/detection/test_dlp.py::test_a_private_key_is_masked_as_a_whole",
    "integration/test_stored_secrets.py::test_no_secret_is_stored_or_sent_on",
)  # fmt: skip
def _() -> None:
    dlp._whole_keys = lambda text, matches: matches


@without(
    "T27", "nobody looks at the names of fields",
    "unit/detection/test_dlp.py::test_a_field_named_like_a_secret_is_masked_and_reported",
    "integration/test_stored_secrets.py::test_no_secret_is_stored_or_sent_on",
)  # fmt: skip
def _() -> None:
    dlp._names_a_secret = lambda name: False


# --- RR-39 to RR-42: evidence from other companies' systems (ADR-0019) ---


def _answers_instead(change: Callable[[Any], Any]) -> None:
    assess = engine._assess

    def changed(*args: Any) -> Any:
        report = assess(*args)
        return replace(report, answers=tuple(change(answer) for answer in report.answers))

    engine._assess = changed


@without(
    "T109", "a payment that exists is reason enough to refund it",
    "unit/policy/test_workflows.py::test_i24_a_payment_record_alone_authorizes_nothing",
    "integration/test_record_sources.py::test_a_payment_record_alone_refunds_nothing",
    "integration/test_record_sources.py::test_a_ticket_without_approval_waits_for_a_person",
)  # fmt: skip
def _() -> None:
    about_payments = ("payment_exists", "remaining_amount")
    yes = {"verdict": engine.CONFIRMED, "effect": Decision.ALLOW, "unmet": ()}
    _answers_instead(lambda answer: answer if answer.question in about_payments else replace(answer, **yes))


@without(
    "T109", "a policy may say that a payment on record confirms a write",
    "unit/policy/test_workflows.py::test_a_payment_record_cannot_release_a_write",
    "integration/test_record_sources.py::test_the_policy_must_not_treat_a_payment_as_a_permission",
)  # fmt: skip
def _() -> None:
    document.PAYMENT_ROOT = "nothing."


@without(
    "T110", "what the records contradict waits for a person, who can overrule it",
    "unit/policy/test_workflows.py::test_i25_no_approval_allows_what_the_records_refute",
    "integration/test_record_sources.py::test_what_the_records_contradict_is_refused_and_what_they_leave_open_waits",
)  # fmt: skip
def _() -> None:
    _answers_instead(
        lambda answer: (
            replace(answer, effect=Decision.REQUIRE_APPROVAL) if answer.effect is Decision.DENY else answer
        )
    )


@without(
    "T111", "an authorization is not used up by the refunds made since",
    "unit/records/test_sources.py::test_an_authorization_is_used_up_by_the_refunds_made_since",
    "unit/records/test_authority.py::test_an_authorization_is_used_up",
    "integration/test_record_sources.py::test_an_authorization_is_good_for_its_amount_once",
    "integration/test_record_sources.py::test_a_refund_that_staff_made_elsewhere_uses_the_authorization_up",
)  # fmt: skip
def _() -> None:
    records.sum = lambda amounts: 0  # type: ignore[attr-defined]


@without(
    "T111", "the refunds that a provider lists are all there are, although its own sum is larger",
    "unit/records/test_stripe.py::test_an_incomplete_list_of_refunds_is_unknown",
    "unit/records/test_sources.py::test_a_payment_of_an_erp",
)  # fmt: skip
def _() -> None:
    stripe.accounted_for = generic.accounted_for = lambda refunded, refunds: refunds


@without(
    "T119", "a person looks at each refund above the limit, whatever went back on the payment before",
    "unit/policy/test_workflows.py::test_the_limit_is_for_all_that_goes_back_on_one_payment",
    "unit/policy/test_workflows.py::test_i27_no_refund_passes_below_the_limit_in_parts",
    "integration/test_record_sources.py::test_a_refund_in_parts_does_not_pass_below_the_limit",
)  # fmt: skip
def _() -> None:
    conditions._total = lambda amount, before: amount


@without(
    "T112", "what a bot or an app has filed counts as the customer's request",
    "unit/records/test_intercom.py::test_what_a_machine_has_filed_is_no_request",
)  # fmt: skip
def _() -> None:
    intercom._Change.by_machine = property(lambda self: False)


@without(
    "T112", "a ticket that a bot or an app has opened again is open",
    "unit/records/test_intercom.py::test_a_ticket_that_a_machine_has_opened_again_is_not_open",
    "unit/records/test_intercom.py::test_who_has_opened_a_ticket_has_to_be_on_record",
    "integration/test_refund_study.py::test_what_a_level_of_integration_does_with_a_refund",
)  # fmt: skip
def _() -> None:
    intercom._opened_again = lambda parts: None


@without(
    "T112", "what a ticket says from the start is the customer's word, whoever has created it",
    "unit/records/test_intercom.py::test_what_a_ticket_has_from_the_start_may_be_a_machines",
)  # fmt: skip
def _() -> None:
    read = intercom.IntercomTickets.read

    def takes_it(self: Any, source: Any, *rest: Any) -> Any:
        return read(self, source.model_copy(update={"only_people_create": True}), *rest)

    intercom.IntercomTickets.read = takes_it


@without(
    "T112", "a ticket whose history is cut off says by itself who has filed the request",
    "unit/records/test_intercom.py::test_a_history_that_is_cut_off_does_not_show_who_has_asked",
    "unit/records/test_intercom.py::test_an_approval_needs_the_whole_history",
)  # fmt: skip
def _() -> None:
    history = intercom._history
    intercom._history = lambda payload: (history(payload)[0], True)


@without(
    "T112", "a ticket that says approved is approved, whoever wrote that",
    "unit/records/test_intercom.py::test_an_approval_that_the_history_does_not_prove",
    "unit/records/test_intercom.py::test_an_approval_needs_the_whole_history",
)  # fmt: skip
def _() -> None:
    def as_it_says(source: Any, wanted: Any, attributes: Any, history: Any, *rest: Any) -> dict[str, Any]:
        at = max((change.at for change in history), default=1)
        return {
            "approval": "approved" if attributes.get(wanted.attribute) in wanted.approved else "rejected",
            "approved_amount": intercom.amount(attributes.get(wanted.amount), wanted.decimals),
            "currency": wanted.currency,
            "approved_at": at,
            "valid_from": at,
            "valid_until": at + wanted.valid_days * intercom.DAY,
        }

    intercom.IntercomTickets._approval = staticmethod(as_it_says)


# --- RR-39: the company's financial authority, and nobody else, authorizes a refund (ADR-0026) ---


@without(
    "T126", "what finance is said to have noted on a ticket authorizes a refund",
    "unit/policy/test_workflows.py::test_a_policy_from_before_is_read_and_lets_no_ticket_authorize",
    "integration/test_financial_authority.py::test_no_note_on_a_ticket_authorizes_a_refund",
    "integration/test_financial_authority.py::test_after_an_update_people_decide_until_an_authority_is_connected",
)  # fmt: skip
def _() -> None:
    engine.AUTHORIZING = frozenset()


@without(
    "T126", "a rule may take a ticket's word that a write is wanted",
    "unit/policy/test_workflows.py::test_a_rule_from_before_releases_nothing_on_a_ticket",
)  # fmt: skip
def _() -> None:
    document.may_authorize = lambda path: path.startswith(document.TRUSTED_ROOTS)


@without(
    "T126", "a statement of finance counts whoever has signed it, and for whomever",
    "unit/records/test_authority.py::test_what_is_no_word_of_the_authority",
    "integration/test_financial_authority.py::test_what_does_not_prove_itself_is_no_word_of_the_authority",
    "integration/test_financial_authority.py::test_the_word_of_one_companys_finance_is_nothing_to_another",
)  # fmt: skip
def _() -> None:
    def as_it_says(source: Any, token: str) -> tuple[str, dict[str, Any]]:
        try:
            claims = authority.jwt.decode(token, options={"verify_signature": False})
        except authority.jwt.InvalidTokenError as exc:
            raise authority.UnverifiedRecordError("it is no signed statement") from exc
        return str(authority.jwt.get_unverified_header(token).get("kid")), claims

    authority._genuine = as_it_says


@without(
    "T126", "what finance has said once counts for every later question",
    "unit/records/test_authority.py::test_what_is_no_word_of_the_authority",
    "integration/test_financial_authority.py::test_yesterdays_word_of_finance_is_not_todays",
)  # fmt: skip
def _() -> None:
    authority.hmac = SimpleNamespace(compare_digest=lambda *both: True)  # type: ignore[assignment]


@without(
    "T126", "anybody on the way can say that finance has authorized nothing",
    "unit/records/test_authority.py::test_a_404_without_a_signature_says_nothing",
)  # fmt: skip
def _() -> None:  # a second one stands behind it: since ADR-0027 such an answer has to prove itself as well
    authority.FinancialAuthorities.says_absent = lambda self, payload: True


@without(
    "T126", "a condition of finance's that the gateway does not know is passed over",
    "unit/records/test_authority.py::test_a_statement_that_does_not_fit_is_no_record",
    "integration/test_financial_authority.py"
    "::test_a_statement_with_a_condition_that_nobody_here_knows_is_not_followed_in_part",
)  # fmt: skip
def _() -> None:
    for part in (authority.Constraints, authority.StatedAuthorization, authority.Statement):
        part.model_config["extra"] = "ignore"
        part.model_rebuild(force=True)


@without(
    "T126", "finance's word about one payment is good for another",
    "unit/records/test_authority.py::test_what_is_no_word_of_the_authority",
    "integration/test_financial_authority.py::test_what_does_not_prove_itself_is_no_word_of_the_authority",
)  # fmt: skip
def _() -> None:
    read = authority.FinancialAuthorities.read
    authority.FinancialAuthorities.read = lambda self, source, record_id, payload, kind: read(
        self, source, str(payload.get("payment")), payload, kind
    )


@without(
    "T126", "a refund runs when finance does not answer",
    "unit/policy/test_workflows.py::test_i28_only_the_financial_authority_spares_a_refund_a_person",
    "integration/test_financial_authority.py::test_without_finances_word_a_person_decides_and_its_word_voids_that",
    "integration/test_financial_authority.py::test_no_failure_of_the_authority_lets_a_refund_run_or_fail_for_good",
)  # fmt: skip
def _() -> None:
    yes = {"verdict": engine.CONFIRMED, "effect": Decision.ALLOW, "unmet": ()}
    _answers_instead(
        lambda answer: (
            replace(answer, **yes)
            if answer.question in document.AUTHORIZING and answer.verdict != engine.REFUTED
            else answer
        )
    )
    facts = service.trusted_facts
    service.trusted_facts = lambda found: (
        None if (known := facts(found)) is None else replace(known, missing=frozenset())
    )


@without(
    "T126", "whoever may register tools may say who the financial authority is",
    "integration/test_financial_authority.py::test_who_registers_tools_cannot_name_the_authority",
)  # fmt: skip
def _() -> None:
    definitions.has_permission = lambda roles, permission: True


@without(
    "T126", "a tool of an agent may lead to where finance decides",
    "integration/test_financial_authority.py::test_no_tool_of_an_agent_leads_to_the_authority",
    "integration/test_financial_authority.py::test_an_authority_that_agents_can_already_change_is_none",
)  # fmt: skip
def _() -> None:
    definitions.changes_at = lambda connector, side_effect: None


@without(
    "T126", "the financial authority may be the support desk itself",
    "unit/records/test_authority.py::test_the_authority_is_no_part_of_the_support_desk",
    "integration/test_financial_authority.py::test_the_authority_is_no_part_of_the_support_desk",
)  # fmt: skip
def _() -> None:
    records._check_independence = lambda sources: None


@without(
    "T126", "what finance has signed is not kept, so nobody can check it later",
    "integration/test_financial_authority.py"
    "::test_what_finance_signed_is_kept_with_the_call_and_can_be_checked_by_others",
)  # fmt: skip
def _() -> None:
    service.proofs = lambda found: {}


@without(
    "T126", "an update takes away what a policy went by, and says nothing",
    "integration/test_outdated_policies.py::test_an_operator_hears_which_policies_have_parts_without_effect",
    "integration/test_financial_authority.py::test_after_an_update_people_decide_until_an_authority_is_connected",
)  # fmt: skip
def _() -> None:
    document.PolicyDocument.outdated = lambda self: []


# --- RR-42: what a decision rests on is of now, and still so when the operation is sent (ADR-0027) ---


@without(
    "T113", "an answer counts however old it is",
    "integration/test_record_sources.py::test_without_a_reliable_record_nothing_is_refunded",
    "integration/test_record_sources.py::test_an_answer_from_another_time_counts_for_nothing",
)  # fmt: skip
def _() -> None:
    lookups.dated = lambda answer, now, took, *, repeats=False: now


@without(
    "T113", "an answer counts although it says itself that a cache has kept it",
    "unit/gateway/test_lookups.py::test_what_a_cache_has_kept_is_none_whatever_else_it_shows",
)  # fmt: skip
def _() -> None:
    connectors.Answer.kept_by_a_cache = property(lambda self: False)  # type: ignore[assignment]


@without(
    "T127", "an old copy with the date of now passes for a new answer",
    "unit/gateway/test_lookups.py::test_the_same_answer_twice_is_an_old_one_the_second_time",
    "integration/test_evidence_freshness.py::test_an_old_copy_does_not_pass_for_the_record",
)  # fmt: skip
def _() -> None:
    ask = lookups.ask

    async def as_if_for_the_first_time(*asked: Any) -> Any:
        return await ask(*asked[:5])

    lookups.ask = as_if_for_the_first_time


@without(
    "T127", "a company's own service answers with what it has kept from another question",
    "unit/gateway/test_lookups.py::test_a_service_that_can_repeats_the_value_of_each_question",
    "integration/test_evidence_freshness.py::test_an_old_copy_of_a_customer_record_answers_another_question",
)  # fmt: skip
def _() -> None:
    generic.JsonRecords.opened = lambda self, source, payload, asked: (payload, {})


@without(
    "T127", "a record that shows nothing but a date lets a refund run by itself",
    "integration/test_evidence_freshness.py"
    "::test_answers_that_show_nothing_but_a_date_leave_it_to_a_person",
    "integration/test_evidence_freshness.py::test_a_record_of_the_company_s_own_has_to_repeat_the_question",
    "integration/test_trusted_records.py"
    "::test_what_another_company_performs_needs_a_record_that_shows_it_is_of_now",
)  # fmt: skip
def _() -> None:
    evaluate = engine.evaluate

    def as_if_shown(inp: Any, *rest: Any) -> Any:
        facts = None if inp.facts is None else replace(inp.facts, unproven=frozenset())
        return evaluate(replace(inp, facts=facts), *rest)

    engine.evaluate = service.evaluate = as_if_shown


@without(
    "T127", "what changes after the decision goes unnoticed: the records are read once",
    "integration/test_evidence_freshness.py::test_a_change_right_after_the_first_answer_stops_the_refund",
    "integration/test_evidence_freshness.py::test_a_customer_who_is_blocked_at_the_last_moment_gets_nothing",
    "integration/test_evidence_freshness.py"
    "::test_a_person_s_approval_does_not_outlive_what_it_was_given_for",
    "integration/test_evidence_freshness.py::test_a_record_that_cannot_be_read_again_stops_the_refund",
    "integration/test_evidence_freshness.py"
    "::test_an_agent_that_performs_the_operation_itself_gets_a_receipt_for_what_is_true_now",
    "integration/test_trusted_records.py::test_what_the_record_said_a_moment_ago_pays_nothing",
)  # fmt: skip
def _() -> None:
    async def taken_as_confirmed(self: Any, principal: Any, decided: Any, *rest: Any) -> None:
        decided.confirmed_at = decided.decided_at

    service.GatewayService._confirm = taken_as_confirmed


@without(
    "T127", "the records are read again, and nobody compares them with what was decided on",
    "integration/test_evidence_freshness.py"
    "::test_a_record_that_says_something_else_stops_a_call_that_the_policy_would_let_pass",
    "integration/test_trusted_records.py::test_what_the_record_said_a_moment_ago_pays_nothing",
)  # fmt: skip
def _() -> None:
    confirm = service.GatewayService._confirm

    async def whatever_it_says(self: Any, principal: Any, decided: Any, basis: Any, call: Any) -> None:
        ask = self._ask_records

        async def with_the_same_digest(*asked: Any) -> Any:
            facts, found = await ask(*asked)
            return facts and replace(facts, sha256=basis.inp.facts.sha256), found

        self._ask_records = with_the_same_digest
        try:
            await confirm(self, principal, decided, basis, call)
        finally:
            del self._ask_records

    service.GatewayService._confirm = whatever_it_says


@without(
    "T127", "what an operator stops, or what runs out, after the decision is sent all the same",
    "integration/test_evidence_freshness.py"
    "::test_whatever_an_operator_stops_after_the_decision_is_not_sent",
    "integration/test_evidence_freshness.py"
    "::test_an_authorization_that_runs_out_after_the_decision_is_not_used",
)  # fmt: skip
def _() -> None:
    async def still_allowed(*args: Any) -> None:
        return None

    service.GatewayService._still_allowed = still_allowed


@without(
    "T127", "a refund is sent however long ago its records were confirmed",
    "unit/gateway/test_connectors.py::test_nothing_is_sent_once_the_time_for_it_is_over",
    "integration/test_evidence_freshness.py::test_a_refund_that_does_not_leave_in_time_does_not_leave",
)  # fmt: skip
def _() -> None:
    send = connectors.ConnectorRegistry._send

    async def whenever(self: Any, *given: Any, **how: Any) -> Any:
        late = [
            replace(x, send_before=None) if isinstance(x, connectors.ExecutionContext) else x for x in given
        ]
        return await send(self, *late, **how)

    connectors.ConnectorRegistry._send = whenever


@without(
    "T127", "two operations on one payment run at the same time, each by what was true before the other",
    "integration/test_evidence_freshness.py"
    "::test_an_operation_in_doubt_holds_up_every_other_one_on_its_payment",
)  # fmt: skip
def _() -> None:
    service.one_name = lambda found: None


@without(
    "T127", "the second question about a record carries the same receipt as the first",
    "unit/test_crypto.py::test_no_receipt_is_like_another",
)  # fmt: skip
def _() -> None:
    receipts.secrets = SimpleNamespace(token_urlsafe=lambda size: "0")  # type: ignore[assignment]


@without(
    "T127", "after an update a person has to decide on a tool's every call, and nobody is told",
    "integration/test_outdated_policies.py"
    "::test_an_operator_hears_which_tools_no_longer_go_by_themselves",
)  # fmt: skip
def _() -> None:
    outdated.never_current = lambda config, connector: frozenset()


# --- RR-39 to RR-42, continued: whose word counts, and who is told what ---


@without(
    "T113", "any 404 is the provider's word that there is no such record",
    "unit/records/test_stripe.py::test_which_404_says_that_there_is_no_such_payment",
    "integration/test_record_sources.py::test_without_a_reliable_record_nothing_is_refunded",
)  # fmt: skip
def _() -> None:
    stripe.StripePayments.says_absent = intercom.IntercomTickets.says_absent = lambda self, payload: True


@without(
    "T113", "an administrator can name any server as the payment provider",
    "unit/records/test_sources.py::test_only_the_operator_can_allow_another_host",
    "integration/test_record_sources.py::test_a_configuration_that_would_not_be_safe_is_refused",
    "integration/test_record_sources.py::test_a_host_that_the_operator_no_longer_allows_is_not_asked",
)  # fmt: skip
def _() -> None:
    records._check_host = lambda *args: None


@without(
    "T114", "a credential goes wherever the definition of a tool says",
    "integration/test_integrations.py::test_a_tool_cannot_carry_a_credential_to_another_host",
    "integration/test_integrations.py::test_a_check_cannot_carry_a_credential_to_a_host_of_ones_choice",
)  # fmt: skip
def _() -> None:
    bound = credentials.secret_resolver

    def unbound(services: Any, tenant_id: Any) -> Any:
        resolve = bound(services, tenant_id)
        hosts = select(ConnectorSecret.hosts)

        async def anywhere(name: str, host: str) -> str:
            async with services.db.tenant_tx(tenant_id) as tx:
                meant = (await tx.execute(hosts.where(ConnectorSecret.name == name))).scalar_one_or_none()
            return str(await resolve(name, meant[0] if meant else host))

        return anywhere

    service.secret_resolver = outcomes.secret_resolver = integrations.secret_resolver = unbound


@without(
    "T114", "a key that can do everything is used all the same",
    "unit/records/test_stripe.py::test_only_a_restricted_key_of_the_right_mode_is_used",
    "integration/test_record_sources.py::test_a_key_that_can_do_more_than_read_is_never_used",
    "integration/test_integrations.py::test_a_key_that_can_do_everything_makes_no_refund",
)  # fmt: skip
def _() -> None:
    stripe.StripePayments.secret_problem = lambda self, source, secret: None
    stripe.StripePayments.acting_problem = lambda self, secret: None


@without(
    "T133", "a refund that a provider puts before somebody of its own counts as refused",
    "unit/gateway/test_connectors.py::test_an_operation_that_another_company_puts_before_somebody_is_not_off",
    "integration/test_record_sources.py"
    "::test_a_refund_that_stripe_puts_before_somebody_is_neither_made_nor_refused",
)  # fmt: skip
def _() -> None:
    connectors.left_open = lambda payload: None


@without(
    "T133", "another company's answer that cannot be read counts as a refusal",
    "unit/gateway/test_connectors.py::test_another_companys_refusal_that_cannot_be_read_may_be_no_refusal",
)  # fmt: skip
def _() -> None:
    connectors._refused_for_good = lambda answer: None


@without(
    "T115", "another company is told what a service of our own is told",
    "integration/test_record_sources.py::test_another_company_learns_nothing_about_ours",
)  # fmt: skip
def _() -> None:
    send = connectors.ConnectorRegistry._send

    async def with_everything(self: Any, config: Any, *rest: Any) -> Any:
        return await send(self, {**config, "third_party": False}, *rest)

    connectors.ConnectorRegistry._send = with_everything


@without(
    "RR-42", "an approval stands although the records have changed since",
    "integration/test_record_sources.py::test_an_approval_is_void_when_a_record_changes",
)  # fmt: skip
def _() -> None:
    lookups.arguments_sha256 = lambda said: "0" * 64


@without(
    "T117", "a replay takes a masked value for what was there",
    "unit/test_replay.py::test_a_policy_that_looks_at_masked_values_gets_no_answer",
)  # fmt: skip
def _() -> None:
    snapshot.hidden = lambda recorded: frozenset()


@without(
    "T117", "past work is judged by the records of today",
    "unit/test_replay.py::test_a_refund_of_last_week_is_judged_by_the_records_of_last_week",
)  # fmt: skip
def _() -> None:
    before = replay.record_before
    replay.record_before = lambda configured, name, payload, at: before(configured, name, payload, 10**11)


# --- RR-7: people sign in at their company's identity provider ---


@without(
    "T122", "a provider's answer counts in any browser that has begun a sign-in",
    "integration/test_sso.py::test_a_sign_in_belongs_to_the_browser_that_began_it",
)  # fmt: skip
def _() -> None:
    finish = sso.finish

    async def whichever(services: Any, *, cookie: str, answer: Any, **rest: Any) -> Any:
        state = sso.Transaction.unseal(services, cookie).state
        return await finish(services, cookie=cookie, answer={**answer, "state": state}, **rest)

    sso.finish = whichever


@without(
    "T122", "a genuine token counts, whichever sign-in it was made for",
    "unit/test_sso.py::test_an_id_token_is_for_this_sign_in",
    "integration/test_sso.py::test_a_token_that_was_not_made_for_this_sign_in_is_refused",
    "integration/test_sso.py::test_a_code_from_another_sign_in_is_of_no_use",
)  # fmt: skip
def _() -> None:
    sso.check_id_token = lambda claims, **expected: None


@without(
    "T122", "an e-mail address opens the account with that address, whoever vouches for it",
    "unit/test_sso.py::test_an_address_counts_only_if_the_provider_vouches_for_it_in_a_named_domain",
    "integration/test_sso.py::test_an_address_that_nobody_vouches_for_opens_no_account",
    "integration/test_sso.py::test_an_address_in_a_domain_that_was_not_named_opens_no_account",
)  # fmt: skip
def _() -> None:
    sso.verified_address = lambda provider, claims: True


@without(
    "T122", "a session outlives the way in that it began with",
    "unit/test_sso.py::test_a_session_is_good_for_as_long_as_its_way_in_is_open",
    "integration/test_sso.py::test_without_passwords_the_provider_is_the_only_way_in",
    "integration/test_sso.py::test_another_provider_starts_without_the_sessions_of_the_last",
)  # fmt: skip
def _() -> None:
    users.way_in_open = lambda method, user, provider: True


@without(
    "T122", "the provider can take the role from the last administrator",
    "integration/test_sso.py::test_a_mistake_in_the_mapping_leaves_the_last_administrator",
    "integration/test_sso.py::test_of_two_administrators_who_lose_the_role_together_one_keeps_it",
)  # fmt: skip
def _() -> None:
    async def surely(tx: Any) -> bool:
        return True

    sso.an_admin_is_left = surely


# --- T128 to T131: evaluations of a company's past work ---


@without(
    "T128", "the names of a company's customers are taken with its refunds, and kept",
    "integration/test_shadow.py::test_names_are_refused_and_not_repeated",
)  # fmt: skip
def _() -> None:
    known = shadow_api.BY_NAME.items()
    shadow_api.BY_NAME = {name: replace(column, names=None) for name, column in known}


@without(
    "T128", "an evaluation stays until somebody deletes it",
    "integration/test_shadow.py::test_an_evaluation_ends",
)  # fmt: skip
def _() -> None:
    async def for_years(tx: Any, tenant_id: Any) -> timedelta:
        return timedelta(days=3650)

    shadow_api._window = for_years


@without(
    "T129", "an organization that only evaluates can connect its systems and agents",
    "integration/test_shadow.py::test_an_organization_that_only_evaluates_can_connect_nothing",
)  # fmt: skip
def _() -> None:
    deps.EVALUATION = SimpleNamespace(issuperset=lambda permissions: True)


@without(
    "T130", "what an export does not say counts as if it were in order",
    "unit/test_shadow.py::test_what_the_export_does_not_say_is_neither_a_refusal_nor_a_success",
)  # fmt: skip
def _() -> None:
    judged = verdicts.Stage._verdict

    def hopeful(self: Any, result: Any, facts: Any) -> Any:
        found = judged(self, result, facts)
        return verdicts.Verdict(verdicts.RUNS) if found.verdict == verdicts.UNSAID else found

    verdicts.Stage._verdict = hopeful


@without(
    "T130", "the rules for a tool that is called the same by chance decide on the refunds",
    "unit/test_shadow.py::test_rules_for_another_tool_that_is_called_the_same_do_not_count",
)  # fmt: skip
def _() -> None:
    verdicts.tool_name = lambda base: "payments.refund"


@without(
    "T131", "what somebody calls an evaluation is code in the page that others open",
    "unit/test_shadow.py::test_the_page_runs_nothing_and_loads_nothing",
)  # fmt: skip
def _() -> None:
    shadow_files.escape = str


# --- T132: the audit key can be changed, and the old one is good for nothing then ---


def in_the_database(statement: str) -> None:
    """From here on the migrations of the test database are followed by one more statement of its owner."""
    run = conftest.subprocess.run

    async def execute() -> None:
        owner = await asyncpg.connect(conftest.TEST_DB_OWNER_URL.replace("+asyncpg", ""))
        await owner.execute(statement)
        await owner.close()

    def and_then(args: list[str], **how: Any) -> Any:
        done = run(args, **how)
        if args[-2:] == ["upgrade", "head"]:
            asyncio.run(execute())
        return done

    conftest.subprocess = SimpleNamespace(run=and_then)


@without(
    "T132", "the database takes an entry under a version of the key that was replaced",
    "integration/test_audit_key.py::test_the_database_refuses_an_entry_under_another_version",
)  # fmt: skip
def _() -> None:
    in_the_database("DROP TRIGGER audit_log_key_in_use ON audit_log")


@without(
    "T132", "the application can say which version of the key a trail is under",
    "integration/test_audit_key.py::test_the_application_cannot_move_a_trail_to_another_version",
)  # fmt: skip
def _() -> None:
    in_the_database("GRANT UPDATE, DELETE ON audit_chain_heads TO honeybee_app")


@without(
    "T132", "a process without the version of the key that a trail is under goes on with the one it has",
    "integration/test_audit_key.py::test_a_process_without_the_new_version_can_record_nothing_and_so_does_nothing",
)  # fmt: skip
def _() -> None:
    class Whichever(dict[int, bytes]):
        def __contains__(self, version: object) -> bool:
            return True

        def __missing__(self, version: int) -> bytes:
            return self[max(self)]

    begin = audit.AuditLogger.__init__

    def with_any(self: Any, keys: dict[int, bytes]) -> None:
        begin(self, keys)
        self._keys = Whichever(keys)

    audit.AuditLogger.__init__ = with_any


@without(
    "T132", "a trail may go back to a version of the key that was replaced, and end there",
    "integration/test_audit_key.py::test_the_past_cannot_be_rewritten_with_the_old_version_of_the_key",
    "integration/test_audit_key.py::test_a_trail_that_was_taken_back_is_not_moved_again_unless_somebody_names_it",
)  # fmt: skip
def _() -> None:
    verify = audit.AuditLogger.verify

    async def lenient(self: Any, session: Any, tenant_id: Any) -> Any:
        found = await verify(self, session, tenant_id)
        return replace(found, ok=True, error=None) if found.error in ("key_went_back", "older_key") else found

    audit.AuditLogger.verify = lenient


@without(
    "T132", "a trail that somebody has cut off is moved to the new key like any other",
    "integration/test_audit_key.py::test_a_trail_that_was_taken_back_is_not_moved_again_unless_somebody_names_it",
)  # fmt: skip
def _() -> None:
    key_change = audit.key_change

    async def never_before(*args: Any) -> tuple[int | None, bool]:
        return (await key_change(*args))[0], False

    trails.key_change = never_before


@without(
    "T132", "whoever insists goes back to a version that breaks the audit trail",
    "unit/test_update_script.py::test_nobody_can_want_a_version_that_would_break_the_audit_trail",
)  # fmt: skip
def _() -> None:
    in_script("update.sh", ('[ "$status" -ne 3 ] ||', "true ||"))


# --- RR-33: backups, restores, updates and the way back ---


def in_script(name: str, *changes: tuple[str, str]) -> None:
    """From here on the tests run a copy of ``deploy/`` in which one script says something else."""
    copy = Path(tempfile.mkdtemp(prefix="honeybee-without-")) / "deploy"
    atexit.register(shutil.rmtree, copy.parent)
    shutil.copytree(conftest.DEPLOY_DIR, copy, ignore=shutil.ignore_patterns("secrets", "backups"))
    script = copy / name
    text = script.read_text("utf-8")
    for old, new in changes:
        if text.count(old) != 1:
            sys.exit(f"{name} does not have this once: {old}")
        text = text.replace(old, new)
    script.write_text(text, "utf-8")
    conftest.DEPLOY_DIR = copy


@without(
    "T123", "a backup counts if it can be decrypted, whoever has made or changed it",
    "unit/test_backup_encryption.py::test_a_backup_that_the_server_did_not_make_is_refused",
    "unit/test_backup_encryption.py::test_a_backup_that_was_changed_or_cut_off_is_refused",
    "integration/test_backup.py::test_a_backup_from_somebody_else_never_reaches_the_database",
)  # fmt: skip
def _() -> None:
    in_script("backup/crypt.sh", ('if [ -n "$wrong" ]; then', "if false; then"))


@without(
    "T123", "a backup counts although nobody has signed it",
    "unit/test_backup_encryption.py::test_a_backup_that_the_server_did_not_make_is_refused",
)  # fmt: skip
def _() -> None:
    in_script("backup/crypt.sh", ('| grep -F "$signers") || wrong=yes', "| tail -n 1)"))


@without(
    "T123", "a restore begins before it has seen the whole backup",
    "integration/test_backup.py::test_a_backup_from_somebody_else_never_reaches_the_database",
)  # fmt: skip
def _() -> None:
    in_script("backup/restore.sh", ("  decrypted > /dev/null\n", ""))


@without(
    "T124", "a restored database goes into use as it is",
    "integration/test_backup.py::test_a_restored_deployment_waits_until_somebody_has_looked_at_what_the_backup_does_not_know",
)  # fmt: skip
def _() -> None:
    in_script(
        "backup/restore.sh",
        ('ops after-restore --database "$restored"', "ops --help > /dev/null"),
        (" --made-safe", ""),
    )


@without(
    "T124", "nobody looks whether a restored database keeps tenants apart and the audit log unchanged",
    "integration/test_backup.py::test_a_database_that_the_gateway_cannot_rely_on_is_not_accepted",
)  # fmt: skip
def _() -> None:
    async def fine(database: Any) -> Any:
        return restore.Check("isolation", True, {})

    restore._isolation = fine


@without(
    "T124", "nobody looks whether the secrets in a restored database can be read",
    "integration/test_backup.py::test_a_database_without_its_keys_is_not_accepted",
)  # fmt: skip
def _() -> None:
    async def none(tx: Any, tenant_id: Any) -> list[Any]:
        return []

    restore.stored_secrets = none


@without(
    "T125", "an update that does not become healthy stays",
    "unit/test_update_script.py::test_a_version_that_does_not_become_healthy_is_taken_back",
    "unit/test_update_script.py::test_what_runs_is_kept_and_not_what_was_built_last",
)  # fmt: skip
def _() -> None:
    in_script("update.sh", ("if ./gen-secrets.sh && start; then", "if ./gen-secrets.sh; start || true; then"))


@without(
    "T125", "going back does not ask what an older version ignores",
    "unit/test_update_script.py::test_going_back_stops_where_it_would_open_a_door",
)  # fmt: skip
def _() -> None:
    in_script("update.sh", ('|| [ "$anyway" = yes ] ||', "|| true ||"))


@without(
    "T125", "nobody is told which protections an older version ignores",
    "integration/test_rollback.py::test_what_an_older_version_would_ignore_is_said_before_going_back",
)  # fmt: skip
def _() -> None:
    rollback.LOSSES = ()


@without(
    "T125", "a process says it is ready with a database that it cannot work with",
    "integration/test_app_hardening.py::test_a_process_is_ready_only_with_a_schema_that_it_can_work_with",
)  # fmt: skip
def _() -> None:
    app.schema_state = lambda revision: "ok"


# --- Running them ---


PASSED, NOTICED = "passed", "noticed"
HERE = Path(__file__).resolve()


def is_telling(error: Any) -> bool:
    """The test found that the platform did something else than it should: an assertion does not hold,
    nothing was raised where an error is due, or an answer lacks what a refusal has. An error in the
    platform, or in a replacement above, would show nothing."""
    raised_in = Path(error.traceback[-1].path)
    if raised_in == HERE or raised_in.is_relative_to(HERE.parents[1] / "src"):
        return False
    return error.typename in ("AssertionError", "Failed", "KeyError")


class Results:
    """A pytest plugin: what became of each case of a test."""

    def __init__(self) -> None:
        self.found: dict[str, list[str]] = defaultdict(list)

    @pytest.hookimpl(wrapper=True)
    def pytest_runtest_makereport(self, item: Any, call: Any) -> Any:
        report = yield
        if call.excinfo is not None:
            telling = call.when == "call" and is_telling(call.excinfo)
            result = NOTICED if telling else f"{call.when}: {call.excinfo.exconly()}"
            self.found[item.nodeid.partition("[")[0]].append(result)
        elif call.when == "call":
            self.found[item.nodeid.partition("[")[0]].append(PASSED)
        return report


def run(tests: tuple[str, ...]) -> dict[str, list[str]]:
    results = Results()
    options = ["-q", "-p", "no:cacheprovider", "--no-header", "--no-summary", "--tb=no"]
    pytest.main([*options, *(f"tests/{t}" for t in tests)], plugins=[results])
    return dict(results.found)


def in_a_process(*which: str) -> dict[str, list[str]]:
    env = {**os.environ, "HONEYBEE_REQUIRE_DB_TESTS": "1", "HONEYBEE_BACKGROUND_TASKS_ENABLED": "false"}
    env.pop("HONEYBEE_ENV", None)
    done = subprocess.run(  # noqa: S603 (this file, with a number)
        [sys.executable, "-m", "tests.without_safeguards", *which], env=env, capture_output=True, text=True
    )
    if done.returncode:
        sys.exit(f"{which} ended with {done.returncode}:\n{done.stdout}\n{done.stderr}")
    found: dict[str, list[str]] = json.loads(done.stdout.splitlines()[-1])
    return found


def about(text: str) -> list[int]:
    """The numbers of the safeguards whose risk or description contains the text."""
    return [n for n, s in enumerate(SAFEGUARDS) if text.lower() in f"{s.risk}: {s.without}".lower()]


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m tests.without_safeguards", description=__doc__)
    parser.formatter_class = argparse.RawDescriptionHelpFormatter
    parser.add_argument("--only", default="", help="safeguards whose risk or description contains this text")
    parser.add_argument("--without", type=int, help=argparse.SUPPRESS)  # one of them, in a process of its own
    parser.add_argument("--with-everything", action="store_true", help=argparse.SUPPRESS)  # the same tests
    args = parser.parse_args()
    if args.without is not None:
        SAFEGUARDS[args.without].remove()
        print("\n" + json.dumps(run(SAFEGUARDS[args.without].tests)))
        return 0
    chosen = about(args.only)
    named = tuple({t: 0 for n in chosen for t in SAFEGUARDS[n].tests})
    if args.with_everything:
        print("\n" + json.dumps(run(named)))
        return 0
    if not chosen:
        parser.error(f"no safeguard is described with {args.only!r}")
    everything = in_a_process("--with-everything", "--only", args.only)
    broken = [t for t, found in everything.items() if set(found) != {PASSED}]
    if broken or len(everything) != len(named):
        sys.exit(f"these have to pass first: {broken or 'some tests were not found'}")
    print(f"All {len(named)} tests pass with everything in place.\n")
    missed = 0
    for n in chosen:
        safeguard = SAFEGUARDS[n]
        found = in_a_process("--without", str(n))
        print(f"{safeguard.risk}: {safeguard.without}")
        for test in safeguard.tests:
            results = found.get(f"tests/{test}", [])
            ok = NOTICED in results and set(results) <= {PASSED, NOTICED}
            missed += not ok
            cases = f"{results.count(NOTICED)} of {len(results)}"
            print(f"  {'fails' if ok else 'NOT NOTICED'} ({cases}): {test}")
            if not ok:
                print(f"    {results}")
    print(f"\n{len(chosen)} safeguards removed one at a time; tests that did not notice: {missed}")
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
