"""Detection orchestration: runs detectors with error isolation and timing.

A detector that raises does not abort the request and does not reduce risk: the error is
recorded on the assessment (and surfaced as an event) and the remaining detectors still run.

Every finding passes through here, so this is also where what it quotes is masked (T15).
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Sequence
from typing import Any, Protocol

from honeybee.detection.anomaly import BehaviorAnomalyDetector, BehaviorSnapshot
from honeybee.detection.base import DetectionContext, Detector, Finding, RiskAssessment
from honeybee.detection.dlp import SensitiveDataDetector
from honeybee.detection.excerpts import without_secrets
from honeybee.detection.injection import PromptInjectionDetector
from honeybee.detection.memory import MemoryPoisoningDetector
from honeybee.detection.ml import LogisticModel, MLInjectionDetector
from honeybee.detection.normalize import WINDOW_OVERLAP, flatten_text, text_windows
from honeybee.detection.toolrisk import ToolCallRiskDetector

log = logging.getLogger("honeybee.detection")

# Upper bound for full-length scanning; request and connector size limits are far below it.
MAX_FULL_SCAN_CHARS = 4_000_000

ASYNC_TIMEOUT_SECONDS = 4.0


class AsyncDetector(Protocol):
    name: str

    async def scan_async(self, value: Any, ctx: DetectionContext) -> Sequence[Finding]: ...


class DetectionEngine:
    def __init__(
        self,
        detectors: Sequence[Detector],
        async_detectors: Sequence[AsyncDetector] = (),
        *,
        async_timeout_seconds: float = ASYNC_TIMEOUT_SECONDS,
    ):
        self.detectors = list(detectors)
        self.async_detectors = list(async_detectors)
        self.async_timeout = async_timeout_seconds
        self.anomaly = BehaviorAnomalyDetector()

    def add(self, detector: Detector) -> None:
        self.detectors.append(detector)

    @property
    def names(self) -> list[str]:
        return [d.name for d in self.detectors] + [d.name for d in self.async_detectors]

    def scan(self, value: Any, ctx: DetectionContext) -> RiskAssessment:
        findings: list[Finding] = []
        errors: list[str] = []
        elapsed: dict[str, float] = {}
        for det in self.detectors:
            start = time.perf_counter()
            try:
                findings.extend([without_secrets(f) for f in det.scan(value, ctx)])
            except Exception as exc:  # detector isolation: one failing detector must not stop the rest
                log.exception("detector %s failed", det.name)
                errors.append(f"{det.name}:{type(exc).__name__}")
            elapsed[det.name] = round((time.perf_counter() - start) * 1000, 3)
        return RiskAssessment(tuple(findings), tuple(errors), elapsed)

    async def scan_async(self, value: Any, ctx: DetectionContext) -> RiskAssessment:
        result = self.scan(value, ctx)
        if not self.async_detectors:
            return result

        async def run(det: AsyncDetector) -> tuple[str, Sequence[Finding] | None, str | None, float]:
            start = time.perf_counter()
            try:
                out = await asyncio.wait_for(det.scan_async(value, ctx), timeout=self.async_timeout)
                masked = [without_secrets(f) for f in out]
                return det.name, masked, None, (time.perf_counter() - start) * 1000
            except Exception as exc:  # noqa: BLE001 - fail-safe: no findings, recorded error
                return (
                    det.name,
                    None,
                    f"{det.name}:{type(exc).__name__}",
                    (time.perf_counter() - start) * 1000,
                )

        extra_findings: list[Finding] = []
        extra_errors: list[str] = []
        timings: dict[str, float] = {}
        for name, out, err, ms in await asyncio.gather(*(run(d) for d in self.async_detectors)):
            timings[name] = round(ms, 3)
            if err:
                extra_errors.append(err)
            elif out:
                extra_findings.extend(out)
        return result.merged(RiskAssessment(tuple(extra_findings), tuple(extra_errors), timings))

    async def scan_full_async(
        self, value: Any, ctx: DetectionContext, *, max_chars: int = MAX_FULL_SCAN_CHARS
    ) -> RiskAssessment:
        """:meth:`scan_async`, then the deterministic detectors over everything it did not reach.

        Detectors read what :func:`flatten_text` yields by default: at most ``MAX_SCAN_CHARS``
        characters from at most 10,000 strings. Without this, padding (one long string, or many
        short ones) could push an injection or a secret past them. Asynchronous detectors (the
        LLM classifier) only see the first window: an optional extra layer with its own limit.
        """
        result = await self.scan_async(value, ctx)
        covered = len(flatten_text(value))  # a prefix of the full flattening
        text = flatten_text(value, limit=max_chars, max_nodes=max_chars)
        if len(text) <= covered:
            return result
        seen = list(result.findings)
        extra: list[Finding] = []
        errors: list[str] = []
        for chunk in text_windows(text[max(0, covered - WINDOW_OVERLAP) :]):
            part = self.scan(chunk, ctx)
            errors.extend(e for e in part.detector_errors if e not in errors)
            for finding in part.findings:
                if finding not in seen:  # the same match seen again through an overlap
                    seen.append(finding)
                    extra.append(finding)
        return result.merged(RiskAssessment(tuple(extra), tuple(errors)))

    def scan_behavior(self, snapshot: BehaviorSnapshot, ctx: DetectionContext) -> RiskAssessment:
        start = time.perf_counter()
        findings = tuple(self.anomaly.scan(snapshot, ctx))
        return RiskAssessment(
            findings, (), {self.anomaly.name: round((time.perf_counter() - start) * 1000, 3)}
        )


def build_default_engine(
    *,
    ml_model: LogisticModel | None = None,
    use_ml: bool = False,
    async_detectors: Sequence[AsyncDetector] = (),
    extra: Sequence[Detector] = (),
    async_timeout_seconds: float = ASYNC_TIMEOUT_SECONDS,
) -> DetectionEngine:
    """The deterministic detectors, plus the local classifier when ``use_ml`` (opt-in).

    With ``use_ml`` and no ``ml_model``, the shipped model is loaded; a missing model file is
    an error rather than a silently weaker engine.
    """
    detectors: list[Detector] = [
        PromptInjectionDetector(),
        SensitiveDataDetector(),
        ToolCallRiskDetector(),
        MemoryPoisoningDetector(),
    ]
    if use_ml:
        model = ml_model or LogisticModel.load()
        if model is None:
            raise FileNotFoundError("the local classifier is enabled but its model file is missing")
        detectors.append(MLInjectionDetector(model))
    detectors.extend(extra)
    return DetectionEngine(detectors, async_detectors, async_timeout_seconds=async_timeout_seconds)
