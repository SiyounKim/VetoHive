"""Detection orchestration: runs detectors with error isolation and timing.

A detector that raises does not abort the request and does not reduce risk: the error is
recorded on the assessment (and surfaced as an event) and the remaining detectors still run.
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
from honeybee.detection.injection import PromptInjectionDetector
from honeybee.detection.memory import MemoryPoisoningDetector
from honeybee.detection.ml import LogisticModel, MLInjectionDetector
from honeybee.detection.toolrisk import ToolCallRiskDetector

log = logging.getLogger("honeybee.detection")


class AsyncDetector(Protocol):
    name: str

    async def scan_async(self, value: Any, ctx: DetectionContext) -> Sequence[Finding]: ...


class DetectionEngine:
    def __init__(
        self,
        detectors: Sequence[Detector],
        async_detectors: Sequence[AsyncDetector] = (),
        *,
        async_timeout_seconds: float = 4.0,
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
                findings.extend(det.scan(value, ctx))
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
                return det.name, out, None, (time.perf_counter() - start) * 1000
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

    def scan_behavior(self, snapshot: BehaviorSnapshot, ctx: DetectionContext) -> RiskAssessment:
        start = time.perf_counter()
        findings = tuple(self.anomaly.scan(snapshot, ctx))
        return RiskAssessment(
            findings, (), {self.anomaly.name: round((time.perf_counter() - start) * 1000, 3)}
        )


def build_default_engine(
    *,
    ml_model: LogisticModel | None = None,
    use_ml: bool = True,
    async_detectors: Sequence[AsyncDetector] = (),
    extra: Sequence[Detector] = (),
    async_timeout_seconds: float = 4.0,
) -> DetectionEngine:
    detectors: list[Detector] = [
        PromptInjectionDetector(),
        SensitiveDataDetector(),
        ToolCallRiskDetector(),
        MemoryPoisoningDetector(),
    ]
    if use_ml:
        model = ml_model or LogisticModel.load()
        if model is not None:
            detectors.append(MLInjectionDetector(model))
    detectors.extend(extra)
    return DetectionEngine(detectors, async_detectors, async_timeout_seconds=async_timeout_seconds)
