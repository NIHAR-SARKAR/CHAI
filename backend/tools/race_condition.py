"""Race Condition testing tools module.

Race conditions occur when multiple threads or processes access shared data
concurrently and the outcome depends on the exact timing of their execution.
This module tests for concurrent-request races and time-of-check-to-time-of-use
(TOCTOU) gaps.

Enriches findings with references from:
- research/web_security/README.md (OWASP API6:2023 – Unrestricted Access to Business Flows)
- research/vulnerabilities/README.md (CWE-362, CWE-367)
"""
import logging
import asyncio
from typing import Dict, Any, List
from models.session import Finding
from tools.base import BaseTool
from tools.kb_integration import KbEnrichedMixin

logger = logging.getLogger(__name__)


class RaceConditionTools(BaseTool, KbEnrichedMixin):
    @property
    def tool_name(self) -> str:
        return "race_condition"

    @property
    def description(self) -> str:
        return (
            "Race condition testing (KB-aligned). "
            "Test types: concurrent_request, toctou. "
            "Uses asyncio for coordinated parallel request execution."
        )

    async def run_race_condition(self, session_id: str, target: str, test_type: str = "concurrent_request", **kwargs) -> Dict[str, Any]:
        if test_type == "concurrent_request":
            return await self._run_concurrent_request(session_id, target, **kwargs)
        elif test_type == "toctou":
            return await self._run_toctou(session_id, target, **kwargs)
        else:
            return {"findings": [], "raw": {}, "error": f"Unknown test_type: {test_type}"}

    # ── Concurrent Request Race ─────────────────────────────────────────────

    async def _run_concurrent_request(self, session_id: str, target: str, **kwargs) -> Dict[str, Any]:
        findings = []
        raw = {}
        action_url = kwargs.get("action_url", f"{target}/api/apply-coupon")
        token = kwargs.get("token", "")
        concurrency = kwargs.get("concurrency", 10)
        body_template = kwargs.get("body", '{"code":"SAVE10"}')

        async def _fire():
            cmd = (
                f"curl -s -o /dev/null -w '%{{http_code}}' -X POST {action_url} "
                f"-H 'Content-Type: application/json' "
                f"-H 'Authorization: Bearer {token}' "
                f"-d '{body_template}'"
            )
            return await self._execute(cmd, session_id, timeout=15)

        # Fire all requests as close to simultaneously as possible
        logger.info(f"[RACE] Firing {concurrency} concurrent requests to {action_url}")
        tasks = [asyncio.create_task(_fire()) for _ in range(concurrency)]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        success_codes = ["200", "201", "204"]
        successes = 0
        raw_results = []
        for i, r in enumerate(results):
            if isinstance(r, Exception):
                raw_results.append({"index": i, "error": str(r)})
                continue
            code = r.get("stdout", "").strip() if r.get("returncode") == 0 else "ERR"
            raw_results.append({"index": i, "code": code})
            if code in success_codes:
                successes += 1

        raw["concurrent_results"] = raw_results
        raw["success_count"] = successes
        raw["concurrency"] = concurrency

        # Heuristic: if more successes than expected (e.g., >1 for a single-use coupon), flag race condition
        expected_successes = kwargs.get("expected_successes", 1)
        if successes > expected_successes:
            f = Finding(
                session_id=session_id,
                attack_type="race_condition_concurrent",
                confidence=0.85,
                endpoint=action_url,
                evidence=(
                    f"Race condition suspected: {successes}/{concurrency} concurrent requests succeeded, "
                    f"exceeding expected {expected_successes}. This indicates shared resource state was not atomically protected."
                ),
                status="confirmed",
                cvss_score=6.5,
                severity="medium",
                remediation="Use database-level atomic operations (e.g., SELECT FOR UPDATE, atomic counters) or distributed locks for limited-use resources",
            )
            findings.append(self.enrich_finding(f, attack_type="race_condition_concurrent"))
        elif successes == expected_successes:
            f = Finding(
                session_id=session_id,
                attack_type="race_condition_concurrent",
                confidence=0.7,
                endpoint=action_url,
                evidence=f"Concurrent test returned {successes}/{concurrency} successes, matching expected count. No obvious race detected.",
                status="potential",
                cvss_score=0.0,
                severity="info",
            )
            findings.append(self.enrich_finding(f, attack_type="race_condition_concurrent"))
        else:
            f = Finding(
                session_id=session_id,
                attack_type="race_condition_concurrent",
                confidence=0.6,
                endpoint=action_url,
                evidence=f"Concurrent test returned fewer successes ({successes}/{concurrency}) than expected. Endpoint may have rudimentary rate limiting or locking.",
                status="potential",
                cvss_score=0.0,
                severity="info",
            )
            findings.append(self.enrich_finding(f, attack_type="race_condition_concurrent"))

        return {"findings": [f.model_dump() for f in findings], "raw": raw}

    # ── TOCTOU (Time-of-Check to Time-of-Use) ───────────────────────────────

    async def _run_toctou(self, session_id: str, target: str, **kwargs) -> Dict[str, Any]:
        findings = []
        raw = {}
        action_url = kwargs.get("action_url", f"{target}/api/transfer")
        token = kwargs.get("token", "")
        body = kwargs.get("body", '{"to":"alice","amount":100}')
        delay_seconds = kwargs.get("delay_seconds", 0.5)

        # Step 1: Check pre-condition (read balance)
        balance_url = kwargs.get("balance_url", f"{target}/api/balance")
        check_cmd = f"curl -s -H 'Authorization: Bearer {token}' {balance_url}"
        check_result = await self._execute(check_cmd, session_id, timeout=15)
        raw["check"] = check_result

        # Step 2: Wait to simulate a gap between check and use
        await asyncio.sleep(delay_seconds)

        # Step 3: Perform the action
        use_cmd = (
            f"curl -s -o /dev/null -w '%{{http_code}}' -X POST {action_url} "
            f"-H 'Content-Type: application/json' "
            f"-H 'Authorization: Bearer {token}' "
            f"-d '{body}'"
        )
        use_result = await self._execute(use_cmd, session_id, timeout=15)
        raw["use"] = use_result

        code = use_result.get("stdout", "").strip() if use_result.get("returncode") == 0 else "ERR"

        # Heuristic: if the action succeeded but the pre-check response suggests
        # insufficient balance, we infer a TOCTOU gap. In practice this is hard to
        # confirm without controlling state, so we report it as a methodology
        # finding when the endpoint accepts rapid sequential operations.
        if code in ["200", "201", "204"]:
            f = Finding(
                session_id=session_id,
                attack_type="race_condition_toctou",
                confidence=0.7,
                endpoint=action_url,
                evidence=(
                    f"TOCTOU gap test: action succeeded after a {delay_seconds}s delay between balance check and transfer. "
                    f"If the balance changed during the gap (e.g., via another request), the transfer may have overdrawn. "
                    f"Manual verification with concurrent sessions is recommended."
                ),
                status="potential",
                cvss_score=5.3,
                severity="medium",
                remediation="Perform balance validation and deduction inside a single atomic database transaction; avoid split read-then-write logic",
            )
            findings.append(self.enrich_finding(f, attack_type="race_condition_toctou"))
        else:
            f = Finding(
                session_id=session_id,
                attack_type="race_condition_toctou",
                confidence=0.6,
                endpoint=action_url,
                evidence=f"TOCTOU test: action returned HTTP {code} after delay. No clear TOCTOU gap confirmed.",
                status="potential",
                cvss_score=0.0,
                severity="info",
            )
            findings.append(self.enrich_finding(f, attack_type="race_condition_toctou"))

        return {"findings": [f.model_dump() for f in findings], "raw": raw}
