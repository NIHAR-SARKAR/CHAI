"""Cross-Site Request Forgery (CSRF) testing tools module.

CSRF forces an end user to execute unwanted actions on a web application in
which they are currently authenticated. This module tests token presence,
entropy, and SameSite policy without exploiting user sessions.

Enriches findings with references from:
- research/web_security/README.md (OWASP A01:2021 – Broken Access Control)
- research/vulnerabilities/README.md (CWE-352)
"""
import logging
from typing import Dict, Any, List
from models.session import Finding
from tools.base import BaseTool
from tools.kb_integration import KbEnrichedMixin

logger = logging.getLogger(__name__)


class CsrfTools(BaseTool, KbEnrichedMixin):
    @property
    def tool_name(self) -> str:
        return "csrf"

    @property
    def description(self) -> str:
        return (
            "Cross-Site Request Forgery (CSRF) testing (KB-aligned). "
            "Test types: token_missing, token_predictable, samesite_bypass."
        )

    async def run_csrf(self, session_id: str, target: str, test_type: str = "token_missing", **kwargs) -> Dict[str, Any]:
        if test_type == "token_missing":
            return await self._run_token_missing(session_id, target, **kwargs)
        elif test_type == "token_predictable":
            return await self._run_token_predictable(session_id, target, **kwargs)
        elif test_type == "samesite_bypass":
            return await self._run_samesite_bypass(session_id, target, **kwargs)
        else:
            return {"findings": [], "raw": {}, "error": f"Unknown test_type: {test_type}"}

    # ── Token Missing ───────────────────────────────────────────────────────

    async def _run_token_missing(self, session_id: str, target: str, **kwargs) -> Dict[str, Any]:
        findings = []
        raw = {}
        action_url = kwargs.get("action_url", f"{target}/api/settings")
        token = kwargs.get("auth_token", "")

        # Submit a state-changing request without a CSRF token
        cmd = (
            f"curl -s -o /dev/null -w '%{{http_code}}' -X POST {action_url} "
            f"-H 'Content-Type: application/json' "
            f"-H 'Authorization: Bearer {token}' "
            f"-d '{{\"email\":\"attacker@example.com\"}}'"
        )
        result = await self._execute(cmd, session_id, timeout=30)
        raw["no_csrf_token"] = result

        if result.get("returncode") == 0:
            code = result.get("stdout", "").strip()
            if code in ["200", "201", "204"]:
                f = Finding(
                    session_id=session_id,
                    attack_type="csrf_token_missing",
                    confidence=0.9,
                    endpoint=action_url,
                    evidence=f"State-changing request accepted without CSRF token (HTTP {code})",
                    status="confirmed",
                    cvss_score=6.5,
                    severity="medium",
                    remediation="Require synchronizer tokens or double-submit cookies on all state-changing requests",
                )
                findings.append(self.enrich_finding(f, attack_type="csrf_token_missing"))
            else:
                f = Finding(
                    session_id=session_id,
                    attack_type="csrf_token_missing",
                    confidence=0.8,
                    endpoint=action_url,
                    evidence=f"Request without CSRF token rejected (HTTP {code}) — protection may be present",
                    status="potential",
                    cvss_score=0.0,
                    severity="info",
                )
                findings.append(self.enrich_finding(f, attack_type="csrf_token_missing"))

        return {"findings": [f.model_dump() for f in findings], "raw": raw}

    # ── Token Predictable ───────────────────────────────────────────────────

    async def _run_token_predictable(self, session_id: str, target: str, **kwargs) -> Dict[str, Any]:
        findings = []
        raw = {}
        form_url = kwargs.get("form_url", f"{target}/settings")
        sample_count = kwargs.get("sample_count", 3)

        tokens = []
        for i in range(sample_count):
            cmd = f"curl -s {form_url}"
            result = await self._execute(cmd, session_id, timeout=30)
            raw[f"token_sample_{i}"] = result

            if result.get("returncode") == 0:
                stdout = result.get("stdout", "")
                # Very naive extraction: look for csrf, token, or _token values
                for line in stdout.splitlines():
                    lower = line.lower()
                    if any(k in lower for k in ["csrf", "token", "_token"]):
                        # Extract a likely token value after the keyword
                        parts = line.split("value=") if "value=" in line else line.split(":")
                        if len(parts) > 1:
                            val = parts[1].strip().strip('"').strip("'")[:64]
                            if val and val not in tokens:
                                tokens.append(val)
                                break

        if len(tokens) >= 2:
            # Basic entropy heuristic: length and common patterns
            lengths = [len(t) for t in tokens]
            avg_len = sum(lengths) / len(lengths)
            predictable = avg_len < 16 or any(t.isdigit() for t in tokens)

            if predictable:
                f = Finding(
                    session_id=session_id,
                    attack_type="csrf_token_predictable",
                    confidence=0.75,
                    endpoint=form_url,
                    evidence=f"CSRF tokens appear low-entropy (avg length {avg_len:.0f}, samples: {tokens[:2]}). May be guessable.",
                    status="confirmed",
                    cvss_score=5.3,
                    severity="medium",
                    remediation="Generate CSRF tokens with cryptographically secure random (>=128 bits); enforce token uniqueness per session",
                )
                findings.append(self.enrich_finding(f, attack_type="csrf_token_predictable"))
            else:
                f = Finding(
                    session_id=session_id,
                    attack_type="csrf_token_predictable",
                    confidence=0.7,
                    endpoint=form_url,
                    evidence=f"CSRF tokens sampled ({len(tokens)}) have reasonable length ({avg_len:.0f} chars); not obviously predictable",
                    status="potential",
                    cvss_score=0.0,
                    severity="info",
                )
                findings.append(self.enrich_finding(f, attack_type="csrf_token_predictable"))
        else:
            f = Finding(
                session_id=session_id,
                attack_type="csrf_token_predictable",
                confidence=0.5,
                endpoint=form_url,
                evidence="Could not extract enough CSRF tokens from the form for entropy analysis",
                status="potential",
                cvss_score=0.0,
                severity="info",
            )
            findings.append(self.enrich_finding(f, attack_type="csrf_token_predictable"))

        return {"findings": [f.model_dump() for f in findings], "raw": raw}

    # ── SameSite Bypass ─────────────────────────────────────────────────────

    async def _run_samesite_bypass(self, session_id: str, target: str, **kwargs) -> Dict[str, Any]:
        findings = []
        raw = {}
        login_url = kwargs.get("login_url", f"{target}/login")

        cmd = f"curl -sI {login_url} | grep -i 'set-cookie'"
        result = await self._execute(cmd, session_id, timeout=30)
        raw["samesite_headers"] = result

        if result.get("returncode") == 0:
            cookies = result.get("stdout", "").lower()
            samesite_present = "samesite" in cookies
            samesite_strict = "samesite=strict" in cookies
            samesite_lax = "samesite=lax" in cookies
            samesite_none = "samesite=none" in cookies

            if not samesite_present:
                f = Finding(
                    session_id=session_id,
                    attack_type="csrf_samesite_missing",
                    confidence=0.9,
                    endpoint=login_url,
                    evidence="Session cookies do not set a SameSite attribute, enabling cross-site CSRF",
                    status="confirmed",
                    cvss_score=5.3,
                    severity="medium",
                    remediation="Set SameSite=Strict or SameSite=Lax on all session cookies; use SameSite=None only with Secure + context-aware logic",
                )
                findings.append(self.enrich_finding(f, attack_type="csrf_samesite_missing"))
            elif samesite_none:
                f = Finding(
                    session_id=session_id,
                    attack_type="csrf_samesite_none",
                    confidence=0.9,
                    endpoint=login_url,
                    evidence="Session cookies use SameSite=None, allowing cross-site requests unless additional CSRF tokens are enforced",
                    status="confirmed",
                    cvss_score=5.3,
                    severity="medium",
                    remediation="Avoid SameSite=None unless required for cross-origin SSO; pair with strict CSRF tokens",
                )
                findings.append(self.enrich_finding(f, attack_type="csrf_samesite_none"))
            elif samesite_lax:
                f = Finding(
                    session_id=session_id,
                    attack_type="csrf_samesite_lax",
                    confidence=0.8,
                    endpoint=login_url,
                    evidence="Session cookies use SameSite=Lax. POST-based CSRF from cross-origin sites is mitigated, but top-level GET-triggered state changes may still be at risk.",
                    status="confirmed",
                    cvss_score=0.0,
                    severity="info",
                    remediation="Enforce CSRF tokens on all state-changing requests regardless of SameSite=Lax",
                )
                findings.append(self.enrich_finding(f, attack_type="csrf_samesite_lax"))
            elif samesite_strict:
                f = Finding(
                    session_id=session_id,
                    attack_type="csrf_samesite_strict",
                    confidence=0.9,
                    endpoint=login_url,
                    evidence="Session cookies use SameSite=Strict, which strongly mitigates cross-site CSRF",
                    status="confirmed",
                    cvss_score=0.0,
                    severity="info",
                )
                findings.append(self.enrich_finding(f, attack_type="csrf_samesite_strict"))

        return {"findings": [f.model_dump() for f in findings], "raw": raw}
