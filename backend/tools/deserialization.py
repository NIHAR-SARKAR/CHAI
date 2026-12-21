"""Insecure Deserialization testing tools module.

Deserialization vulnerabilities allow attackers to manipulate serialized
objects to achieve remote code execution, privilege escalation, or denial of
service. This module favors detection and fingerprinting over active
exploitation. Where a ysoserial binary is available in PATH it may be used
for harmless generation; otherwise the test degrades gracefully.

Enriches findings with references from:
- research/web_security/README.md (OWASP A08:2021 – Software and Data Integrity Failures)
- research/vulnerabilities/README.md (CWE-502, CWE-915)
"""
import logging
import shutil
import tempfile
import os
from typing import Dict, Any, List
from models.session import Finding
from tools.base import BaseTool
from tools.kb_integration import KbEnrichedMixin

logger = logging.getLogger(__name__)


class DeserializationTools(BaseTool, KbEnrichedMixin):
    @property
    def tool_name(self) -> str:
        return "deserialization"

    @property
    def description(self) -> str:
        return (
            "Insecure deserialization testing (KB-aligned, conservative). "
            "Test types: java, php, python_pickle, dotnet. "
            "Favors detection/fingerprinting over active exploitation."
        )

    async def run_deserialization(self, session_id: str, target: str, test_type: str = "java", **kwargs) -> Dict[str, Any]:
        if test_type == "java":
            return await self._run_java(session_id, target, **kwargs)
        elif test_type == "php":
            return await self._run_php(session_id, target, **kwargs)
        elif test_type == "python_pickle":
            return await self._run_python_pickle(session_id, target, **kwargs)
        elif test_type == "dotnet":
            return await self._run_dotnet(session_id, target, **kwargs)
        else:
            return {"findings": [], "raw": {}, "error": f"Unknown test_type: {test_type}"}

    # ── Java Deserialization ────────────────────────────────────────────────

    async def _run_java(self, session_id: str, target: str, **kwargs) -> Dict[str, Any]:
        findings = []
        raw = {}
        test_url = kwargs.get("java_test_url", f"{target}/api/process")

        # Detection payload: base64-encoded Java serialization header (AC ED 00 05)
        # rO0ABX is the base64 prefix for a Java serialized object.
        java_b64_payload = "rO0ABXNyABNqYXZhLnV0aWwuSGFzaE1hcAUH2sHDFmDRAwACRgAKbG9hZEZhY3RvckkACXRocmVzaG9sZHhwP0AAAAAAAAx3CAAAABAAAAABdAAEdGVzdHN4cg"
        cmd = (
            f"curl -s -X POST {test_url} "
            f"-H 'Content-Type: application/json' "
            f"-d '{{\"data\":\"{java_b64_payload}\"}}'"
        )
        result = await self._execute(cmd, session_id, timeout=30)
        raw["java_b64_probe"] = result

        if result.get("returncode") == 0:
            stdout = result.get("stdout", "").lower()
            java_err_indicators = [
                "invalidclassexception", "classnotfound", "objectinputstream",
                "serialization", "serialversionuid", "java.io",
            ]
            if any(ind in stdout for ind in java_err_indicators):
                f = Finding(
                    session_id=session_id,
                    attack_type="java_deserialization",
                    confidence=0.85,
                    endpoint=test_url,
                    parameter="data",
                    evidence=f"Java deserialization error leaked in response: {stdout[:200]}",
                    status="confirmed",
                    cvss_score=9.8,
                    severity="critical",
                    remediation="Disable Java native deserialization; use JSON/XML with schema validation; implement look-ahead deserialization",
                )
                findings.append(self.enrich_finding(f, attack_type="java_deserialization"))

        # Optional ysoserial presence check (harmless only; no exploitation)
        ysoserial_path = shutil.which("ysoserial")
        raw["ysoserial_available"] = bool(ysoserial_path)
        if ysoserial_path:
            logger.info(f"[DESER] ysoserial found at {ysoserial_path}; harmless generation available if needed")
            # We do NOT generate an exploit payload automatically. The presence is logged.

        if not findings:
            f = Finding(
                session_id=session_id,
                attack_type="java_deserialization",
                confidence=0.6,
                endpoint=test_url,
                evidence="No Java deserialization error observed; may still be vulnerable if input is processed by ObjectInputStream",
                status="potential",
                cvss_score=0.0,
                severity="info",
                remediation="Audit backend code for ObjectInputStream usage; replace with safe alternatives",
            )
            findings.append(self.enrich_finding(f, attack_type="java_deserialization"))

        return {"findings": [f.model_dump() for f in findings], "raw": raw}

    # ── PHP Object Injection ────────────────────────────────────────────────

    async def _run_php(self, session_id: str, target: str, **kwargs) -> Dict[str, Any]:
        findings = []
        raw = {}
        test_url = kwargs.get("php_test_url", f"{target}/api/process")

        # Common PHP serialized probes
        php_payloads = [
            ('O:8:"stdClass":0:{}', "stdclass"),
            ('a:1:{i:0;s:4:"test";}', "array"),
            ('O:1:"A":1:{s:1:"b";s:4:"test";}', "class_a"),
        ]

        for payload, label in php_payloads:
            cmd = (
                f"curl -s -X POST {test_url} "
                f"-H 'Content-Type: application/x-www-form-urlencoded' "
                f"-d 'data={payload}'"
            )
            result = await self._execute(cmd, session_id, timeout=30)
            raw[f"php_{label}"] = result

            if result.get("returncode") == 0:
                stdout = result.get("stdout", "").lower()
                php_err_indicators = [
                    "unserialize", "__wakeup", "__destruct", "php object",
                    "serialization", "allowed classes",
                ]
                if any(ind in stdout for ind in php_err_indicators):
                    f = Finding(
                        session_id=session_id,
                        attack_type="php_deserialization",
                        confidence=0.85,
                        endpoint=test_url,
                        parameter="data",
                        evidence=f"PHP object injection indicator detected ({label}): {stdout[:200]}",
                        status="confirmed",
                        cvss_score=9.8,
                        severity="critical",
                        remediation="Avoid passing user input to unserialize(); use json_decode() or strict allowlists",
                    )
                    findings.append(self.enrich_finding(f, attack_type="php_deserialization"))
                    break

        if not findings:
            f = Finding(
                session_id=session_id,
                attack_type="php_deserialization",
                confidence=0.6,
                endpoint=test_url,
                evidence="No PHP deserialization error observed; backend may still process serialized input",
                status="potential",
                cvss_score=0.0,
                severity="info",
                remediation="Audit backend for unserialize() on untrusted input",
            )
            findings.append(self.enrich_finding(f, attack_type="php_deserialization"))

        return {"findings": [f.model_dump() for f in findings], "raw": raw}

    # ── Python Pickle ───────────────────────────────────────────────────────

    async def _run_python_pickle(self, session_id: str, target: str, **kwargs) -> Dict[str, Any]:
        findings = []
        raw = {}
        cookie_param = kwargs.get("pickle_param", "session")
        test_url = kwargs.get("pickle_test_url", f"{target}/api/process")

        # Benign pickle protocol 0 payload (base64) that decodes to a simple string.
        # This is NOT an exploit; it only tests whether the server unpickles user data.
        # Protocol 0 header: 'K' (INT), 'S' (STRING), etc.  Here we use a minimal b64 blob.
        benign_pickle_b64 = "gASVCgAAAAAAAACMBHRlc3Qu"

        # Try as cookie
        cmd_cookie = (
            f"curl -s {test_url} "
            f"-H 'Cookie: {cookie_param}={benign_pickle_b64}'"
        )
        result_cookie = await self._execute(cmd_cookie, session_id, timeout=30)
        raw["pickle_cookie"] = result_cookie

        # Try as POST body parameter
        cmd_post = (
            f"curl -s -X POST {test_url} "
            f"-H 'Content-Type: application/x-www-form-urlencoded' "
            f"-d '{cookie_param}={benign_pickle_b64}'"
        )
        result_post = await self._execute(cmd_post, session_id, timeout=30)
        raw["pickle_post"] = result_post

        for label, result in [("cookie", result_cookie), ("post", result_post)]:
            if result.get("returncode") == 0:
                stdout = result.get("stdout", "").lower()
                pickle_indicators = [
                    "pickle", "unpickle", "unpicklingerror", "attributeerror",
                    "module '", "__reduce__", "import",
                ]
                if any(ind in stdout for ind in pickle_indicators):
                    f = Finding(
                        session_id=session_id,
                        attack_type="python_pickle_deserialization",
                        confidence=0.85,
                        endpoint=test_url,
                        parameter=cookie_param,
                        evidence=f"Python pickle processing detected via {label}: {stdout[:200]}",
                        status="confirmed",
                        cvss_score=9.8,
                        severity="critical",
                        remediation="Never unpickle data from untrusted sources; use JSON with strict schema validation",
                    )
                    findings.append(self.enrich_finding(f, attack_type="python_pickle_deserialization"))
                    break

        if not findings:
            f = Finding(
                session_id=session_id,
                attack_type="python_pickle_deserialization",
                confidence=0.5,
                endpoint=test_url,
                evidence="No pickle processing indicators observed; backend may still use pickle.loads()",
                status="potential",
                cvss_score=0.0,
                severity="info",
                remediation="Audit backend for pickle.loads() on cookies, params, or cached data",
            )
            findings.append(self.enrich_finding(f, attack_type="python_pickle_deserialization"))

        return {"findings": [f.model_dump() for f in findings], "raw": raw}

    # ── .NET Deserialization ──────────────────────────────────────────────

    async def _run_dotnet(self, session_id: str, target: str, **kwargs) -> Dict[str, Any]:
        findings = []
        raw = {}
        test_url = kwargs.get("dotnet_test_url", f"{target}/api/process")
        viewstate_url = kwargs.get("viewstate_url", target)

        # ViewState probe: request page and look for __VIEWSTATE
        cmd_vs = f"curl -s {viewstate_url} | grep -oP '__VIEWSTATE\" value=\"\\K[^\"]+'"
        result_vs = await self._execute(cmd_vs, session_id, timeout=30)
        raw["viewstate_extract"] = result_vs

        if result_vs.get("returncode") == 0 and result_vs.get("stdout", "").strip():
            vs_value = result_vs.get("stdout", "").strip().splitlines()[0]
            f = Finding(
                session_id=session_id,
                attack_type="dotnet_viewstate_present",
                confidence=0.9,
                endpoint=viewstate_url,
                parameter="__VIEWSTATE",
                evidence=f"__VIEWSTATE detected (length={len(vs_value)}). If not MAC-protected, it may be exploitable.",
                status="confirmed",
                cvss_score=7.5,
                severity="high",
                remediation="Enable ViewState MAC validation and encryption; use ASP.NET 4.5+ anti-forgery tokens",
            )
            findings.append(self.enrich_finding(f, attack_type="dotnet_viewstate_present"))

        # BinaryFormatter / ActivitySurrogateSelector detection via POST
        # A base64 string with a known .NET BinaryFormatter header (00 01 00 00 00)
        dotnet_b64 = "AAEAAAD/////AQAAAAAAAAAMAgAAAFtTeXN0ZW0uRGF0YSwgU3lzdGVtLkRhdGEuRGF0YVNldENvbnRhaW5lciwgVmVyc2lvbj00LjAuMC4w"
        cmd = (
            f"curl -s -X POST {test_url} "
            f"-H 'Content-Type: application/json' "
            f"-d '{{\"data\":\"{dotnet_b64}\"}}'"
        )
        result = await self._execute(cmd, session_id, timeout=30)
        raw["dotnet_b64_probe"] = result

        if result.get("returncode") == 0:
            stdout = result.get("stdout", "").lower()
            dotnet_indicators = [
                "binaryformatter", "serializationbinder", "typefilterlevel",
                "activitysurrogate", "objectstateformatter", "losformatter",
            ]
            if any(ind in stdout for ind in dotnet_indicators):
                f = Finding(
                    session_id=session_id,
                    attack_type="dotnet_deserialization",
                    confidence=0.85,
                    endpoint=test_url,
                    parameter="data",
                    evidence=f".NET deserialization error leaked: {stdout[:200]}",
                    status="confirmed",
                    cvss_score=9.8,
                    severity="critical",
                    remediation="Disable BinaryFormatter and LosFormatter; migrate to System.Text.Json with strict types",
                )
                findings.append(self.enrich_finding(f, attack_type="dotnet_deserialization"))

        if not findings:
            f = Finding(
                session_id=session_id,
                attack_type="dotnet_deserialization",
                confidence=0.5,
                endpoint=test_url,
                evidence="No .NET deserialization indicators observed; manual review of ViewState/BinaryFormatter usage recommended",
                status="potential",
                cvss_score=0.0,
                severity="info",
                remediation="Audit for BinaryFormatter, LosFormatter, and unprotected ViewState",
            )
            findings.append(self.enrich_finding(f, attack_type="dotnet_deserialization"))

        return {"findings": [f.model_dump() for f in findings], "raw": raw}
