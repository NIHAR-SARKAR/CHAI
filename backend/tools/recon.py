"""Reconnaissance tools module — KB-aligned edition.

Enriches findings with references from the cybersecurity knowledge base:
- research/security_tools/README.md (Nmap, ffuf, Gobuster, whatweb, dig, whois)
- research/network_security/README.md (TCP/IP, DNS, Zero Trust)
"""
import logging
import json
import os
import tempfile
from typing import Dict, Any, List
from models.session import Finding
from tools.base import BaseTool
from tools.kb_integration import KbEnrichedMixin
from utils.output_parser import OutputParser

logger = logging.getLogger(__name__)


class ReconTools(BaseTool, KbEnrichedMixin):
    @property
    def tool_name(self) -> str:
        return "recon"

    @property
    def description(self) -> str:
        return (
            "Passive and active reconnaissance tools (KB-aligned). "
            "Uses Nmap, ffuf, Gobuster, whatweb, dig, whois per research/security_tools/README.md."
        )

    # ── Passive Recon ──────────────────────────────────────────────────────

    async def run_passive(self, session_id: str, target: str, **kwargs) -> Dict[str, Any]:
        """Run passive reconnaissance."""
        logger.info(f"[RECON passive] START target={target} session={session_id}")
        findings = []

        # WHOIS lookup
        whois_cmd = f"whois {target}"
        logger.info(f"[RECON passive] Running WHOIS: {whois_cmd}")
        whois_result = await self._execute(whois_cmd, session_id, timeout=60)
        logger.info(f"[RECON passive] WHOIS result: rc={whois_result.get('returncode')}")

        if whois_result.get("returncode") == 0:
            f = Finding(
                session_id=session_id,
                attack_type="whois_lookup",
                confidence=1.0,
                endpoint=target,
                evidence=f"WHOIS data retrieved for {target}",
                status="confirmed",
                cvss_score=0.0,
                severity="info",
            )
            findings.append(self.enrich_finding(f, attack_type="whois_lookup"))

        # DNS enumeration
        dns_cmd = f"dig +short {target}"
        logger.info(f"[RECON passive] Running DNS: {dns_cmd}")
        dns_result = await self._execute(dns_cmd, session_id, timeout=60)
        logger.info(f"[RECON passive] DNS result: rc={dns_result.get('returncode')}")

        if dns_result.get("returncode") == 0:
            ips = [line.strip() for line in dns_result.get("stdout", "").splitlines() if line.strip()]
            f = Finding(
                session_id=session_id,
                attack_type="dns_enum",
                confidence=1.0,
                endpoint=target,
                evidence=f"DNS records: {', '.join(ips[:5])}",
                status="confirmed",
                cvss_score=0.0,
                severity="info",
            )
            findings.append(self.enrich_finding(f, attack_type="dns_enum"))

        logger.info(f"[RECON passive] END: {len(findings)} findings")
        return {"findings": [f.model_dump() for f in findings], "raw": {"whois": whois_result, "dns": dns_result}}

    # ── Active Recon ───────────────────────────────────────────────────────

    async def run_active(self, session_id: str, target: str, **kwargs) -> Dict[str, Any]:
        """Run comprehensive active reconnaissance."""
        logger.info(f"[RECON active] START target={target} session={session_id}")
        findings: List[Finding] = []
        raw: Dict[str, Any] = {}

        # 1. Technology Fingerprinting
        logger.info(f"[RECON active] (1/5) Technology fingerprinting...")
        tech_findings, tech_raw = await self._run_tech_fingerprint(session_id, target)
        findings.extend(tech_findings)
        raw["technology"] = tech_raw
        logger.info(f"[RECON active]   -> {len(tech_findings)} findings")

        # 2. API Endpoint Discovery
        logger.info(f"[RECON active] (2/5) API endpoint discovery...")
        api_findings, api_raw = await self._run_api_discovery(session_id, target)
        findings.extend(api_findings)
        raw["api_discovery"] = api_raw
        logger.info(f"[RECON active]   -> {len(api_findings)} findings")

        # 3. Swagger / OpenAPI Exposure
        logger.info(f"[RECON active] (3/5) Swagger/OpenAPI check...")
        swagger_findings, swagger_raw = await self._check_swagger_paths(session_id, target)
        findings.extend(swagger_findings)
        raw["swagger_openapi"] = swagger_raw
        logger.info(f"[RECON active]   -> {len(swagger_findings)} findings")

        # 4. Port & Service Scan
        logger.info(f"[RECON active] (4/5) Port scan...")
        port_findings, port_raw = await self._run_port_scan(session_id, target)
        findings.extend(port_findings)
        raw["port_scan"] = port_raw
        logger.info(f"[RECON active]   -> {len(port_findings)} findings")

        # 5. Directory & File Bruteforce
        logger.info(f"[RECON active] (5/5) Directory bruteforce...")
        dir_findings, dir_raw = await self._run_dir_bruteforce(session_id, target)
        findings.extend(dir_findings)
        raw["dir_bruteforce"] = dir_raw
        logger.info(f"[RECON active]   -> {len(dir_findings)} findings")

        logger.info(f"[RECON active] END: {len(findings)} total findings")
        return {"findings": [f.model_dump() for f in findings], "raw": raw}

    # ── Sub-tests ────────────────────────────────────────────────────────────

    async def _run_tech_fingerprint(self, session_id: str, target: str) -> tuple:
        """Task 1.1 – Technology Fingerprinting."""
        findings = []
        raw = {}

        # WhatWeb deep scan
        whatweb_cmd = f"whatweb -a 3 {target}"
        whatweb_result = await self._execute(whatweb_cmd, session_id, timeout=120)
        raw["whatweb"] = whatweb_result

        if whatweb_result.get("returncode") == 0:
            parsed = OutputParser.parse_whatweb(whatweb_result.get("stdout", ""))
            for p in parsed:
                f = Finding(
                    session_id=session_id,
                    attack_type="technology_fingerprint",
                    confidence=0.9,
                    endpoint=target,
                    evidence=f"Technology detected: {p.get('plugin', 'unknown')}",
                    status="confirmed",
                    cvss_score=0.0,
                    severity="info",
                )
                findings.append(self.enrich_finding(f, attack_type="technology_fingerprint"))

        # curl -I for server headers
        curl_cmd = f"curl -s -I {target}"
        curl_result = await self._execute(curl_cmd, session_id, timeout=30)
        raw["curl_headers"] = curl_result

        if curl_result.get("returncode") == 0:
            server_header = None
            for line in curl_result.get("stdout", "").splitlines():
                if line.lower().startswith("server:"):
                    server_header = line.split(":", 1)[1].strip()
                    break
            if server_header:
                f = Finding(
                    session_id=session_id,
                    attack_type="server_banner",
                    confidence=0.95,
                    endpoint=target,
                    evidence=f"Server banner: {server_header}",
                    status="confirmed",
                    cvss_score=0.0,
                    severity="info",
                )
                findings.append(self.enrich_finding(f, attack_type="technology_fingerprint"))

        return findings, raw

    async def _run_api_discovery(self, session_id: str, target: str) -> tuple:
        """Task 1.2 – API Endpoint Discovery via ffuf."""
        findings = []
        raw = {}

        api_wordlist = "/usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt"
        if not os.path.exists(api_wordlist):
            alt = os.path.join(os.sep, "usr", "share", "wordlists", "api-endpoints.txt")
            api_wordlist = alt if os.path.exists(alt) else api_wordlist
        ffuf_cmd = (
            f"ffuf -w {api_wordlist} -u {target}/FUZZ "
            f"-mc 200,201,204,301,302,401,403 -json -s"
        )
        ffuf_result = await self._execute(ffuf_cmd, session_id, timeout=180)
        raw["ffuf_api"] = ffuf_result

        discovered = []
        if ffuf_result.get("returncode") == 0:
            for line in ffuf_result.get("stdout", "").strip().splitlines():
                try:
                    entry = json.loads(line)
                    status = entry.get("status", 0)
                    url = entry.get("url", "")
                    discovered.append(f"{url} [{status}]")
                except json.JSONDecodeError:
                    continue

        if discovered:
            f = Finding(
                session_id=session_id,
                attack_type="api_endpoint_discovery",
                confidence=0.85,
                endpoint=target,
                evidence=f"Discovered API endpoints: {', '.join(discovered[:10])}",
                status="confirmed",
                cvss_score=0.0,
                severity="info",
            )
            findings.append(self.enrich_finding(f, attack_type="api_endpoint_discovery"))
        else:
            f = Finding(
                session_id=session_id,
                attack_type="api_endpoint_discovery",
                confidence=1.0,
                endpoint=target,
                evidence="No hidden API endpoints discovered",
                status="confirmed",
                cvss_score=0.0,
                severity="info",
            )
            findings.append(self.enrich_finding(f, attack_type="api_endpoint_discovery"))

        return findings, raw

    async def _check_swagger_paths(self, session_id: str, target: str) -> tuple:
        """Task 1.3 – Check Swagger / OpenAPI Exposure."""
        findings = []
        raw = {}

        swagger_paths = [
            "/swagger", "/swagger-ui", "/api-docs", "/openapi.json",
            "/v1/docs", "/swagger/index.html", "/v2/api-docs",
            "/api/swagger.json", "/swagger-ui.html",
        ]

        exposed = []
        for path in swagger_paths:
            cmd = f"curl -s -o /dev/null -w '%{{http_code}}' {target}{path}"
            result = await self._execute(cmd, session_id, timeout=15)
            raw[path] = result
            code = result.get("stdout", "").strip()
            if code in ("200", "301", "302"):
                exposed.append(f"{path} (HTTP {code})")

        if exposed:
            f = Finding(
                session_id=session_id,
                attack_type="swagger_exposed",
                confidence=0.9,
                endpoint=target,
                evidence=f"Swagger/OpenAPI docs publicly accessible: {', '.join(exposed)}",
                status="confirmed",
                cvss_score=5.3,
                severity="medium",
                remediation="Disable or restrict access to Swagger/OpenAPI documentation in production",
            )
            findings.append(self.enrich_finding(f, attack_type="swagger_exposed"))
        else:
            f = Finding(
                session_id=session_id,
                attack_type="swagger_exposed",
                confidence=1.0,
                endpoint=target,
                evidence="Swagger/OpenAPI docs not publicly accessible",
                status="confirmed",
                cvss_score=0.0,
                severity="info",
            )
            findings.append(self.enrich_finding(f, attack_type="swagger_exposed"))

        return findings, raw

    async def _run_port_scan(self, session_id: str, target: str) -> tuple:
        """Task 1.4 – Port & Service Scan."""
        findings = []
        raw = {}

        # Extract host from URL if needed
        host = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]

        nmap_cmd = f"nmap -sV -p 80,443,8060,8443,3000,5000,4000 {host}"
        nmap_result = await self._execute(nmap_cmd, session_id, timeout=300)
        raw["nmap"] = nmap_result

        if nmap_result.get("returncode") == 0:
            parsed = OutputParser.parse_nmap(nmap_result.get("stdout", ""))
            for p in parsed:
                if p.get("state") == "open":
                    f = Finding(
                        session_id=session_id,
                        attack_type="port_discovery",
                        confidence=1.0,
                        endpoint=f"{host}:{p.get('port')}",
                        evidence=f"{p.get('protocol')}/{p.get('port')} {p.get('state')} {p.get('service')}",
                        status="confirmed",
                        cvss_score=0.0,
                        severity="info",
                    )
                    findings.append(self.enrich_finding(f, attack_type="port_discovery"))

        return findings, raw

    async def _run_dir_bruteforce(self, session_id: str, target: str) -> tuple:
        """Task 1.5 – Directory & File Bruteforce."""
        findings = []
        raw = {}

        wordlist = "/usr/share/seclists/Discovery/Web-Content/common.txt"
        if not os.path.exists(wordlist):
            alt = os.path.join(os.sep, "usr", "share", "wordlists", "common.txt")
            wordlist = alt if os.path.exists(alt) else wordlist
        tmp_fd, tmp_path = tempfile.mkstemp(suffix=".json", prefix=f"gobuster_{session_id}_")
        os.close(tmp_fd)
        gobuster_cmd = (
            f"gobuster dir -u {target} -w {wordlist} "
            f"-x php,html,js,json -t 30 -q -o {tmp_path} --format json"
        )
        gobuster_result = await self._execute(gobuster_cmd, session_id, timeout=300)
        raw["gobuster"] = gobuster_result

        discovered = []
        if gobuster_result.get("returncode") == 0:
            if os.path.exists(tmp_path):
                try:
                    with open(tmp_path) as f:
                        data = json.load(f)
                        for entry in data.get("results", []):
                            discovered.append(f"{entry.get('Path')} [{entry.get('StatusCode')}]")
                except Exception:
                    pass

        sensitive_patterns = ["admin", "debug", "config", "backup", "env", "internal", "actuator"]
        sensitive_found = [d for d in discovered if any(p in d.lower() for p in sensitive_patterns)]

        if sensitive_found:
            f = Finding(
                session_id=session_id,
                attack_type="sensitive_path_exposed",
                confidence=0.85,
                endpoint=target,
                evidence=f"Sensitive admin/debug paths exposed: {', '.join(sensitive_found[:10])}",
                status="confirmed",
                cvss_score=5.3,
                severity="medium",
                remediation="Restrict access to administrative and debug endpoints",
            )
            findings.append(self.enrich_finding(f, attack_type="sensitive_path_exposed"))

        if discovered and not sensitive_found:
            f = Finding(
                session_id=session_id,
                attack_type="directory_bruteforce",
                confidence=0.9,
                endpoint=target,
                evidence=f"Discovered paths: {', '.join(discovered[:10])}",
                status="confirmed",
                cvss_score=0.0,
                severity="info",
            )
            findings.append(self.enrich_finding(f, attack_type="directory_bruteforce"))

        return findings, raw
