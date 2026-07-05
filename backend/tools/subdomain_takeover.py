"""Subdomain Takeover testing tools module.

Subdomain takeover occurs when a DNS CNAME points to a third-party service
that has been deprovisioned or released, allowing an attacker to claim the
resource. This module enumerates subdomains and checks CNAME targets against
a fingerprint list of known-vulnerable services.

Fingerprint list should be kept in sync with:
https://github.com/EdOverflow/can-i-take-over-xyz

Enriches findings with references from:
- research/web_security/README.md (OWASP A05:2021 – Security Misconfiguration)
- research/network_security/README.md (DNS)
"""
import logging
from typing import Dict, Any, List
from models.session import Finding
from tools.base import BaseTool
from tools.kb_integration import KbEnrichedMixin

logger = logging.getLogger(__name__)


# Known-vulnerable service fingerprints (CNAME targets or error page signatures).
# Keep in sync with https://github.com/EdOverflow/can-i-take-over-xyz
# Last reviewed: 2024-06-30
_TAKEOVER_FINGERPRINTS: List[Dict[str, Any]] = [
    {"service": "AWS S3", "cnames": ["s3.amazonaws.com", "s3-website"], "error_signatures": ["NoSuchBucket"]},
    {"service": "GitHub Pages", "cnames": ["github.io"], "error_signatures": ["404", "There isn't a GitHub Pages site here"]},
    {"service": "Heroku", "cnames": ["herokuapp.com", "herokussl.com"], "error_signatures": ["No such app", "heroku"]},
    {"service": "Azure Web Apps", "cnames": ["azurewebsites.net", "cloudapp.azure.com"], "error_signatures": ["404 Web Site not found"]},
    {"service": "Shopify", "cnames": ["myshopify.com"], "error_signatures": ["Sorry, this shop is currently unavailable"]},
    {"service": "Fastly", "cnames": ["fastly.net"], "error_signatures": ["Fastly error: unknown domain"]},
    {"service": "Ghost", "cnames": ["ghost.io"], "error_signatures": ["404 - Ghost"]},
    {"service": "Tumblr", "cnames": ["tumblr.com"], "error_signatures": ["Not found"]},
    {"service": "WordPress.com", "cnames": ["wordpress.com"], "error_signatures": ["Do you want to register"]},
    {"service": "Surge.sh", "cnames": ["surge.sh"], "error_signatures": ["project not found"]},
    {"service": "Netlify", "cnames": ["netlify.app", "netlify.com"], "error_signatures": ["Not Found", "Page Not Found"]},
    {"service": "Vercel", "cnames": ["vercel.app", "now.sh"], "error_signatures": ["404: NOT_FOUND"]},
    {"service": " Pantheon", "cnames": ["pantheonsite.io"], "error_signatures": ["404 - Unknown site"]},
    {"service": "Bitbucket", "cnames": ["bitbucket.io"], "error_signatures": ["Repository not found"]},
    {"service": "Unbounce", "cnames": ["unbouncepages.com"], "error_signatures": ["The requested URL was not found on this server"]},
]


class SubdomainTakeoverTools(BaseTool, KbEnrichedMixin):
    @property
    def tool_name(self) -> str:
        return "subdomain_takeover"

    @property
    def description(self) -> str:
        return (
            "Subdomain takeover testing (KB-aligned). "
            "Single test_type: dangling_cname. Enumerates subdomains and checks CNAMEs "
            "against known-vulnerable third-party fingerprints."
        )

    async def run_subdomain_takeover(self, session_id: str, target: str, test_type: str = "dangling_cname", **kwargs) -> Dict[str, Any]:
        if test_type == "dangling_cname":
            return await self._run_dangling_cname(session_id, target, **kwargs)
        else:
            return {"findings": [], "raw": {}, "error": f"Unknown test_type: {test_type}"}

    async def _run_dangling_cname(self, session_id: str, target: str, **kwargs) -> Dict[str, Any]:
        findings = []
        raw = {}
        host = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]

        # Accept explicit subdomain list or default to a small brute-force set
        subdomains = kwargs.get("subdomains", [
            "www", "mail", "ftp", "blog", "dev", "api", "staging", "test",
            "admin", "portal", "shop", "cdn", "assets", "static", "docs",
            "support", "help", "status", "monitor", "grafana", "kibana",
            "jenkins", "gitlab", "github", "confluence", "jira",
        ])

        for sub in subdomains:
            full_domain = f"{sub}.{host}"

            # CNAME lookup
            cname_cmd = f"dig +short CNAME {full_domain}"
            cname_result = await self._execute(cname_cmd, session_id, timeout=15)
            raw[f"cname_{full_domain}"] = cname_result

            cname_target = ""
            if cname_result.get("returncode") == 0:
                stdout = cname_result.get("stdout", "").strip()
                if stdout:
                    cname_target = stdout.splitlines()[0].rstrip(".")

            if not cname_target:
                continue

            # Match CNAME against fingerprint list
            matched_service = None
            for fp in _TAKEOVER_FINGERPRINTS:
                for cname_pat in fp["cnames"]:
                    if cname_pat.lower() in cname_target.lower():
                        matched_service = fp
                        break
                if matched_service:
                    break

            if not matched_service:
                continue

            # Probe the HTTP response to see if the service reports "not found"
            # This indicates the resource may be dangling.
            http_cmd = f"curl -s --max-time 10 {full_domain}"
            http_result = await self._execute(http_cmd, session_id, timeout=15)
            raw[f"http_{full_domain}"] = http_result

            is_dangling = False
            if http_result.get("returncode") == 0:
                body = http_result.get("stdout", "").lower()
                for sig in matched_service["error_signatures"]:
                    if sig.lower() in body:
                        is_dangling = True
                        break

            if is_dangling:
                f = Finding(
                    session_id=session_id,
                    attack_type="subdomain_takeover",
                    confidence=0.9,
                    endpoint=full_domain,
                    evidence=(
                        f"Dangling CNAME detected: {full_domain} -> {cname_target} "
                        f"(service: {matched_service['service']}). "
                        f"The third-party endpoint returned a 'not found' error, indicating the resource may be unclaimed."
                    ),
                    status="confirmed",
                    cvss_score=7.5,
                    severity="high",
                    remediation=(
                        f"Remove the CNAME record for {full_domain} or reclaim the resource "
                        f"at {matched_service['service']} before an attacker does."
                    ),
                )
                findings.append(self.enrich_finding(f, attack_type="subdomain_takeover"))
            else:
                # CNAME matches a known service but HTTP looks healthy
                f = Finding(
                    session_id=session_id,
                    attack_type="subdomain_takeover",
                    confidence=0.6,
                    endpoint=full_domain,
                    evidence=(
                        f"CNAME points to known service {matched_service['service']} ({cname_target}) "
                        f"but HTTP response did not show a clear 'not found' signature. "
                        f"Manual verification recommended."
                    ),
                    status="potential",
                    cvss_score=0.0,
                    severity="info",
                )
                findings.append(self.enrich_finding(f, attack_type="subdomain_takeover"))

        if not findings:
            f = Finding(
                session_id=session_id,
                attack_type="subdomain_takeover",
                confidence=0.7,
                endpoint=host,
                evidence="No subdomains with known-vulnerable dangling CNAMEs were detected in the sampled list",
                status="potential",
                cvss_score=0.0,
                severity="info",
            )
            findings.append(self.enrich_finding(f, attack_type="subdomain_takeover"))

        return {"findings": [f.model_dump() for f in findings], "raw": raw}
