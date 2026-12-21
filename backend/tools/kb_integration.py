"""Knowledge Base integration helper for security testing tools.

Provides a mixin that enriches tool findings with references from the
 cybersecurity research knowledge base:
- CVE / NVD / CWE / CAPEC mappings
- OWASP Top 10 / API Security references
- MITRE ATT&CK technique mappings
- MITRE D3FEND countermeasures
- Security standards (NIST, CIS, PCI DSS) references
- Protocol and identity weaknesses

Usage:
    from tools.kb_integration import KbEnrichedMixin

    class MyTool(BaseTool, KbEnrichedMixin):
        async def run_something(self, ...):
            finding = Finding(...)
            finding = self.enrich_finding(finding, attack_type="sqli")
            return finding
"""
import json
import logging
from pathlib import Path
from typing import Dict, Any, List, Optional

logger = logging.getLogger(__name__)


# ── Static KB Reference Catalog ──────────────────────────────────────────────
# Derived from research/ categories.  This is a lightweight in-memory
# lookup so tools do not need to parse markdown at runtime.
# For deep queries the graph_db / vector_search can be used at init time.

_KB_CATALOG: Dict[str, Dict[str, Any]] = {
    # Injection
    "sqli": {
        "owasp": ["A03:2021 – Injection"],
        "cwe": ["CWE-89 (SQL Injection)"],
        "capec": ["CAPEC-66 (SQL Injection)"],
        "attack": ["T1190 (Exploit Public-Facing Application)"],
        "d3fend": ["D3-PSQL (Parameterized Queries)"],
        "standards": ["PCI DSS 6.5.1", "NIST SP 800-53 SI-10"],
        "references": [
            "https://owasp.org/Top10/A03_2021-Injection/",
            "https://cwe.mitre.org/data/definitions/89.html",
            "https://attack.mitre.org/techniques/T1190/",
        ],
    },
    "nosql_injection": {
        "owasp": ["A03:2021 – Injection"],
        "cwe": ["CWE-943 (NoSQL Injection)"],
        "attack": ["T1190"],
        "standards": ["PCI DSS 6.5.1"],
        "references": [
            "https://cwe.mitre.org/data/definitions/943.html",
        ],
    },
    "command_injection": {
        "owasp": ["A03:2021 – Injection"],
        "cwe": ["CWE-78 (OS Command Injection)"],
        "attack": ["T1059 (Command and Scripting Interpreter)"],
        "standards": ["NIST SP 800-53 SI-10"],
        "references": [
            "https://cwe.mitre.org/data/definitions/78.html",
            "https://attack.mitre.org/techniques/T1059/",
        ],
    },
    "ssti": {
        "owasp": ["A03:2021 – Injection"],
        "cwe": ["CWE-1336 (Template Injection)"],
        "attack": ["T1190"],
        "references": [
            "https://cwe.mitre.org/data/definitions/1336.html",
        ],
    },
    "xxe": {
        "owasp": ["A03:2021 – Injection"],
        "cwe": ["CWE-611 (XXE)"],
        "attack": ["T1190"],
        "references": [
            "https://cwe.mitre.org/data/definitions/611.html",
        ],
    },
    # XSS
    "xss_reflected": {
        "owasp": ["A03:2021 – Injection (XSS via CWE-79)"],
        "cwe": ["CWE-79 (Cross-site Scripting)"],
        "attack": ["T1189 (Drive-by Compromise)"],
        "d3fend": ["D3-CA (Content Security Policy)"],
        "standards": ["PCI DSS 6.5.7", "NIST SP 800-53 SI-10"],
        "references": [
            "https://cwe.mitre.org/data/definitions/79.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
        ],
    },
    "xss_stored": {
        "owasp": ["A03:2021 – Injection"],
        "cwe": ["CWE-79"],
        "attack": ["T1189"],
        "references": [
            "https://cwe.mitre.org/data/definitions/79.html",
        ],
    },
    "xss_dom": {
        "owasp": ["A03:2021 – Injection"],
        "cwe": ["CWE-79"],
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html",
        ],
    },
    "missing_csp": {
        "owasp": ["A05:2021 – Security Misconfiguration"],
        "cwe": ["CWE-693 (Protection Mechanism Failure)"],
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
        ],
    },
    "weak_csp": {
        "owasp": ["A05:2021 – Security Misconfiguration"],
        "cwe": ["CWE-693"],
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
        ],
    },
    # Authentication
    "weak_credentials": {
        "owasp": ["A07:2021 – Identification and Authentication Failures"],
        "cwe": ["CWE-521 (Weak Password Requirements)"],
        "attack": ["T1110 (Brute Force)"],
        "standards": ["NIST SP 800-63B", "PCI DSS 8.2.3"],
        "references": [
            "https://cwe.mitre.org/data/definitions/521.html",
            "https://attack.mitre.org/techniques/T1110/",
        ],
    },
    "jwt_none_algorithm": {
        "owasp": ["A07:2021 – Identification and Authentication Failures"],
        "cwe": ["CWE-347 (Improper Verification of Cryptographic Signature)"],
        "attack": ["T1550 (Use Alternate Authentication Material)"],
        "references": [
            "https://cwe.mitre.org/data/definitions/347.html",
        ],
    },
    "missing_brute_force_protection": {
        "owasp": ["A07:2021 – Identification and Authentication Failures"],
        "cwe": ["CWE-307 (Improper Restriction of Excessive Authentication Attempts)"],
        "attack": ["T1110"],
        "references": [
            "https://cwe.mitre.org/data/definitions/307.html",
        ],
    },
    "insecure_cookie_flags": {
        "owasp": ["A07:2021 – Identification and Authentication Failures"],
        "cwe": ["CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)"],
        "references": [
            "https://cwe.mitre.org/data/definitions/1004.html",
        ],
    },
    "privilege_escalation": {
        "owasp": ["A01:2021 – Broken Access Control"],
        "cwe": ["CWE-269 (Improper Privilege Management)"],
        "attack": ["T1098 (Account Manipulation)"],
        "references": [
            "https://cwe.mitre.org/data/definitions/269.html",
            "https://attack.mitre.org/techniques/T1098/",
        ],
    },
    # Access Control
    "idor": {
        "owasp": ["A01:2021 – Broken Access Control"],
        "cwe": ["CWE-639 (Authorization Bypass Through User-Controlled Key)"],
        "attack": ["T1548 (Abuse Elevation Control Mechanism)"],
        "references": [
            "https://cwe.mitre.org/data/definitions/639.html",
        ],
    },
    "bola": {
        "owasp": ["API1:2023 – Broken Object Level Authorization"],
        "cwe": ["CWE-639"],
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
        ],
    },
    "path_traversal": {
        "owasp": ["A01:2021 – Broken Access Control"],
        "cwe": ["CWE-22 (Path Traversal)"],
        "attack": ["T1083 (File and Directory Discovery)"],
        "references": [
            "https://cwe.mitre.org/data/definitions/22.html",
        ],
    },
    "forced_browsing": {
        "owasp": ["A01:2021 – Broken Access Control"],
        "cwe": ["CWE-425 (Direct Request)"],
        "references": [
            "https://cwe.mitre.org/data/definitions/425.html",
        ],
    },
    "method_tampering": {
        "owasp": ["A01:2021 – Broken Access Control"],
        "cwe": ["CWE-650 (Trusting HTTP Permission Methods)"],
        "references": [
            "https://cwe.mitre.org/data/definitions/650.html",
        ],
    },
    # SSRF
    "ssrf": {
        "owasp": ["A10:2021 – Server-Side Request Forgery"],
        "cwe": ["CWE-918 (SSRF)"],
        "attack": ["T1190"],
        "references": [
            "https://cwe.mitre.org/data/definitions/918.html",
            "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
        ],
    },
    # API Security
    "mass_assignment": {
        "owasp": ["API3:2023 – Broken Object Property Level Authorization"],
        "cwe": ["CWE-915 (Mass Assignment)"],
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/",
            "https://cwe.mitre.org/data/definitions/915.html",
        ],
    },
    "old_api_version": {
        "owasp": ["API9:2023 – Improper Inventory Management"],
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/",
        ],
    },
    "graphql_introspection": {
        "owasp": ["API9:2023 – Improper Inventory Management"],
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/",
        ],
    },
    # Misconfiguration
    "cors_misconfiguration": {
        "owasp": ["A05:2021 – Security Misconfiguration"],
        "cwe": ["CWE-942 (Overly Permissive Cross-Origin Resource Sharing)"],
        "references": [
            "https://cwe.mitre.org/data/definitions/942.html",
        ],
    },
    "verbose_errors": {
        "owasp": ["A05:2021 – Security Misconfiguration", "A09:2021 – Security Logging and Monitoring Failures"],
        "cwe": ["CWE-209 (Generation of Error Message Containing Sensitive Information)"],
        "references": [
            "https://cwe.mitre.org/data/definitions/209.html",
        ],
    },
    "debug_endpoints_exposed": {
        "owasp": ["A05:2021 – Security Misconfiguration"],
        "cwe": ["CWE-200 (Exposure of Sensitive Information)"],
        "references": [
            "https://cwe.mitre.org/data/definitions/200.html",
        ],
    },
    "missing_security_headers": {
        "owasp": ["A05:2021 – Security Misconfiguration"],
        "cwe": ["CWE-693"],
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
        ],
    },
    # Rate Limit
    "missing_rate_limit_login": {
        "owasp": ["API4:2023 – Unrestricted Resource Consumption", "A07:2021 – Auth Failures"],
        "cwe": ["CWE-307"],
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/",
        ],
    },
    "missing_rate_limit_api": {
        "owasp": ["API4:2023 – Unrestricted Resource Consumption"],
        "cwe": ["CWE-770 (Allocation of Resources Without Limits)"],
        "references": [
            "https://cwe.mitre.org/data/definitions/770.html",
        ],
    },
    "rate_limit_bypass": {
        "owasp": ["API4:2023 – Unrestricted Resource Consumption"],
        "cwe": ["CWE-307"],
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/",
        ],
    },
    # Sensitive Data
    "secrets_in_js": {
        "owasp": ["A02:2021 – Cryptographic Failures"],
        "cwe": ["CWE-798 (Hardcoded Credentials)"],
        "references": [
            "https://cwe.mitre.org/data/definitions/798.html",
        ],
    },
    "api_overexposure": {
        "owasp": ["API3:2023 – Broken Object Property Level Authorization"],
        "cwe": ["CWE-200"],
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/",
        ],
    },
    "http_no_redirect": {
        "owasp": ["A02:2021 – Cryptographic Failures"],
        "cwe": ["CWE-319 (Cleartext Transmission)"],
        "references": [
            "https://cwe.mitre.org/data/definitions/319.html",
        ],
    },
    "missing_hsts": {
        "owasp": ["A02:2021 – Cryptographic Failures"],
        "cwe": ["CWE-319"],
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html",
        ],
    },
    "sensitive_file_exposure": {
        "owasp": ["A05:2021 – Security Misconfiguration", "A02:2021 – Cryptographic Failures"],
        "cwe": ["CWE-200"],
        "references": [
            "https://cwe.mitre.org/data/definitions/200.html",
        ],
    },
    # Business Logic
    "business_logic_negative_values": {
        "owasp": ["API6:2023 – Unrestricted Access to Business Flows"],
        "cwe": ["CWE-841 (Improper Enforcement of Behavioral Workflow)"],
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-business-flows/",
        ],
    },
    "coupon_abuse": {
        "owasp": ["API6:2023 – Unrestricted Access to Business Flows"],
        "cwe": ["CWE-841"],
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-business-flows/",
        ],
    },
    # Network
    "ssl_weakness": {
        "owasp": ["A02:2021 – Cryptographic Failures"],
        "cwe": ["CWE-319", "CWE-326 (Inadequate Encryption Strength)"],
        "references": [
            "https://datatracker.ietf.org/doc/html/rfc8446",
        ],
    },
    # Recon / Scan
    "port_discovery": {
        "owasp": [],
        "cwe": ["CWE-200 (Information Exposure)"],
        "references": [
            "https://nmap.org/",
        ],
    },
    "swagger_exposed": {
        "owasp": ["A05:2021 – Security Misconfiguration", "API9:2023"],
        "cwe": ["CWE-200"],
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/",
        ],
    },
    "directory_bruteforce": {
        "references": [
            "https://github.com/OJ/gobuster",
            "https://github.com/ffuf/ffuf",
        ],
    },
    "sensitive_path_exposed": {
        "owasp": ["A05:2021 – Security Misconfiguration"],
        "cwe": ["CWE-200"],
        "references": [
            "https://cwe.mitre.org/data/definitions/200.html",
        ],
    },
    "technology_fingerprint": {
        "references": [
            "https://www.morningstarsecurity.com/research/whatweb",
        ],
    },
}


def _lookup_kb(attack_type: str) -> Dict[str, Any]:
    """Lookup KB metadata for a given attack_type string."""
    # Exact match
    if attack_type in _KB_CATALOG:
        return _KB_CATALOG[attack_type]
    # Fallback: try substring match
    for key, value in _KB_CATALOG.items():
        if key in attack_type or attack_type in key:
            return value
    return {}


class KbEnrichedMixin:
    """Mixin that adds KB enrichment capabilities to BaseTool subclasses.

    Must be used alongside BaseTool (or a subclass) because it expects
    `self.tool_name` to exist.
    """

    def __init__(self, *args, **kwargs):
        # graph_db and vector_search are passed via kwargs by the updated
        # main.py initialization.  We pop them so they don't leak into
        # BaseTool's __init__ which does not expect them.
        self._graph_db = kwargs.pop("graph_db", None)
        self._vector_search = kwargs.pop("vector_search", None)
        self._kb_path = kwargs.pop("kb_path", None)
        super().__init__(*args, **kwargs)

    # ── Public API ───────────────────────────────────────────────────────────

    def enrich_finding(self, finding, attack_type: Optional[str] = None) -> Any:
        """Enrich a Finding model with KB references.

        Adds `kb_references` dict to the finding if the attack_type is known.
        Also sets a `references` string for human-readable reporting.
        """
        lookup_key = attack_type or getattr(finding, "attack_type", "")
        kb_meta = _lookup_kb(lookup_key)

        if not kb_meta:
            return finding

        # Build a single references string
        parts: List[str] = []
        for section, items in kb_meta.items():
            if section == "references":
                continue
            if items:
                parts.append(f"{section.upper()}: {', '.join(items)}")
        if kb_meta.get("references"):
            parts.append(f"Links: {', '.join(kb_meta['references'][:3])}")

        references_text = " | ".join(parts)

        # Attach to finding (Finding model has a `remediation` field and
        # Pydantic models may ignore unknown fields unless we add them)
        # We use the existing `remediation` field if it's empty, otherwise
        # we append.  We also attach a `kb_references` attribute dynamically.
        existing_remediation = getattr(finding, "remediation", None) or ""
        if existing_remediation and not existing_remediation.endswith("."):
            existing_remediation += "."
        if existing_remediation:
            finding.remediation = f"{existing_remediation} KB Refs: {references_text}"
        else:
            finding.remediation = f"KB Refs: {references_text}"

        # Store structured metadata on the finding as a private attr
        # (it will be serialised by model_dump if we add it to the model,
        #  but for now we keep it as an extra attr)
        object.__setattr__(finding, "_kb_references", kb_meta)

        return finding

    async def query_attack_chain(self, entry_attack: str, max_depth: int = 2) -> List[Dict[str, Any]]:
        """Query the KB graph for attack chains from an entry technique."""
        if self._graph_db is None:
            return []
        try:
            return await self._graph_db.get_attack_chain(entry_attack, max_depth=max_depth)
        except Exception as e:
            logger.warning(f"KB attack chain query failed: {e}")
            return []

    async def kb_search(self, query: str, top_k: int = 3) -> List[Dict[str, Any]]:
        """Run a vector search against the KB documents."""
        if self._vector_search is None:
            return []
        try:
            return await self._vector_search.search(query, top_k=top_k)
        except Exception as e:
            logger.warning(f"KB vector search failed: {e}")
            return []

    def get_kb_metadata(self, attack_type: str) -> Dict[str, Any]:
        """Return raw KB metadata for an attack type without mutating a finding."""
        return _lookup_kb(attack_type)
