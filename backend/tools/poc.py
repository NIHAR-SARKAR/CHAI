"""Proof of Concept generation tools module — KB-aligned edition.

Enriches PoC output with references from:
- research/digital_forensics/README.md (evidence preservation, chain of custody)
- research/incident_response/README.md (NIST lifecycle, containment)
- research/attack_frameworks/README.md (MITRE ATT&CK technique context)
"""
import logging
from typing import Dict, Any
from models.session import Finding
from tools.base import BaseTool
from tools.kb_integration import KbEnrichedMixin

logger = logging.getLogger(__name__)


class PocTools(BaseTool, KbEnrichedMixin):
    @property
    def tool_name(self) -> str:
        return "poc"

    @property
    def description(self) -> str:
        return (
            "Proof of Concept generation tools (KB-aligned). "
            "Generates step-by-step reproduction instructions enriched with KB references."
        )

    async def run_poc(self, session_id: str, finding_id: str, **kwargs) -> Dict[str, Any]:
        """Generate a proof of concept for a finding."""
        findings = []

        # Get the finding from session manager
        session_findings = await self._session.get_findings(session_id)
        target_finding = None
        for f in session_findings:
            if hasattr(f, 'id') and f.id == finding_id:
                target_finding = f
                break

        if not target_finding:
            return {
                "findings": [],
                "error": f"Finding {finding_id} not found",
                "raw": {},
            }

        # Enrich finding metadata for the PoC
        kb_meta = self.get_kb_metadata(target_finding.attack_type)
        kb_refs = ""
        if kb_meta:
            refs = kb_meta.get("references", [])
            kb_refs = f"\n### Knowledge Base References\n" + "\n".join(f"- {r}" for r in refs[:5])

        # Generate PoC based on finding type
        poc_content = f"""# Proof of Concept

## Finding: {target_finding.attack_type}
## Target: {target_finding.endpoint}
## Evidence: {target_finding.evidence}
## Severity: {target_finding.severity or 'Unknown'}
## CVSS: {target_finding.cvss_score or 'N/A'}

### Steps to Reproduce:
1. Access {target_finding.endpoint}
2. Observe the vulnerability
3. Review the evidence provided above

### Impact:
{target_finding.severity or 'Unknown'} severity issue detected.

### Recommendation:
{target_finding.remediation or 'Review and remediate the identified vulnerability.'}
{kb_refs}

### Chain of Custody Note:
- Session: {session_id}
- Finding ID: {finding_id}
- Tool: {self.tool_name}
- Preservation: evidence captured via automated audit log
"""

        f = Finding(
            session_id=session_id,
            attack_type="poc_generated",
            confidence=1.0,
            endpoint=target_finding.endpoint,
            evidence=poc_content,
            status="confirmed",
            cvss_score=0.0,
            severity="info",
        )
        findings.append(self.enrich_finding(f, attack_type="poc_generated"))

        return {"findings": [f.model_dump() for f in findings], "raw": {"poc": poc_content}}
