"""Analysis tools module — KB-aligned edition.

Enriches analysis output with references from:
- research/monitoring/README.md (SOC workflows, detection types, metrics)
- research/threat_intelligence/README.md (IOCs, TTPs, pyramid of pain)
- research/attack_frameworks/README.md (MITRE ATT&CK coverage mapping)
"""
import logging
import json
from typing import Dict, Any, List
from models.session import Finding
from tools.base import BaseTool
from tools.kb_integration import KbEnrichedMixin

logger = logging.getLogger(__name__)


class AnalyzeTools(BaseTool, KbEnrichedMixin):
    @property
    def tool_name(self) -> str:
        return "analyze"

    @property
    def description(self) -> str:
        return (
            "Findings analysis and digest generation (KB-aligned). "
            "Maps findings to ATT&CK techniques and produces threat-intel summaries."
        )

    async def run_analyze(self, session_id: str, **kwargs) -> Dict[str, Any]:
        """Analyze findings and generate summary."""
        findings = await self._session.get_findings(session_id)

        # Categorize findings
        by_type = {}
        by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        attack_types_seen = set()

        for f in findings:
            attack_type = f.attack_type
            if attack_type not in by_type:
                by_type[attack_type] = []
            by_type[attack_type].append(f)
            attack_types_seen.add(attack_type)

            severity = f.severity or "info"
            if severity in by_severity:
                by_severity[severity] += 1

        # Build KB coverage summary
        kb_coverage = {}
        for at in attack_types_seen:
            meta = self.get_kb_metadata(at)
            kb_coverage[at] = {
                "has_kb_mapping": bool(meta),
                "owasp": meta.get("owasp", []),
                "cwe": meta.get("cwe", []),
                "attack": meta.get("attack", []),
            }

        summary = {
            "total_findings": len(findings),
            "by_type": {k: len(v) for k, v in by_type.items()},
            "by_severity": by_severity,
            "confirmed": len([f for f in findings if f.status == "confirmed"]),
            "potential": len([f for f in findings if f.status == "potential"]),
            "kb_coverage": kb_coverage,
        }

        return {
            "findings": [],
            "raw": {"summary": summary},
            "summary": summary,
        }

    async def build_planner_digest(self, session_id: str) -> Dict[str, Any]:
        """Build a compact digest for the AI planner with KB context."""
        logger.info(f"[DIGEST] Building planner digest for session={session_id}")
        session = await self._session.get_session(session_id)
        findings = await self._session.get_findings(session_id)
        logger.info(f"[DIGEST] Session loaded: target={session.target if session else 'NONE'}, "
                     f"status={session.status if session else 'NONE'}, "
                     f"findings_in_db={len(findings)}")

        # Get already tested items from findings attack types
        already_tested = list(set([f.attack_type for f in findings]))

        # Get confirmed findings with high confidence
        confirmed = [
            {
                "attack_type": f.attack_type,
                "endpoint": f.endpoint,
                "severity": f.severity,
                "cvss": f.cvss_score,
            }
            for f in findings
            if f.status == "confirmed" and f.confidence >= 0.7
        ]

        # Query KB for suggested next techniques based on current findings
        kb_suggestions = []
        if self._graph_db and confirmed:
            try:
                entry = confirmed[0]["attack_type"]
                chains = await self._graph_db.get_attack_chain(entry, max_depth=2)
                kb_suggestions = [
                    {"technique": c["to_technique"], "probability": c.get("probability", 0)}
                    for c in chains[:3]
                ]
            except Exception as e:
                logger.warning(f"[DIGEST] KB attack chain query failed: {e}")

        digest = {
            "target": session.target if session else "unknown",
            "scope": session.scope if session else [],
            "context": session.context if session else "",
            "already_tested": already_tested,
            "confirmed_findings": confirmed,
            "total_findings": len(findings),
            "test_type": session.test_type if session else "web_app",
            "kb_suggestions": kb_suggestions,
        }
        logger.info(f"[DIGEST] Built: target={digest['target']}, "
                     f"already_tested={already_tested}, "
                     f"confirmed={len(confirmed)}, total={len(findings)}, "
                     f"kb_suggestions={len(kb_suggestions)}")
        return digest
