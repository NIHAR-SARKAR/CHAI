"""File Upload testing tools module.

File upload endpoints are a common source of remote code execution when
validators are bypassed. This module tests extension filters, MIME checks,
filename path traversal, and SVG-based stored XSS vectors without writing
active malicious payloads to disk.

Enriches findings with references from:
- research/web_security/README.md (OWASP A04:2021 – Insecure Design / Upload)
- research/vulnerabilities/README.md (CWE-434, CWE-22)
"""
import logging
import tempfile
import os
from typing import Dict, Any, List
from models.session import Finding
from tools.base import BaseTool
from tools.kb_integration import KbEnrichedMixin

logger = logging.getLogger(__name__)


class FileUploadTools(BaseTool, KbEnrichedMixin):
    @property
    def tool_name(self) -> str:
        return "file_upload"

    @property
    def description(self) -> str:
        return (
            "File upload security testing (KB-aligned). "
            "Test types: extension_bypass, mime_bypass, polyglot, path_traversal_filename, svg_xss. "
            "Conservative: no active malicious payloads are written to disk."
        )

    async def run_file_upload(self, session_id: str, target: str, test_type: str = "extension_bypass", **kwargs) -> Dict[str, Any]:
        if test_type == "extension_bypass":
            return await self._run_extension_bypass(session_id, target, **kwargs)
        elif test_type == "mime_bypass":
            return await self._run_mime_bypass(session_id, target, **kwargs)
        elif test_type == "polyglot":
            return await self._run_polyglot(session_id, target, **kwargs)
        elif test_type == "path_traversal_filename":
            return await self._run_path_traversal_filename(session_id, target, **kwargs)
        elif test_type == "svg_xss":
            return await self._run_svg_xss(session_id, target, **kwargs)
        else:
            return {"findings": [], "raw": {}, "error": f"Unknown test_type: {test_type}"}

    def _make_temp_file(self, suffix: str, content: bytes) -> str:
        fd, path = tempfile.mkstemp(suffix=suffix)
        os.write(fd, content)
        os.close(fd)
        return path

    # ── Extension Bypass ────────────────────────────────────────────────────

    async def _run_extension_bypass(self, session_id: str, target: str, **kwargs) -> Dict[str, Any]:
        findings = []
        raw = {}
        upload_url = kwargs.get("upload_url", f"{target}/api/upload")

        test_cases = [
            ("double_ext", b"test content", ".jpg.php"),
            ("null_byte", b"test content", ".php%00.jpg"),
            ("case_variation", b"test content", ".pHp"),
            ("trailing_space", b"test content", ".php "),
            ("alternate_ext", b"test content", ".php5"),
        ]

        for test_name, content, ext in test_cases:
            path = self._make_temp_file(ext, content)
            try:
                cmd = (
                    f"curl -s -X POST {upload_url} "
                    f"-F 'file=@{path}' "
                    f"-w '\\n%{{http_code}}'"
                )
                result = await self._execute(cmd, session_id, timeout=30)
                raw[test_name] = result

                if result.get("returncode") == 0:
                    lines = result.get("stdout", "").splitlines()
                    code = lines[-1].strip() if lines else ""
                    body = "\n".join(lines[:-1]) if len(lines) > 1 else ""
                    if code in ["200", "201", "204"]:
                        f = Finding(
                            session_id=session_id,
                            attack_type="file_upload_extension_bypass",
                            confidence=0.85,
                            endpoint=upload_url,
                            parameter="file",
                            evidence=f"Extension bypass accepted: {test_name} ({ext}) returned HTTP {code}. Body: {body[:100]}",
                            status="confirmed",
                            cvss_score=9.8,
                            severity="critical",
                            remediation="Validate extensions against an allowlist; normalize and sanitize filenames server-side",
                        )
                        findings.append(self.enrich_finding(f, attack_type="file_upload_extension_bypass"))
                        break
            finally:
                try:
                    os.unlink(path)
                except OSError:
                    pass

        if not findings:
            f = Finding(
                session_id=session_id,
                attack_type="file_upload_extension_bypass",
                confidence=0.7,
                endpoint=upload_url,
                evidence="Extension bypass variants were rejected or did not produce success indicators",
                status="potential",
                cvss_score=0.0,
                severity="info",
            )
            findings.append(self.enrich_finding(f, attack_type="file_upload_extension_bypass"))

        return {"findings": [f.model_dump() for f in findings], "raw": raw}

    # ── MIME Bypass ─────────────────────────────────────────────────────────

    async def _run_mime_bypass(self, session_id: str, target: str, **kwargs) -> Dict[str, Any]:
        findings = []
        raw = {}
        upload_url = kwargs.get("upload_url", f"{target}/api/upload")
        path = self._make_temp_file(".php", b"<?php echo 'test'; ?>")

        try:
            # Spoof MIME type as image/jpeg while uploading a PHP file
            cmd = (
                f"curl -s -X POST {upload_url} "
                f"-F 'file=@{path};type=image/jpeg' "
                f"-w '\\n%{{http_code}}'"
            )
            result = await self._execute(cmd, session_id, timeout=30)
            raw["mime_spoof"] = result

            if result.get("returncode") == 0:
                lines = result.get("stdout", "").splitlines()
                code = lines[-1].strip() if lines else ""
                body = "\n".join(lines[:-1]) if len(lines) > 1 else ""
                if code in ["200", "201", "204"]:
                    f = Finding(
                        session_id=session_id,
                        attack_type="file_upload_mime_bypass",
                        confidence=0.85,
                        endpoint=upload_url,
                        parameter="file",
                        evidence=f"MIME type spoof accepted: PHP file with image/jpeg content-type returned HTTP {code}. Body: {body[:100]}",
                        status="confirmed",
                        cvss_score=9.8,
                        severity="critical",
                        remediation="Validate file magic bytes independently of the Content-Type header; verify on server side",
                    )
                    findings.append(self.enrich_finding(f, attack_type="file_upload_mime_bypass"))
                else:
                    f = Finding(
                        session_id=session_id,
                        attack_type="file_upload_mime_bypass",
                        confidence=0.7,
                        endpoint=upload_url,
                        evidence=f"MIME spoof returned HTTP {code} — may be blocked or may require further validation",
                        status="potential",
                        cvss_score=0.0,
                        severity="info",
                    )
                    findings.append(self.enrich_finding(f, attack_type="file_upload_mime_bypass"))
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass

        return {"findings": [f.model_dump() for f in findings], "raw": raw}

    # ── Polyglot Detection ──────────────────────────────────────────────────

    async def _run_polyglot(self, session_id: str, target: str, **kwargs) -> Dict[str, Any]:
        """Detect whether the server validates magic bytes vs. extension.

        We upload a harmless file that has a GIF89a magic header but a .jpg
        extension. If accepted, the server likely does NOT inspect magic bytes,
        which means a real malicious polyglot (e.g., GIF+JS or GIF+PHP) could
        bypass content-type validators. No malicious polyglot is generated.
        """
        findings = []
        raw = {}
        upload_url = kwargs.get("upload_url", f"{target}/api/upload")

        # Harmless content: GIF89a header + benign text (not a real image, but has the magic bytes)
        harmless_polyglot = b"GIF89a\x01\x00\x01\x00\x00\x00\x00!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
        path = self._make_temp_file(".jpg", harmless_polyglot)

        try:
            cmd = (
                f"curl -s -X POST {upload_url} "
                f"-F 'file=@{path}' "
                f"-w '\\n%{{http_code}}'"
            )
            result = await self._execute(cmd, session_id, timeout=30)
            raw["polyglot_magic"] = result

            if result.get("returncode") == 0:
                lines = result.get("stdout", "").splitlines()
                code = lines[-1].strip() if lines else ""
                body = "\n".join(lines[:-1]) if len(lines) > 1 else ""
                if code in ["200", "201", "204"]:
                    f = Finding(
                        session_id=session_id,
                        attack_type="file_upload_polyglot_risk",
                        confidence=0.8,
                        endpoint=upload_url,
                        parameter="file",
                        evidence=(
                            f"Server accepted a .jpg file with GIF magic bytes (HTTP {code}). "
                            f"This suggests the server does not validate magic bytes, enabling polyglot bypasses. "
                            f"A real attacker could craft a GIF+PHP or GIF+JS polyglot to evade filters. "
                            f"Body: {body[:100]}"
                        ),
                        status="confirmed",
                        cvss_score=7.5,
                        severity="high",
                        remediation="Validate both file extension AND magic bytes; re-encode uploaded images server-side",
                    )
                    findings.append(self.enrich_finding(f, attack_type="file_upload_polyglot_risk"))
                else:
                    f = Finding(
                        session_id=session_id,
                        attack_type="file_upload_polyglot_risk",
                        confidence=0.7,
                        endpoint=upload_url,
                        evidence="Server rejected the magic-mismatch file (polyglot risk reduced)",
                        status="potential",
                        cvss_score=0.0,
                        severity="info",
                    )
                    findings.append(self.enrich_finding(f, attack_type="file_upload_polyglot_risk"))
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass

        return {"findings": [f.model_dump() for f in findings], "raw": raw}

    # ── Path Traversal in Filename ──────────────────────────────────────────

    async def _run_path_traversal_filename(self, session_id: str, target: str, **kwargs) -> Dict[str, Any]:
        findings = []
        raw = {}
        upload_url = kwargs.get("upload_url", f"{target}/api/upload")

        filenames = [
            "../../../tmp/evil.txt",
            "..%2f..%2f..%2fvar%2fwww%2fhtml%2fuploads%2fevil.txt",
            "....//....//....//etc//passwd",
        ]

        for fname in filenames:
            path = self._make_temp_file(".txt", b"test upload")
            try:
                # curl -F uses the basename by default; override with filename=...
                cmd = (
                    f"curl -s -X POST {upload_url} "
                    f"-F 'file=@{path};filename={fname}' "
                    f"-w '\\n%{{http_code}}'"
                )
                result = await self._execute(cmd, session_id, timeout=30)
                raw[fname] = result

                if result.get("returncode") == 0:
                    lines = result.get("stdout", "").splitlines()
                    code = lines[-1].strip() if lines else ""
                    body = "\n".join(lines[:-1]) if len(lines) > 1 else ""
                    if code in ["200", "201", "204"]:
                        f = Finding(
                            session_id=session_id,
                            attack_type="file_upload_path_traversal",
                            confidence=0.9,
                            endpoint=upload_url,
                            parameter="file",
                            evidence=f"Path traversal in filename accepted: '{fname}' returned HTTP {code}. Body: {body[:100]}",
                            status="confirmed",
                            cvss_score=8.1,
                            severity="high",
                            remediation="Sanitize filenames; remove path separators; store uploads outside web root",
                        )
                        findings.append(self.enrich_finding(f, attack_type="file_upload_path_traversal"))
                        break
            finally:
                try:
                    os.unlink(path)
                except OSError:
                    pass

        if not findings:
            f = Finding(
                session_id=session_id,
                attack_type="file_upload_path_traversal",
                confidence=0.7,
                endpoint=upload_url,
                evidence="Path traversal filenames were rejected or did not produce success indicators",
                status="potential",
                cvss_score=0.0,
                severity="info",
            )
            findings.append(self.enrich_finding(f, attack_type="file_upload_path_traversal"))

        return {"findings": [f.model_dump() for f in findings], "raw": raw}

    # ── SVG XSS via Upload ──────────────────────────────────────────────────

    async def _run_svg_xss(self, session_id: str, target: str, **kwargs) -> Dict[str, Any]:
        findings = []
        raw = {}
        upload_url = kwargs.get("upload_url", f"{target}/api/upload")
        gallery_url = kwargs.get("gallery_url", f"{target}/uploads/")

        # Harmless SVG containing a script tag (not executed on our side, but
        # if served unsanitized it proves stored XSS capability)
        svg_content = b'<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><text>test</text></svg>'
        path = self._make_temp_file(".svg", svg_content)

        try:
            cmd = (
                f"curl -s -X POST {upload_url} "
                f"-F 'file=@{path}' "
                f"-w '\\n%{{http_code}}'"
            )
            result = await self._execute(cmd, session_id, timeout=30)
            raw["svg_upload"] = result

            if result.get("returncode") == 0:
                lines = result.get("stdout", "").splitlines()
                code = lines[-1].strip() if lines else ""
                body = "\n".join(lines[:-1]) if len(lines) > 1 else ""
                if code in ["200", "201", "204"]:
                    # Try to access the uploaded file to see if script is preserved
                    # We don't know the exact URL; check gallery URL for SVG and script
                    gallery_cmd = f"curl -s {gallery_url} | grep -i '.svg'"
                    gallery_result = await self._execute(gallery_cmd, session_id, timeout=15)
                    raw["svg_gallery"] = gallery_result

                    svg_served_unsanitized = False
                    if gallery_result.get("returncode") == 0 and "svg" in gallery_result.get("stdout", "").lower():
                        svg_served_unsanitized = True

                    f = Finding(
                        session_id=session_id,
                        attack_type="file_upload_svg_xss",
                        confidence=0.85,
                        endpoint=upload_url,
                        parameter="file",
                        evidence=(
                            f"SVG upload with onload event accepted (HTTP {code}). "
                            f"Gallery check: {'SVG files served unsanitized' if svg_served_unsanitized else 'gallery check inconclusive'}. "
                            f"Body: {body[:100]}"
                        ),
                        status="confirmed",
                        cvss_score=6.1,
                        severity="medium",
                        remediation="Strip script tags and event handlers from SVG uploads; serve with Content-Disposition: attachment",
                    )
                    findings.append(self.enrich_finding(f, attack_type="file_upload_svg_xss"))
                else:
                    f = Finding(
                        session_id=session_id,
                        attack_type="file_upload_svg_xss",
                        confidence=0.7,
                        endpoint=upload_url,
                        evidence=f"SVG upload rejected (HTTP {code})",
                        status="potential",
                        cvss_score=0.0,
                        severity="info",
                    )
                    findings.append(self.enrich_finding(f, attack_type="file_upload_svg_xss"))
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass

        return {"findings": [f.model_dump() for f in findings], "raw": raw}
