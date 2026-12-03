"""Emitter tests."""

import json
from pathlib import Path

import jsonschema

from qscout.cli import cbom_round_trip
from qscout.emit.cyclonedx import emit_cbom
from qscout.emit.report import render_html
from qscout.models import (
    CheckResult,
    Confidence,
    CryptoComponent,
    EvidenceType,
    Finding,
    QuantumStatus,
    ScanError,
    ScanResult,
    Severity,
)


def _schema_path() -> Path:
    return Path(__file__).parent.parent / "src" / "qscout" / "schemas" / "bom-1.6.schema.json"


def test_emit_cbom_structure() -> None:
    result = ScanResult(
        findings=[
            Finding(
                check_id="CRYPTO-002",
                title="RSA encrypt",
                result=CheckResult.FAIL,
                severity=Severity.HIGH,
                evidence_type=EvidenceType.SOURCE,
                confidence=Confidence.CONFIRMED,
                location="app.py",
                message="RSA encryption",
                algorithm="RSA",
            )
        ],
        components=[
            CryptoComponent(
                name="RSA",
                algorithm="RSA",
                bom_ref="ref-1",
                key_size=2048,
                asset_type="algorithm",
                parameter_set="2048",
                primitive="pke",
                classical_security_level=2048,
                nist_quantum_security_level=0,
                quantum_status=QuantumStatus.QUANTUM_VULNERABLE,
            ),
        ],
        target="test-app",
        errors=[
            ScanError(path="bad.pem", error_type="certificate_parse_error", message="invalid"),
        ],
        skipped_files=["/tmp/huge.bin"],
    )
    cbom = emit_cbom(result)
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert len(cbom["components"]) == 1
    assert len(cbom["vulnerabilities"]) == 1
    crypto = cbom["components"][0]["cryptoProperties"]
    assert crypto["assetType"] == "algorithm"
    assert "algorithmProperties" in crypto
    assert crypto["algorithmProperties"]["primitive"] == "pke"
    props = {p["name"]: p["value"] for p in cbom["properties"]}
    assert props["qscout:error-count"] == "1"
    assert props["qscout:skipped-file-count"] == "1"


def test_cbom_validates_against_cyclonedx_schema() -> None:
    result = ScanResult(
        findings=[
            Finding(
                check_id="CRYPTO-011",
                title="PQC present",
                result=CheckResult.INFO,
                severity=Severity.INFO,
                evidence_type=EvidenceType.SOURCE,
                confidence=Confidence.CONFIRMED,
                location="app.py",
                message="ML-KEM-768 present",
                algorithm="ML-KEM-768",
            )
        ],
        components=[
            CryptoComponent(
                name="ML-KEM-768",
                algorithm="ML-KEM-768",
                bom_ref="ref-kem",
                asset_type="algorithm",
                parameter_set="768",
                primitive="kem",
                nist_quantum_security_level=3,
                quantum_status=QuantumStatus.POST_QUANTUM,
            ),
        ],
        target="schema-test",
    )
    cbom = emit_cbom(result)
    schema = json.loads(_schema_path().read_text(encoding="utf-8"))
    jsonschema.validate(cbom, schema)


def test_vendored_schema_has_license() -> None:
    license_path = _schema_path().parent / "LICENSE"
    assert license_path.exists()
    text = license_path.read_text(encoding="utf-8")
    assert "Apache" in text
    assert "cyclonedx.org" in text


def test_cbom_round_trip_preserves_findings() -> None:
    original = ScanResult(
        findings=[
            Finding(
                check_id="CRYPTO-002",
                title="RSA encrypt",
                result=CheckResult.FAIL,
                severity=Severity.HIGH,
                evidence_type=EvidenceType.SOURCE,
                confidence=Confidence.CONFIRMED,
                location="app.py",
                message="RSA encryption",
                algorithm="RSA",
                metadata={"line": 42},
            )
        ],
        components=[
            CryptoComponent(
                name="RSA",
                algorithm="RSA",
                bom_ref="ref-1",
                key_size=2048,
                asset_type="algorithm",
                primitive="pke",
            ),
        ],
        target="round-trip-test",
        errors=[ScanError(path="x", error_type="read_error", message="fail")],
        skipped_files=["/skipped"],
    )
    restored = cbom_round_trip(original)
    assert len(restored.findings) == 1
    f = restored.findings[0]
    assert f.check_id == "CRYPTO-002"
    assert f.severity == Severity.HIGH
    assert f.result == CheckResult.FAIL
    assert f.algorithm == "RSA"
    assert f.metadata == {"line": 42}
    assert len(restored.components) == 1
    assert restored.components[0].bom_ref == "ref-1"
    assert len(restored.errors) == 1
    assert restored.skipped_files == ["/skipped"]


def test_render_html_accessibility() -> None:
    result = ScanResult(
        findings=[
            Finding(
                check_id="CRYPTO-001",
                title="Weak RSA",
                result=CheckResult.FAIL,
                severity=Severity.HIGH,
                evidence_type=EvidenceType.CERTIFICATE,
                confidence=Confidence.CONFIRMED,
                location='cert.pem"><script>alert(1)</script>',
                message="1024-bit RSA",
            )
        ],
        target="demo",
        errors=[ScanError(path="bad.json", error_type="json_parse_error", message="bad")],
        skipped_files=["/big/file"],
    )
    html = render_html(result)
    assert "<h1>" in html
    assert 'role="main"' in html
    assert "<caption>" in html
    assert 'scope="col"' in html
    assert "focus-visible" in html
    assert "Critical" in html or "High" in html
    assert "<script>" not in html
    assert "Scan errors:" in html
    assert "Skipped files:" in html
    assert "json_parse_error" in html
    assert "Current state" in html
    assert "Where to go next" in html
    assert "Evidence ledger" in html
    assert "Unknown is deliberate" in html
    assert "NIST IR 8547" in html


def test_render_html_hostile_certificate_hostname() -> None:
    result = ScanResult(
        findings=[
            Finding(
                check_id="CRYPTO-009",
                title="Cert issue",
                result=CheckResult.FAIL,
                severity=Severity.MEDIUM,
                evidence_type=EvidenceType.CERTIFICATE,
                confidence=Confidence.CONFIRMED,
                location="CN=<img src=x onerror=alert(1)>",
                message="expired",
            )
        ],
        target="demo",
    )
    html = render_html(result)
    assert "<img" not in html
    assert "&lt;img" in html


def test_render_html_never_turns_empty_evidence_green() -> None:
    result = ScanResult(findings=[], target="empty", negative_scope=[])
    html = render_html(result)
    assert "No blocking finding observed" in html
    assert "This is not a readiness claim" in html
    assert "post-quantum ready" not in html.lower()
    assert html.count('class="state state-unknown"') == 4


def test_render_html_prioritizes_coverage_failures() -> None:
    result = ScanResult(
        findings=[],
        target="partial",
        errors=[ScanError(path="bad.pem", error_type="parse_error", message="invalid")],
        skipped_files=["large.bin"],
    )
    html = render_html(result)
    assert "Coverage" in html
    assert "Incomplete" in html
    assert "Close the evidence gaps" in html
    assert "bad.pem" in html
    assert "large.bin" in html


def test_render_html_separates_key_agreement_from_signatures() -> None:
    result = ScanResult(
        findings=[
            Finding(
                check_id="CRYPTO-003",
                title="ECDH",
                result=CheckResult.FAIL,
                severity=Severity.HIGH,
                evidence_type=EvidenceType.CONFIG,
                confidence=Confidence.CONFIRMED,
                location="tls.conf",
                message="ECDH key agreement detected",
            )
        ],
        target="service",
    )
    html = render_html(result)
    assert "Key establishment" in html
    assert "Authentication and signing" in html
    assert "1 action" in html
    assert "RFC 10024" in html
    assert "For SSH" in html
    assert html.count('tabindex="0"') == 2


def test_render_html_preserves_finding_result() -> None:
    result = ScanResult(
        findings=[
            Finding(
                check_id="CRYPTO-001",
                title="RSA key size",
                result=CheckResult.INFO,
                severity=Severity.HIGH,
                evidence_type=EvidenceType.ENDPOINT,
                confidence=Confidence.CONFIRMED,
                location="ssh:host",
                message="RSA key size unknown; manual verification required",
            )
        ],
        target="service",
    )
    html = render_html(result)
    assert '<span class="state state-unknown">info</span>' in html
    pki = html.split('id="area-pki"', 1)[1].split("</article>", 1)[0]
    assert "Unknown" in pki
    assert "observed" not in pki
    assert "Incomplete" in html
    assert "1 manual check" in html
    assert "Verify unresolved evidence" in html
    assert "0 positive or contextual" in html


def test_render_html_routes_pqc_algorithms_without_overstating_other_areas() -> None:
    result = ScanResult(
        findings=[
            Finding(
                check_id="CRYPTO-011",
                title="PQC present",
                result=CheckResult.INFO,
                severity=Severity.INFO,
                evidence_type=EvidenceType.CONFIG,
                confidence=Confidence.CONFIRMED,
                location="tls.conf",
                message="ML-KEM-768 present",
                algorithm="ML-KEM-768",
            ),
            Finding(
                check_id="CRYPTO-011",
                title="PQC present",
                result=CheckResult.INFO,
                severity=Severity.INFO,
                evidence_type=EvidenceType.CONFIG,
                confidence=Confidence.CONFIRMED,
                location="signing.conf",
                message="ML-DSA-65 present",
                algorithm="ML-DSA-65",
            ),
        ],
        target="service",
    )
    html = render_html(result)
    key = html.split('id="area-key-establishment"', 1)[1].split("</article>", 1)[0]
    auth = html.split('id="area-authentication"', 1)[1].split("</article>", 1)[0]
    pki = html.split('id="area-pki"', 1)[1].split("</article>", 1)[0]
    assert "1 observed" in key
    assert "1 observed" in auth
    assert "Unknown" in pki


def test_render_html_keeps_unmapped_failures_actionable() -> None:
    result = ScanResult(
        findings=[
            Finding(
                check_id="CUSTOM-001",
                title="Imported check",
                result=CheckResult.FAIL,
                severity=Severity.HIGH,
                evidence_type=EvidenceType.ENDPOINT,
                confidence=Confidence.CONFIRMED,
                location="endpoint:example.com",
                message="Imported failure",
            )
        ],
        target="service",
        negative_scope=[],
    )
    html = render_html(result)
    assert "Review unmapped findings" in html
    assert "CUSTOM-001" in html
    assert "No action finding was observed" not in html


def test_render_html_orders_remediation_by_finding_rank() -> None:
    result = ScanResult(
        findings=[
            Finding(
                check_id="CRYPTO-003",
                title="ECDH",
                result=CheckResult.FAIL,
                severity=Severity.HIGH,
                evidence_type=EvidenceType.CONFIG,
                confidence=Confidence.CONFIRMED,
                location="tls.conf",
                message="ECDH key agreement detected",
            ),
            Finding(
                check_id="CRYPTO-006",
                title="Embedded key",
                result=CheckResult.FAIL,
                severity=Severity.CRITICAL,
                evidence_type=EvidenceType.SOURCE,
                confidence=Confidence.CONFIRMED,
                location="app.py",
                message="Private key embedded in source",
            ),
        ],
        target="service",
        negative_scope=[],
    )
    html = render_html(result)
    actions = html.split('<section id="actions"', 1)[1].split("</section>", 1)[0]
    assert actions.index("Code, keys and dependencies") < actions.index("Key establishment")


def test_render_html_routes_certificate_evidence_to_pki() -> None:
    result = ScanResult(
        findings=[
            Finding(
                check_id="CRYPTO-004",
                title="Classical key",
                result=CheckResult.FAIL,
                severity=Severity.MEDIUM,
                evidence_type=EvidenceType.CERTIFICATE,
                confidence=Confidence.CONFIRMED,
                location="cert.pem",
                message="RSA classical asymmetric key detected",
            ),
            Finding(
                check_id="CRYPTO-007",
                title="Weak certificate hash",
                result=CheckResult.FAIL,
                severity=Severity.HIGH,
                evidence_type=EvidenceType.CERTIFICATE,
                confidence=Confidence.CONFIRMED,
                location="cert.pem",
                message="SHA-1 certificate signature",
            ),
        ],
        target="service",
        negative_scope=[],
    )
    html = render_html(result)
    pki = html.split('id="area-pki"', 1)[1].split("</article>", 1)[0]
    auth = html.split('id="area-authentication"', 1)[1].split("</article>", 1)[0]
    inventory = html.split('id="area-inventory"', 1)[1].split("</article>", 1)[0]
    assert "2 action" in pki
    assert "Unknown" in auth
    assert "Unknown" in inventory


def test_render_html_guidance_covers_application_crypto_and_exposed_keys() -> None:
    result = ScanResult(
        findings=[
            Finding(
                check_id="CRYPTO-002",
                title="RSA encryption",
                result=CheckResult.FAIL,
                severity=Severity.HIGH,
                evidence_type=EvidenceType.SOURCE,
                confidence=Confidence.CONFIRMED,
                location="app.py",
                message="RSA encryption detected",
            ),
            Finding(
                check_id="CRYPTO-006",
                title="Embedded key",
                result=CheckResult.FAIL,
                severity=Severity.CRITICAL,
                evidence_type=EvidenceType.SOURCE,
                confidence=Confidence.CONFIRMED,
                location="app.py",
                message="Private key embedded in source",
            ),
        ],
        target="service",
        negative_scope=[],
    )
    html = render_html(result)
    assert "application-level flows" in html
    assert "disable flagged legacy protocols or weak ciphers" in html
    assert "Revoke or rotate exposed keys" in html
    assert "outline: 3px solid #005fcc" in html
    assert "outline-color: #7dd3fc" in html


def test_render_html_routes_dsa_certificates_and_ssh_host_keys() -> None:
    result = ScanResult(
        findings=[
            Finding(
                check_id="CRYPTO-005",
                title="DSA key",
                result=CheckResult.FAIL,
                severity=Severity.HIGH,
                evidence_type=EvidenceType.CERTIFICATE,
                confidence=Confidence.CONFIRMED,
                location="cert.pem",
                message="DSA certificate key detected",
            ),
            Finding(
                check_id="CRYPTO-001",
                title="Weak RSA host key",
                result=CheckResult.FAIL,
                severity=Severity.HIGH,
                evidence_type=EvidenceType.ENDPOINT,
                confidence=Confidence.CONFIRMED,
                location="ssh:example.com",
                message="RSA host key is 1024 bits",
            ),
        ],
        target="service",
        negative_scope=[],
    )
    html = render_html(result)
    pki = html.split('id="area-pki"', 1)[1].split("</article>", 1)[0]
    auth = html.split('id="area-authentication"', 1)[1].split("</article>", 1)[0]
    assert "1 action" in pki
    assert "1 action" in auth
    assert "Replace weak SSH host keys" in auth


def test_render_html_wraps_unmapped_check_ids() -> None:
    long_id = "CUSTOM" + "X" * 300
    result = ScanResult(
        findings=[
            Finding(
                check_id=long_id,
                title="Imported check",
                result=CheckResult.FAIL,
                severity=Severity.HIGH,
                evidence_type=EvidenceType.ENDPOINT,
                confidence=Confidence.CONFIRMED,
                location="endpoint:example.com",
                message="Imported failure",
            )
        ],
        target="service",
        negative_scope=[],
    )
    html = render_html(result)
    assert long_id in html
    assert ".action-card p { overflow-wrap: anywhere; }" in html
