"""Self-contained, coverage-explicit HTML report generator."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from qscout.models import PrioritizedFinding, ScanResult
from qscout.security import escape_html, sanitize_location


@dataclass(frozen=True)
class ReadinessArea:
    slug: str
    title: str
    description: str
    check_ids: frozenset[str]
    destination: str
    source_label: str
    source_url: str


AREAS = (
    ReadinessArea(
        "key-establishment",
        "Key establishment",
        "TLS, RSA transport, finite-field DH and elliptic-curve key agreement.",
        frozenset({"CRYPTO-002", "CRYPTO-003", "CRYPTO-008"}),
        "For application-level flows, identify what the encryption or key agreement protects and plan an approved migration. For TLS, disable flagged legacy protocols or weak ciphers, verify rejection, then use standardized hybrid key agreement and verify negotiation. For SSH, inventory the negotiated KEX and upgrade when a supported post-quantum or hybrid KEX is available; TLS migration does not cover SSH.",
        "RFC 10024 for TLS",
        "https://www.rfc-editor.org/rfc/rfc10024.html",
    ),
    ReadinessArea(
        "authentication",
        "Authentication and signing",
        "Classical signatures, SSH host keys, software signing and stateful signature schemes.",
        frozenset({"CRYPTO-004", "CRYPTO-005", "CRYPTO-012"}),
        "Replace weak SSH host keys and verify the deployed key. Inventory each signing use and plan an upgrade to an approved post-quantum signature with an operational key-lifecycle design.",
        "NIST FIPS 204 and 205",
        "https://www.nist.gov/news-events/news/2024/08/announcing-approval-three-federal-information-processing-standards-fips",
    ),
    ReadinessArea(
        "pki",
        "Certificates and trust",
        "X.509 certificates, trust anchors and public-key strength.",
        frozenset({"CRYPTO-001", "CRYPTO-009"}),
        "Map certificate issuers, trust anchors and renewal paths; test post-quantum certificate and trust-store changes before rollout.",
        "NIST IR 8547",
        "https://csrc.nist.gov/pubs/ir/8547/final",
    ),
    ReadinessArea(
        "inventory",
        "Code, keys and dependencies",
        "Embedded key material, deprecated hashes and unresolved cryptographic libraries.",
        frozenset({"CRYPTO-006", "CRYPTO-007", "CRYPTO-010"}),
        "Revoke or rotate exposed keys as applicable, remove embedded key material, replace deprecated hashes in security uses, and resolve libraries to the algorithms and functions actually used.",
        "NIST migration inventory guidance",
        "https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/",
    ),
)


def render_html(
    scan_result: ScanResult,
    prioritized: list[PrioritizedFinding] | None = None,
) -> str:
    """Render a self-contained report that never turns missing coverage into green."""
    findings = prioritized or [
        PrioritizedFinding(**f.model_dump(), priority_score=0.0) for f in scan_result.findings
    ]
    ordered = sorted(findings, key=_finding_sort_key)
    fail_count = sum(f.result.value == "fail" for f in ordered)
    info_count = sum(f.result.value == "info" and not _is_unresolved_finding(f) for f in ordered)
    error_count = len(scan_result.errors)
    skipped_count = len(scan_result.skipped_files)
    unresolved_count = sum(_is_unresolved_finding(f) for f in ordered)
    coverage_incomplete = bool(
        error_count or skipped_count or unresolved_count or scan_result.negative_scope
    )

    if fail_count:
        headline, headline_tone = "Action required", "action"
        headline_detail = f"{fail_count} observed finding{_plural(fail_count)} need review."
    else:
        headline, headline_tone = "No blocking finding observed", "info"
        headline_detail = "This is not a readiness claim; unobserved surfaces remain unknown."

    coverage_label = "Incomplete" if coverage_incomplete else "No gaps recorded"
    area_cards = "".join(_render_area(area, ordered) for area in AREAS)
    action_cards = _render_actions(scan_result, ordered)
    finding_rows = "".join(_render_finding_row(f) for f in ordered)
    error_rows = "".join(
        "<tr>"
        f"<td><code>{escape_html(e.path)}</code></td>"
        f"<td>{escape_html(e.error_type)}</td>"
        f"<td>{escape_html(e.message)}</td>"
        "</tr>"
        for e in scan_result.errors
    )
    skipped_items = "".join(
        f"<li><code>{escape_html(path)}</code></li>" for path in scan_result.skipped_files[:50]
    )
    if skipped_count > 50:
        skipped_items += f"<li>... and {skipped_count - 50} more.</li>"
    negative_items = "".join(f"<li>{escape_html(item)}</li>" for item in scan_result.negative_scope)
    evidence_chips = _render_evidence_chips(ordered)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>qscout post-quantum readiness report</title>
  <style>
    :root {{
      color-scheme: light;
      --ink: #17211b;
      --muted: #5c6961;
      --paper: #f4f1e9;
      --panel: #fffdf7;
      --line: #d8d4c8;
      --green: #146c4a;
      --green-soft: #e1f2e9;
      --amber: #8a5200;
      --amber-soft: #fff0d2;
      --red: #a12a2a;
      --red-soft: #fbe5e1;
      --blue: #275d75;
      --blue-soft: #e2f0f6;
      --action-soft: var(--red-soft);
      --info-soft: var(--blue-soft);
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      line-height: 1.5;
    }}
    * {{ box-sizing: border-box; }}
    html {{ scroll-behavior: smooth; }}
    body {{ margin: 0; background: var(--paper); color: var(--ink); }}
    a {{ color: var(--blue); text-underline-offset: .18em; }}
    a:focus-visible, summary:focus-visible {{ outline: 3px solid #005fcc; outline-offset: 3px; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; overflow-wrap: anywhere; }}
    .shell {{ width: min(1180px, calc(100% - 2rem)); margin: 0 auto; }}
    .hero {{ padding: 3.5rem 0 2.2rem; border-bottom: 1px solid var(--line); }}
    .eyebrow {{ margin: 0 0 .6rem; color: var(--green); font-size: .78rem; font-weight: 800; letter-spacing: .14em; text-transform: uppercase; }}
    h1 {{ max-width: 850px; margin: 0; font-family: Georgia, "Times New Roman", serif; font-size: clamp(2.3rem, 6vw, 5.2rem); font-weight: 500; letter-spacing: -.045em; line-height: .98; }}
    .lede {{ max-width: 760px; margin: 1.25rem 0 0; color: var(--muted); font-size: 1.08rem; }}
    .hero-meta {{ display: flex; flex-wrap: wrap; gap: .7rem 1.4rem; margin-top: 1.5rem; color: var(--muted); font-size: .88rem; }}
    .hero-meta strong {{ color: var(--ink); }}
    .status-band {{ display: grid; grid-template-columns: 1.3fr repeat(3, 1fr); gap: 1px; margin-top: 2rem; overflow: hidden; border: 1px solid var(--line); border-radius: 1rem; background: var(--line); }}
    .status-band > div {{ min-height: 130px; padding: 1.2rem; background: var(--panel); }}
    .status-band .primary {{ background: var(--{headline_tone}-soft, var(--panel)); }}
    .kicker {{ display: block; margin-bottom: .5rem; color: var(--muted); font-size: .72rem; font-weight: 800; letter-spacing: .08em; text-transform: uppercase; }}
    .metric {{ display: block; font-size: 1.45rem; font-weight: 750; line-height: 1.15; }}
    .metric-detail {{ display: block; margin-top: .45rem; color: var(--muted); font-size: .82rem; }}
    nav {{ position: sticky; top: 0; z-index: 2; border-bottom: 1px solid var(--line); background: color-mix(in srgb, var(--paper) 92%, transparent); backdrop-filter: blur(12px); }}
    nav .shell {{ display: flex; gap: 1.15rem; overflow-x: auto; padding: .85rem 0; }}
    nav a {{ color: var(--ink); font-size: .85rem; font-weight: 700; text-decoration: none; white-space: nowrap; }}
    main {{ padding-bottom: 4rem; }}
    section {{ padding-top: 3rem; }}
    .section-head {{ display: grid; grid-template-columns: 1fr minmax(280px, 520px); gap: 2rem; align-items: end; margin-bottom: 1.25rem; }}
    h2 {{ margin: 0; font-family: Georgia, "Times New Roman", serif; font-size: clamp(1.8rem, 4vw, 3rem); font-weight: 500; letter-spacing: -.03em; }}
    .section-head p {{ margin: 0; color: var(--muted); }}
    .notice {{ padding: 1rem 1.1rem; border-left: 4px solid var(--amber); border-radius: .4rem; background: var(--amber-soft); }}
    .area-grid {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 1rem; }}
    .area-card, .action-card {{ padding: 1.2rem; border: 1px solid var(--line); border-radius: .85rem; background: var(--panel); }}
    .action-card {{ min-width: 0; }}
    .action-card p {{ overflow-wrap: anywhere; }}
    .card-head {{ display: flex; justify-content: space-between; gap: 1rem; align-items: start; }}
    .area-card h3, .action-card h3 {{ margin: 0; font-size: 1.05rem; }}
    .area-card p, .action-card p {{ margin: .55rem 0 0; color: var(--muted); font-size: .9rem; }}
    .state {{ flex: 0 0 auto; padding: .25rem .55rem; border-radius: 999px; font-size: .68rem; font-weight: 850; letter-spacing: .07em; text-transform: uppercase; }}
    .state-action {{ background: var(--red-soft); color: var(--red); }}
    .state-observed {{ background: var(--green-soft); color: var(--green); }}
    .state-unknown {{ background: var(--amber-soft); color: var(--amber); }}
    .state-info {{ background: var(--blue-soft); color: var(--blue); }}
    .destination {{ margin-top: 1rem; padding-top: .9rem; border-top: 1px solid var(--line); }}
    .destination strong {{ display: block; margin-bottom: .2rem; font-size: .78rem; text-transform: uppercase; letter-spacing: .06em; }}
    .actions {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem; counter-reset: action; }}
    .action-card {{ counter-increment: action; }}
    .action-card::before {{ content: counter(action, decimal-leading-zero); display: block; margin-bottom: .8rem; color: var(--green); font-family: Georgia, serif; font-size: 1.3rem; }}
    .evidence-chips {{ display: flex; flex-wrap: wrap; gap: .5rem; margin: 1rem 0; }}
    .chip {{ padding: .3rem .55rem; border: 1px solid var(--line); border-radius: 999px; background: var(--panel); color: var(--muted); font-size: .76rem; }}
    .table-wrap {{ overflow-x: auto; border: 1px solid var(--line); border-radius: .85rem; background: var(--panel); }}
    .table-wrap:focus-visible {{ outline: 3px solid #005fcc; outline-offset: 3px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: .84rem; }}
    caption {{ padding: .9rem 1rem; text-align: left; color: var(--muted); font-size: .78rem; }}
    th, td {{ padding: .8rem .75rem; border-top: 1px solid var(--line); text-align: left; vertical-align: top; }}
    th {{ background: #ebe8de; color: #39443d; font-size: .68rem; letter-spacing: .06em; text-transform: uppercase; }}
    tbody tr:hover {{ background: #f8f5ed; }}
    .severity {{ font-weight: 800; }}
    .severity-critical, .severity-high {{ color: var(--red); }}
    .severity-medium {{ color: var(--amber); }}
    .severity-low, .severity-info {{ color: var(--blue); }}
    .finding-title {{ display: block; font-weight: 750; }}
    .finding-message {{ display: block; margin-top: .2rem; color: var(--muted); }}
    .diagnostics {{ display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; }}
    details {{ border: 1px solid var(--line); border-radius: .85rem; background: var(--panel); }}
    summary {{ padding: 1rem 1.1rem; cursor: pointer; font-weight: 750; }}
    details > div {{ padding: 0 1.1rem 1.1rem; }}
    details ul {{ margin-bottom: 0; padding-left: 1.2rem; }}
    .method {{ display: grid; grid-template-columns: 1.2fr 1fr; gap: 1rem; }}
    .method > div {{ padding: 1.2rem; border-radius: .85rem; background: #17211b; color: #f7f4ea; }}
    .method p, .method li {{ color: #cbd2cd; }}
    .method a {{ color: #a9d9ee; }}
    .method a:focus-visible {{ outline-color: #7dd3fc; }}
    footer {{ padding: 2rem 0 3rem; border-top: 1px solid var(--line); color: var(--muted); font-size: .78rem; }}
    @media (max-width: 820px) {{
      .status-band, .area-grid, .actions, .diagnostics, .method, .section-head {{ grid-template-columns: 1fr; }}
      .status-band > div {{ min-height: auto; }}
      .shell {{ width: min(100% - 1.2rem, 1180px); }}
      .hero {{ padding-top: 2.4rem; }}
    }}
    @media print {{
      :root {{ --paper: #fff; --panel: #fff; }}
      nav {{ display: none; }}
      .shell {{ width: 100%; }}
      section {{ break-inside: avoid; }}
      .table-wrap {{ overflow: visible; }}
      a {{ color: inherit; text-decoration: none; }}
    }}
  </style>
</head>
<body>
  <header class="hero" role="banner">
    <div class="shell">
      <p class="eyebrow">Post-quantum readiness inventory</p>
      <h1>What we observed, what remains unknown, and what to do next.</h1>
      <p class="lede">A local evidence report for <strong>{escape_html(scan_result.target)}</strong>. It records cryptographic signals and migration work without claiming certification or treating missing evidence as a pass.</p>
      <div class="hero-meta">
        <span><strong>Generated</strong> {escape_html(scan_result.scanned_at.isoformat())}</span>
        <span><strong>Tool</strong> qscout</span>
        <span><strong>Format</strong> self-contained HTML</span>
      </div>
      <div class="status-band" aria-label="Assessment summary">
        <div class="primary">
          <span class="kicker">Observed state</span>
          <span class="metric">{headline}</span>
          <span class="metric-detail">{headline_detail}</span>
        </div>
        <div>
          <span class="kicker">Coverage</span>
          <span class="metric">{coverage_label}</span>
          <span class="metric-detail">{error_count} errors, {skipped_count} skipped files, {unresolved_count} manual check{_plural(unresolved_count)}</span>
        </div>
        <div>
          <span class="kicker">Inventory</span>
          <span class="metric">{len(scan_result.components)} components</span>
          <span class="metric-detail">{len(ordered)} findings across observed sources</span>
        </div>
        <div>
          <span class="kicker">Migration signal</span>
          <span class="metric">{info_count} positive or contextual</span>
          <span class="metric-detail">Presence is evidence, not deployment proof</span>
        </div>
      </div>
    </div>
  </header>
  <nav aria-label="Report sections">
    <div class="shell">
      <a href="#state">Current state</a>
      <a href="#actions">Next actions</a>
      <a href="#findings">Evidence</a>
      <a href="#coverage">Coverage</a>
      <a href="#method">Method</a>
    </div>
  </nav>
  <main class="shell" role="main">
    <section id="state" aria-labelledby="state-heading">
      <div class="section-head">
        <h2 id="state-heading">Current state</h2>
        <p>Each area is action, observed, or unknown. Unknown is deliberate: absence of a finding is not proof that the area is safe.</p>
      </div>
      <div class="notice"><strong>Read this first.</strong> The report is an inventory and planning aid. It cannot see every runtime, hardware root, cloud service, vendor implementation or private PKI.</div>
      <div class="area-grid" style="margin-top: 1rem">{area_cards}</div>
    </section>
    <section id="actions" aria-labelledby="actions-heading">
      <div class="section-head">
        <h2 id="actions-heading">Where to go next</h2>
        <p>Ordered work derived from observed findings and coverage gaps. Validate each change in a non-production environment before rollout.</p>
      </div>
      <div class="actions">{action_cards}</div>
    </section>
    <section id="findings" aria-labelledby="findings-heading">
      <div class="section-head">
        <h2 id="findings-heading">Evidence ledger</h2>
        <p>Every row preserves its evidence type, confidence, location and standards context so a reviewer can challenge the conclusion.</p>
      </div>
      <div class="evidence-chips">{evidence_chips}</div>
      <div class="table-wrap" tabindex="0" role="region" aria-label="Cryptographic findings table">
        <table>
          <caption>Observed cryptographic findings, ordered by priority and severity.</caption>
          <thead><tr><th scope="col">Finding</th><th scope="col">Result</th><th scope="col">Severity</th><th scope="col">Evidence</th><th scope="col">Location</th><th scope="col">Priority</th><th scope="col">Standards context</th></tr></thead>
          <tbody>{finding_rows if finding_rows else '<tr><td colspan="7">No findings were produced. This does not establish readiness.</td></tr>'}</tbody>
        </table>
      </div>
    </section>
    <section id="coverage" aria-labelledby="coverage-heading">
      <div class="section-head">
        <h2 id="coverage-heading">Coverage and unknowns</h2>
        <p>Scan errors: {error_count}. Skipped files: {skipped_count}. These remain visible because incomplete execution cannot become a clean result.</p>
      </div>
      <div class="diagnostics">
        <details open>
          <summary>Scan errors: {error_count}</summary>
          <div class="table-wrap" tabindex="0" role="region" aria-label="Structured scan errors table">
            <table><caption>Structured scan errors</caption><thead><tr><th scope="col">Path</th><th scope="col">Type</th><th scope="col">Message</th></tr></thead><tbody>{error_rows if error_rows else '<tr><td colspan="3">No scan errors recorded.</td></tr>'}</tbody></table>
          </div>
        </details>
        <details open>
          <summary>Not inspected: {len(scan_result.negative_scope)}</summary>
          <div><p>The following surfaces require another collector, vendor evidence or manual review:</p><ul>{negative_items if negative_items else "<li>No negative scope was recorded. Verify the collector contract before treating that as complete.</li>"}</ul></div>
        </details>
        <details>
          <summary>Skipped files: {skipped_count}</summary>
          <div><ul>{skipped_items if skipped_items else "<li>No skipped files recorded.</li>"}</ul></div>
        </details>
      </div>
    </section>
    <section id="method" aria-labelledby="method-heading">
      <div class="section-head"><h2 id="method-heading">Method and limits</h2><p>The report separates observation from recommendation. It does not test whether a deployed control negotiated or enforced the intended algorithm unless imported endpoint evidence establishes that fact.</p></div>
      <div class="method">
        <div><h3>Evidence rules</h3><ul><li>Parser and collector failures are reported as errors.</li><li>Empty evidence never becomes a readiness claim.</li><li>Classical encryption and classical authentication are assessed separately.</li><li>Source matches, dependency declarations and endpoint observations retain different confidence labels.</li></ul></div>
        <div><h3>Primary references</h3><ul><li><a href="https://csrc.nist.gov/pubs/ir/8547/final">NIST IR 8547 transition guidance</a></li><li><a href="https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/">NIST migration inventory guidance</a></li><li><a href="https://www.rfc-editor.org/rfc/rfc10024.html">RFC 10024 hybrid TLS groups</a></li><li><a href="https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/">NSA post-quantum resource hub</a></li></ul></div>
      </div>
    </section>
  </main>
  <footer role="contentinfo"><div class="shell">Generated by qscout. This report assists migration planning; it is not a compliance certificate, penetration test or guarantee of post-quantum safety.</div></footer>
</body>
</html>"""


def _render_area(area: ReadinessArea, findings: Iterable[PrioritizedFinding]) -> str:
    relevant = [f for f in findings if _finding_belongs_to_area(f, area)]
    failures = sum(f.result.value == "fail" for f in relevant)
    observations = sum(f.result.value != "fail" and not _is_unresolved_finding(f) for f in relevant)
    if failures:
        state, tone = f"{failures} action", "action"
    elif observations:
        state, tone = f"{observations} observed", "observed"
    else:
        state, tone = "Unknown", "unknown"
    return (
        f'<article class="area-card" id="area-{area.slug}">'
        '<div class="card-head">'
        f"<div><h3>{escape_html(area.title)}</h3><p>{escape_html(area.description)}</p></div>"
        f'<span class="state state-{tone}">{escape_html(state)}</span>'
        "</div>"
        '<div class="destination">'
        "<strong>Target state</strong>"
        f"<p>{escape_html(area.destination)} "
        f'<a href="{area.source_url}">{escape_html(area.source_label)}</a></p>'
        "</div></article>"
    )


def _render_actions(scan_result: ScanResult, findings: list[PrioritizedFinding]) -> str:
    prefix_actions: list[tuple[str, str, str, str]] = []
    if scan_result.errors or scan_result.skipped_files:
        prefix_actions.append(
            (
                "Close the evidence gaps",
                "Resolve parser errors and intentionally include or exclude every skipped path before trusting the inventory.",
                "NIST discovery guidance",
                "https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/",
            )
        )
    unresolved = [finding for finding in findings if _is_unresolved_finding(finding)]
    if unresolved:
        ids = ", ".join(sorted({finding.check_id for finding in unresolved}))
        prefix_actions.append(
            (
                "Verify unresolved evidence",
                f"Manually resolve {ids}. These informational rows record missing measurements and remain coverage gaps until verified.",
                "Evidence ledger",
                "#findings",
            )
        )
    ranked_actions: list[tuple[int, str, str, str, str]] = []
    mapped_failure_indexes: set[int] = set()
    for area in AREAS:
        indexes = [
            index
            for index, finding in enumerate(findings)
            if finding.result.value == "fail" and _finding_belongs_to_area(finding, area)
        ]
        if indexes:
            mapped_failure_indexes.update(indexes)
            ranked_actions.append(
                (min(indexes), area.title, area.destination, area.source_label, area.source_url)
            )
    unmatched = [
        (index, finding)
        for index, finding in enumerate(findings)
        if finding.result.value == "fail" and index not in mapped_failure_indexes
    ]
    if unmatched:
        ids = ", ".join(sorted({finding.check_id for _, finding in unmatched}))
        ranked_actions.append(
            (
                min(index for index, _ in unmatched),
                "Review unmapped findings",
                f"Review {ids} directly. The report has no migration-area mapping for these failed checks, so it preserves them as action rather than inferring guidance.",
                "Evidence ledger",
                "#findings",
            )
        )
    actions = prefix_actions + [
        (title, body, source, url)
        for _, title, body, source, url in sorted(ranked_actions, key=lambda item: item[0])
    ]
    if scan_result.negative_scope:
        actions.append(
            (
                "Obtain vendor and runtime evidence",
                "Assign every uninspected surface to an owner and request algorithms, roots of trust, update paths and migration dates from vendors.",
                "Vendor questions",
                "https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors",
            )
        )
    if not actions and not any(f.result.value == "fail" for f in findings):
        actions.append(
            (
                "Validate the unknowns",
                "No action finding was observed. Expand runtime, endpoint, PKI, hardware and vendor coverage before making a readiness claim.",
                "NIST discovery guidance",
                "https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/",
            )
        )
    return "".join(
        '<article class="action-card">'
        f"<h3>{escape_html(title)}</h3><p>{escape_html(body)}</p>"
        f'<p><a href="{url}">{escape_html(source)}</a></p></article>'
        for title, body, source, url in actions
    )


def _render_finding_row(finding: PrioritizedFinding) -> str:
    refs = "<br>".join(escape_html(ref) for ref in finding.standard_refs) or "Not recorded"
    return (
        "<tr>"
        f'<td><span class="finding-title">{escape_html(finding.check_id)} · {escape_html(finding.title)}</span>'
        f'<span class="finding-message">{escape_html(finding.message)}</span></td>'
        f'<td><span class="state state-{_result_tone(finding)}">{escape_html(finding.result.value)}</span></td>'
        f'<td><span class="severity severity-{escape_html(finding.severity.value)}">{escape_html(_severity_label(finding.severity.value))}</span></td>'
        f'<td>{escape_html(finding.evidence_type.value)}<br><span class="finding-message">{escape_html(finding.confidence.value)}</span></td>'
        f"<td><code>{escape_html(_safe_location(finding.location))}</code></td>"
        f"<td>{finding.priority_score:.1f}</td>"
        f"<td>{refs}</td>"
        "</tr>"
    )


def _render_evidence_chips(findings: Iterable[PrioritizedFinding]) -> str:
    counts: dict[str, int] = {}
    for finding in findings:
        label = finding.confidence.value.replace("_", " ")
        counts[label] = counts.get(label, 0) + 1
    if not counts:
        return '<span class="chip">No evidence rows</span>'
    return "".join(
        f'<span class="chip">{escape_html(label.title())}: {count}</span>'
        for label, count in sorted(counts.items())
    )


def _finding_sort_key(finding: PrioritizedFinding) -> tuple[float, int, str]:
    severity = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    return (-finding.priority_score, -severity.get(finding.severity.value, 0), finding.check_id)


def _finding_belongs_to_area(finding: PrioritizedFinding, area: ReadinessArea) -> bool:
    if (
        finding.check_id == "CRYPTO-001"
        and finding.evidence_type.value == "endpoint"
        and finding.location.startswith("ssh:")
    ):
        return area.slug == "authentication"
    if finding.evidence_type.value == "certificate" and finding.check_id in {
        "CRYPTO-001",
        "CRYPTO-004",
        "CRYPTO-005",
        "CRYPTO-007",
        "CRYPTO-009",
    }:
        return area.slug == "pki"
    if finding.check_id in area.check_ids:
        return True
    if finding.check_id != "CRYPTO-011":
        return False
    algorithm = (finding.algorithm or "").upper()
    if area.slug == "key-establishment":
        return "ML-KEM" in algorithm
    if area.slug == "authentication":
        return any(name in algorithm for name in ("ML-DSA", "SLH-DSA", "LMS", "XMSS"))
    return False


def _is_unresolved_finding(finding: PrioritizedFinding) -> bool:
    message = finding.message.lower()
    return "unknown" in message or "manual verification" in message


def _result_tone(finding: PrioritizedFinding) -> str:
    if finding.result.value == "fail":
        return "action"
    if _is_unresolved_finding(finding):
        return "unknown"
    return "info"


def _safe_location(location: str) -> str:
    try:
        return sanitize_location(location)
    except Exception:
        return location


def _severity_label(severity: str) -> str:
    return {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "info": "Informational",
    }.get(severity, severity.title())


def _plural(count: int) -> str:
    return "" if count == 1 else "s"


def write_report(
    scan_result: ScanResult,
    path: str,
    prioritized: list[PrioritizedFinding] | None = None,
) -> None:
    """Write HTML report to file."""
    html = render_html(scan_result, prioritized)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html)
