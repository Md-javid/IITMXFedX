"""Self-contained interactive HTML Incident Report (Swiss Editorial x IITM FedEx SMART).

Visual language inspired by gallery-white Swiss data editorial design:
- Soft alabaster canvas (#F7F7F8), crisp floating white cards, numbered sections (01..05)
- 20-bar segmented vermilion telemetry meters (0-25-50-75-100) with large light figures
- 60-tick radial sunburst diagnostic dial with frosted-glass right veil, thin leader lines,
  and floating causal-chain cards with circular orange icon badges
- Subtle IIT Madras x FedEx SMART Center (Shaastra 2027) institutional framing + Print PDF
- Strict HTML escaping on all untrusted telemetry (XSS-safe)
"""

from __future__ import annotations

import html
import math

from src.schemas.approval import ApprovalPackage
from src.schemas.telemetry import ReasoningTrace, UsageDeclaration


def _e(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _chip(text: str, tone: str) -> str:
    return f'<span class="chip chip-{tone}">{_e(text)}</span>'


def _cite_pills(ids: list[str]) -> str:
    if not ids:
        return '<span class="muted">None</span>'
    return " ".join(
        f'<button type="button" class="ev-pill" onclick="jumpToEvidence(\'{_e(eid)}\')">{_e(eid)}</button>'
        for eid in ids
    )


def _render_segmented_meter(pct: float, value_text: str, title: str, subtitle: str) -> str:
    """Render a 20-bar segmented vermilion meter (0 - 25 - 50 - 75 - 100)."""
    clamped = max(0.0, min(100.0, pct))
    exact_bars = (clamped / 100.0) * 20.0
    full_bars = int(exact_bars)
    bars: list[str] = []
    for i in range(20):
        if i < full_bars:
            # Smooth editorial vermilion fade near the active frontier
            dist_from_edge = full_bars - i
            if dist_from_edge == 1 and full_bars < 20:
                opacity = "0.52"
            elif dist_from_edge == 2 and full_bars < 20:
                opacity = "0.78"
            else:
                opacity = "1.0"
            bars.append(f'<span class="seg-bar active" style="opacity:{opacity}"></span>')
        elif i == full_bars and (exact_bars - full_bars) >= 0.35:
            bars.append('<span class="seg-bar active" style="opacity:0.32"></span>')
        else:
            bars.append('<span class="seg-bar"></span>')

    return f"""
    <div class="meter-block">
      <div class="meter-scale mono">
        <span>0</span><span>25</span><span>50</span><span>75</span><span>100</span>
      </div>
      <div class="seg-track" role="img" aria-label="{_e(title)}: {_e(value_text)}">
        {"".join(bars)}
      </div>
      <div class="meter-num">{_e(value_text)}</div>
      <div class="meter-title">{_e(title)}</div>
      <div class="meter-sub">{_e(subtitle)}</div>
    </div>"""


def _render_ring_indicator(pct: float) -> str:
    """Minimal top-right circular progress ring SVG."""
    r = 12
    circ = 2 * math.pi * r
    dash = circ * max(0.05, min(1.0, pct / 100.0))
    return (
        '<svg class="ring-ind" width="32" height="32" viewBox="0 0 32 32" aria-hidden="true">'
        f'<circle cx="16" cy="16" r="{r}" fill="none" stroke="#E5E6EA" stroke-width="3.5" />'
        f'<circle cx="16" cy="16" r="{r}" fill="none" stroke="#181A20" stroke-width="3.5" '
        f'stroke-linecap="round" stroke-dasharray="{dash:.1f} {circ:.1f}" transform="rotate(-90 16 16)" />'
        "</svg>"
    )


def _render_radial_diagnostic_hero(package: ApprovalPackage, trace: ReasoningTrace) -> str:
    """Render the radial tick ring + Frosted Glass Split + Leader Lines."""
    diag = package.diagnosis
    sec = package.security_summary
    cv = diag.citation_verification
    cite_pct = (
        round((cv.valid_citations / cv.total_citations_checked) * 100)
        if cv.total_citations_checked
        else 100
    )

    # Left 3 key quantitative telemetry callouts with source pills
    sources_used = sorted({ev.source_system for ev in package.evidence_catalog})
    left_callouts = [
        (
            f"{int(round(diag.confidence_score * 100))}%",
            f"Diagnosis confidence, a heuristic score ({diag.epistemic_status.value.replace('_', ' ').title()}) across {len(sources_used)} read-only source(s).",
            f"From {sources_used[0]}" if sources_used else "From Signal Analysis",
        ),
        (
            f"{cite_pct}%",
            f"{cv.valid_citations} of {cv.total_citations_checked} claims grounded in verifiable retrieved evidence ({', '.join(diag.root_cause_evidence_ids[:3]) or 'None'}).",
            "From Citation Verifier",
        ),
        (
            f"{sec.total_redactions} / {sec.prompt_injections_detected}",
            f"{sec.total_redactions} secret/PII token(s) masked and {sec.prompt_injections_detected} prompt injection attempt(s) neutralized before LLM access.",
            "From Security Middleware",
        ),
    ]

    # Build 64 crisp radial ticks around circle center (180, 180)
    ticks: list[str] = []
    cx, cy = 180, 180
    r_inner, r_outer = 96, 134
    for i in range(64):
        angle = (2 * math.pi * i) / 64.0
        x1 = cx + r_inner * math.cos(angle)
        y1 = cy + r_inner * math.sin(angle)
        x2 = cx + r_outer * math.cos(angle)
        y2 = cy + r_outer * math.sin(angle)
        ticks.append(
            f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
            'stroke="#F05A37" stroke-width="2.4" stroke-linecap="round" opacity="0.82" />'
        )

    # Right floating frosted glass cards (Causal Chain steps + Approval Gate)
    icon_svgs = [
        '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.2"><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/></svg>',
        '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4"/></svg>',
        '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/></svg>',
        '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>',
    ]
    right_cards_data: list[tuple[str, str, list[str]]] = []
    for link in diag.causal_chain[:3]:
        right_cards_data.append((link.stage_label.title(), link.component, link.evidence_ids))
    right_cards_data.append(
        ("Human Gate", package.status.value.replace("_", " ").title(), [])
    )

    right_cards_html = []
    for idx, (label, sub, eids) in enumerate(right_cards_data[:4]):
        icon = icon_svgs[idx % len(icon_svgs)]
        cite_str = f'<div class="glass-cites">{_cite_pills(eids)}</div>' if eids else '<div class="small muted mono">auto_executed: false</div>'
        right_cards_html.append(
            f"""<div class="glass-card">
              <div class="glass-copy">
                <div class="glass-title">{_e(label)}</div>
                <div class="glass-sub mono">{_e(sub[:28])}</div>
                {cite_str}
              </div>
              <div class="icon-orb" aria-hidden="true">{icon}</div>
            </div>"""
        )

    left_html = []
    for big, desc, pill in left_callouts:
        left_html.append(
            f"""<div class="callout-item">
              <div class="callout-head">
                <span class="callout-big">{_e(big)}</span>
                <span class="leader-line"><span class="leader-dot"></span></span>
              </div>
              <p class="callout-desc">{_e(desc)}</p>
              <span class="source-pill">{_e(pill)}</span>
            </div>"""
        )

    return f"""
    <div class="radial-hero">
      <div class="radial-left">
        {"".join(left_html)}
      </div>
      <div class="radial-stage">
        <div class="sunburst-wrap" aria-hidden="true">
          <div class="sunburst-glow"></div>
          <svg class="sunburst-svg" viewBox="0 0 360 360">
            <defs>
              <radialGradient id="coreGrad" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stop-color="#FF9A7B" stop-opacity="0.72" />
                <stop offset="68%" stop-color="#F24E1E" stop-opacity="0.58" />
                <stop offset="100%" stop-color="#F24E1E" stop-opacity="0.10" />
              </radialGradient>
            </defs>
            <circle cx="180" cy="180" r="154" fill="none" stroke="#F0A58F" stroke-width="1" stroke-dasharray="3 4" />
            <circle cx="180" cy="180" r="136" fill="url(#coreGrad)" />
            {"".join(ticks)}
            <circle cx="180" cy="180" r="88" fill="#FCE7DF" opacity="0.55" />
          </svg>
          <div class="frosted-veil"></div>
        </div>
        <div class="glass-stack">
          {"".join(right_cards_html)}
        </div>
      </div>
    </div>"""


def _build_slack_brief(package: ApprovalPackage) -> str:
    diag = package.diagnosis
    cites = ", ".join(diag.root_cause_evidence_ids) or "None"
    verdict = "TRUE INCIDENT" if diag.is_true_incident else "FALSE ALARM (Verified)"
    lines = [
        f"[IITM FedEx SMART | Shaastra 2027] {package.incident_id} (Rev {package.revision})",
        f"Service: {package.signal.service} ({package.signal.environment}) | Verdict: {verdict} | Severity: {diag.severity.value}",
        f"Domain: {diag.failure_domain} | Confidence: {diag.confidence_score:.2f} ({diag.epistemic_status.value})",
        f"Root Cause: {diag.primary_root_cause}",
        f"Cited Evidence: {cites}",
        f"Gate Status: {package.status.value} (Read-only advisor; auto_executed=False)",
    ]
    if package.remediation is not None:
        lines.append(f"Advisory Proposal: {package.remediation.summary}")
    return "\n".join(lines)


def render_interactive_html_report(
    package: ApprovalPackage,
    trace: ReasoningTrace,
    usage: UsageDeclaration,
) -> str:
    """Render a Swiss-minimalist IIT Madras x FedEx SMART interactive HTML technical report."""
    diag = package.diagnosis
    sec = package.security_summary
    sig = package.signal
    cv = diag.citation_verification
    slack_brief = _build_slack_brief(package)

    conf_pct = round(diag.confidence_score * 100.0, 1)
    cite_pct = (
        round((cv.valid_citations / cv.total_citations_checked) * 100.0, 1)
        if cv.total_citations_checked
        else 100.0
    )
    guardrail_pct = 100.0 if (sec.read_only_enforced and not package.auto_executed) else 0.0

    meters_html = (
        _render_segmented_meter(
            conf_pct,
            f"{int(round(conf_pct))}%",
            "Root Cause Confidence",
            f"Epistemic status: {diag.epistemic_status.value.replace('_', ' ').lower()}",
        )
        + _render_segmented_meter(
            cite_pct,
            f"{int(round(cite_pct))}%",
            "Evidence Citation Grounding",
            f"{cv.valid_citations} verified citations, {len(cv.invalid_citations_removed)} stripped",
        )
        + _render_segmented_meter(
            guardrail_pct,
            f"{int(round(guardrail_pct))}%",
            "Read-Only & Gate Compliance",
            f"{sec.total_redactions} tokens masked, {sec.prompt_injections_detected} injections blocked",
        )
    )

    radial_html = _render_radial_diagnostic_hero(package, trace)

    timeline_rows = "".join(
        f"""<tr>
          <td class="mono nowrap">{_e(ev.timestamp)}</td>
          <td class="mono">{_e(ev.source)}</td>
          <td><span class="chip">{_e(ev.event_type)}</span></td>
          <td>{_e(ev.summary)}</td>
          <td class="nowrap">{_cite_pills(ev.evidence_ids)}</td>
        </tr>"""
        for ev in diag.incident_timeline
    ) or '<tr><td colspan="5" class="muted">No timeline events recorded.</td></tr>'

    alt_items = "".join(
        f"""<div class="sub-card">
          <div class="row-between">
            <strong>{_e(alt.hypothesis_id)}</strong>
            <span class="chip">{_e(alt.status.value)}</span>
          </div>
          <p>{_e(alt.statement)}</p>
          <div class="small muted">{_e(alt.rationale)} &nbsp; {_cite_pills(alt.evidence_ids)}</div>
        </div>"""
        for alt in diag.alternative_hypotheses
    ) or '<p class="muted">No alternative hypotheses recorded.</p>'

    missing_rows = "".join(
        f"""<tr>
          <td><strong>{_e(gap.artifact_needed)}</strong></td>
          <td class="mono">{_e(gap.source_system)}</td>
          <td>{_e(gap.why_needed)}</td>
          <td>{_e(gap.impact_on_confidence)}</td>
        </tr>"""
        for gap in diag.missing_evidence
    )
    missing_section = (
        f"""<div class="card card-alert">
          <div class="row-between"><h3>Missing Telemetry &amp; Unverified Claims</h3><span class="chip chip-orange">EPISTEMIC HUMILITY</span></div>
          {"<ul class='tight-list'>" + "".join(f"<li>{_e(u)}</li>" for u in diag.unverified_claims) + "</ul>" if diag.unverified_claims else ""}
          {"<table style='margin-top:12px'><thead><tr><th>Artifact Needed</th><th>Source</th><th>Why Needed</th><th>Confidence Impact</th></tr></thead><tbody>" + missing_rows + "</tbody></table>" if missing_rows else ""}
        </div>"""
        if (diag.missing_evidence or diag.unverified_claims)
        else ""
    )

    if package.remediation is not None:
        rem = package.remediation
        step_cards = []
        for st in rem.steps:
            sid = f"patch-{st.step_number}"
            step_cards.append(
                f"""<div class="card">
                  <div class="row-between">
                    <h4>Step {st.step_number} &middot; {_e(st.title)}</h4>
                    <div class="pill-group">
                      <span class="chip">{_e(st.action_type)}</span>
                      <span class="chip chip-green">EXECUTED: FALSE</span>
                    </div>
                  </div>
                  <p class="small muted">{_e(st.phase.replace('_', ' '))} &bull; {_e(st.owner or 'owner to be named')} &bull; <span class="mono">{_e(st.target_component)}</span> &bull; about {st.estimated_duration_minutes} min &bull; {'needs downtime' if st.requires_downtime else 'no downtime'}</p>
                  <p>{_e(st.description)}</p>
                  <div class="code-box">
                    <button type="button" class="copy-btn no-print" onclick="copyCode('{sid}', this)">Copy</button>
                    <pre id="{sid}" class="mono">{_e(st.proposed_patch_or_command)}</pre>
                  </div>
                </div>"""
            )
        val_rows = "".join(
            f"<h4 style='margin-top:12px'>{title}</h4><ul class='tight-list small'>"
            + "".join(
                f"<li><strong>{_e(c.check_name)}.</strong> {_e(c.method)} Expected: {_e(c.expected_outcome)}<br/><code class='mono'>{_e(c.verification_query_or_command)}</code></li>"
                for c in checks
            )
            + "</ul>"
            for phase, title in (("pre_change", "Before the change"), ("staging", "In staging"), ("post_change", "After the change"))
            if (checks := [c for c in rem.validation_checks if c.phase == phase])
        )
        option_rows = "".join(
            f"<tr><td class='mono'>{_e(o.option_id)}</td><td><strong>{_e(o.title)}</strong>{_chip('recommended', 'green') if o.recommended else ''}<br/><span class='small'>{_e(o.approach)}</span></td>"
            f"<td class='small'>{_e('; '.join(o.advantages))}</td><td class='small'>{_e('; '.join(o.disadvantages))}</td><td class='mono small'>{_e(o.risk.value)}</td><td class='small'>{_e(o.time_to_restore)}</td></tr>"
            for o in rem.options
        )
        impact_html = (
            f"""<div class="card"><h4>Impact</h4><table><tbody>
              <tr><th>Of the incident</th><td>{_e(rem.impact.current_impact)}</td></tr>
              <tr><th>Of the change</th><td>{_e(rem.impact.change_impact)}</td></tr>
              <tr><th>Of doing nothing</th><td>{_e(rem.impact.impact_of_no_action)}</td></tr>
            </tbody></table></div>"""
            if rem.impact
            else ""
        )
        options_html = (
            f"""<div class="card"><h4>Options considered</h4><table><thead><tr><th></th><th>Option</th><th>For</th><th>Against</th><th>Risk</th><th>Time to restore</th></tr></thead><tbody>{option_rows}</tbody></table></div>"""
            if option_rows
            else ""
        )
        approvals_html = "".join(f"<li>{_e(a)}</li>" for a in rem.approvals_required)
        policy_html = "".join(f"<li><span class='chip chip-orange'>{_e(f.rule)}</span> {_e(f.location)}: {_e(f.detail)} {_e(f.action_taken)}.</li>" for f in rem.policy_findings)
        rb_rows = "".join(
            f"<li><strong>Rollback {r.step_number}</strong> (Trigger: <em>{_e(r.trigger_condition)}</em>): {_e(r.description)}<br/><code class='mono'>{_e(r.proposed_command_or_patch)}</code></li>"
            for r in rem.rollback_plan
        )
        remediation_html = f"""
        <div class="card">
          <div class="row-between">
            <h4>Advisory Remediation Summary</h4>
            <div class="pill-group">
              <span class="chip chip-orange">RISK: {_e(rem.risk_assessment.overall_risk.value)}</span>
              <span class="chip chip-green">ADVISORY ONLY</span>
            </div>
          </div>
          <p>{_e(rem.summary)}</p>
          <div class="small muted">Grounded in {_cite_pills(rem.evidence_ids)}</div>
        </div>
        {impact_html}
        {options_html}
        {"".join(step_cards)}
        <div class="grid-2">
          <div class="card">
            <h4>Blast Radius &amp; Risk</h4>
            <p class="small"><strong>Affected Services:</strong> <span class="mono">{_e(', '.join(rem.blast_radius.affected_services) or 'None')}</span></p>
            <p class="small"><strong>Downstream Consumers:</strong> <span class="mono">{_e(', '.join(rem.blast_radius.downstream_consumers) or 'None')}</span></p>
            <p class="small"><strong>Impact Scope:</strong> {_e(rem.blast_radius.estimated_impact_scope)}</p>
            <p class="small"><strong>Risk Factors:</strong> {_e('; '.join(rem.risk_assessment.risk_factors))}</p>
            <p class="small"><strong>Mitigations:</strong> {_e('; '.join(rem.risk_assessment.mitigations))}</p>
          </div>
          <div class="card">
            <h4>Validation</h4>
            {val_rows or '<p class="muted">None</p>'}
            <h4 style="margin-top:14px">Rollback Plan</h4>
            <ul class="tight-list small">{rb_rows or '<li class="muted">None</li>'}</ul>
            <h4 style="margin-top:14px">Approvals needed</h4>
            <ul class="tight-list small">{approvals_html or '<li class="muted">None named</li>'}</ul>
            {f'<h4 style="margin-top:14px">Policy findings</h4><ul class="tight-list small">{policy_html}</ul>' if policy_html else ''}
          </div>
        </div>"""
    else:
        remediation_html = '<div class="card"><p class="muted">Level 1 run (Detection and Root Cause Diagnosis only).</p></div>'

    trace_cards = "".join(
        f"""<div class="card">
          <div class="row-between">
            <h4>Step {st.step_number} &middot; <span class="mono">{_e(st.selected_tool)}</span></h4>
            <div class="pill-group"><span class="chip">{_e(st.decision)}</span><span class="mono small muted">{st.latency_ms:.2f} ms</span></div>
          </div>
          <p class="small"><strong>Thought:</strong> {_e(st.thought)}</p>
          <p class="small"><strong>Evidence:</strong> {_cite_pills(st.evidence_ids_collected)} &mdash; <span class="muted">{_e(st.masked_snippet)}</span></p>
          {"".join(f'<div class="small upd-line"><span class="mono">{_e(u.hypothesis_id)}</span> <span class="mono">{u.previous_confidence:.2f} &rarr; {u.new_confidence:.2f}</span> <span class="chip">{_e(u.new_status.value)}</span> {_e(u.reason)}</div>' for u in st.hypothesis_updates)}
        </div>"""
        for st in trace.investigation_steps
    )

    sec_rows = "".join(
        f"""<tr>
          <td class="mono">{_e(se.event_id)}</td>
          <td><span class="chip {'chip-orange' if se.severity.value in ('HIGH','CRITICAL') else ''}">{_e(se.event_type)}</span></td>
          <td class="mono">{_e(se.tool_name)}</td>
          <td class="mono">{_e(se.evidence_id or '-')}</td>
          <td>{_e(se.description)}</td>
        </tr>"""
        for se in sec.security_events
    ) or '<tr><td colspan="5" class="muted">No security anomalies triggered.</td></tr>'

    ev_cards = "".join(
        f"""<div class="card evidence-card" id="ev-{_e(ev.evidence_id)}">
          <div class="row-between">
            <div class="pill-group">
              <span class="ev-pill-static">{_e(ev.evidence_id)}</span>
              <span class="mono small">{_e(ev.source_system)}</span>
              <span class="chip">{_e(ev.artifact_type)}</span>
            </div>
            <div class="pill-group">
              {f'<span class="chip chip-orange">{ev.redaction_count} REDACTED</span>' if ev.redaction_count else ''}
              {'<span class="chip chip-orange">INJECTION NEUTRALIZED</span>' if ev.injection_detected else '<span class="chip chip-green">CLEAN</span>'}
              <span class="mono small muted">sha256:{_e(ev.content_sha256[:12])}</span>
            </div>
          </div>
          <p class="small"><strong>{_e(ev.summary)}</strong></p>
          <pre class="mono snippet">{_e(ev.snippet)}</pre>
        </div>"""
        for ev in package.evidence_catalog
    )

    stage_rows = "".join(
        f"""<tr>
          <td class="mono">{_e(s.stage_name)}</td>
          <td class="mono num">{s.llm_calls}</td>
          <td class="mono num">{s.reasoning_engine_calls}</td>
          <td class="mono num">{s.input_tokens}</td>
          <td class="mono num">{s.output_tokens}</td>
          <td class="mono num">{s.total_tokens}</td>
          <td class="mono num">{s.tool_calls}</td>
          <td class="mono num">{s.latency_ms:.2f} ms</td>
        </tr>"""
        for s in usage.stage_telemetry
    )
    prompt_rows = "".join(
        f"<tr><td class='mono'>{_e(p.stage)}</td><td class='mono'>{_e(p.version)}</td><td class='mono'>{_e(p.sha256[:16])}...</td></tr>"
        for p in usage.prompt_versions
    )
    attr_rows = "".join(
        f"<tr><td class='mono'>{_e(a.name)}</td><td class='mono'>{_e(a.license)}</td><td>{_e(a.purpose)}</td></tr>"
        for a in usage.open_source_attributions
    )

    cli_approve = (
        f'python -m src.main --review "{package.artifact_paths.get("approval_package_json", "approval_package.json")}" '
        '--decision APPROVE --reviewer "<your name>" --comments "<what you checked>"'
    )
    decision_rows = "".join(
        f"<tr><td><span class='chip'>{_e(h.decision.value)}</span></td><td>{_e(h.reviewer)}</td><td>{_e(h.reviewer_role)}</td><td class='small'>{_e(h.authentication.replace('_', ' '))}</td><td class='mono small'>{_e(h.timestamp)}</td><td>{_e(h.comments)}</td></tr>"
        for h in package.decision_history
    )
    if decision_rows:
        decision_html = f"""<table><thead><tr><th>Decision</th><th>By</th><th>Role</th><th>Identity</th><th>When (UTC)</th><th>Comments</th></tr></thead><tbody>{decision_rows}</tbody></table>
        <p class="small muted" style="margin-top:10px">The decision is recorded. No change was carried out by this system.</p>"""
    else:
        decision_html = f"""<div class="code-box no-print">
          <button type="button" class="copy-btn" onclick="copyCode('cli-approve', this)">Copy</button>
          <pre id="cli-approve" class="mono">{_e(cli_approve)}</pre>
        </div>
        <div class="signoff-grid">
          <div><div class="sig-line"></div><div class="small muted">Reviewer and role</div></div>
          <div><div class="sig-line"></div><div class="small muted">Decision (APPROVE, REJECT or SEND_BACK)</div></div>
          <div><div class="sig-line"></div><div class="small muted">Date and time (UTC)</div></div>
        </div>"""

    candidate_rows = "".join(
        f"<tr><td>{_e(c.description)}<br/><span class='small muted'>{_e(' '.join(c.reasons))}</span></td><td class='mono num'>{c.timing:.2f}</td><td class='mono num'>{c.scope:.2f}</td><td class='mono num'>{c.mechanism:.2f}</td><td class='mono num'><strong>{c.score:.2f}</strong></td><td><span class='chip'>{_e(c.verdict.replace('_', ' '))}</span></td></tr>"
        for c in diag.cause_candidates[:8]
    )
    candidates_html = (
        f"""<div class="card"><h3>How the candidate causes scored</h3>
        <p class="small muted">Score = 0.25 &times; timing + 0.30 &times; scope + 0.45 &times; mechanism. It ranks candidates and is not a probability.</p>
        <table><thead><tr><th>Candidate</th><th class="num">Timing</th><th class="num">Scope</th><th class="num">Mechanism</th><th class="num">Score</th><th>Verdict</th></tr></thead><tbody>{candidate_rows}</tbody></table></div>"""
        if candidate_rows
        else ""
    )
    quote_rows = "".join(
        f"<tr><td>{_e(q.claim)}</td><td class='mono small'>{_e(q.quote)}</td><td class='nowrap'>{_cite_pills([q.evidence_id])}</td><td>{_chip('found', 'green') if q.verified else _chip('not found', 'orange')}</td></tr>"
        for q in diag.evidence_quotes
    )
    quotes_html = (
        f"""<div class="card"><h3>Quotations checked against evidence</h3><table><thead><tr><th>Claim</th><th>Quotation</th><th>Evidence</th><th>Check</th></tr></thead><tbody>{quote_rows}</tbody></table></div>"""
        if quote_rows
        else ""
    )
    review = diag.model_review
    review_html = (
        f"""<div class="card"><h3>Language model review</h3><p>{_e(review.model)} {'agrees with' if review.agrees_with_engine else 'differs from'} the evidence-based class. Its statement was {'accepted' if review.accepted else 'not accepted'}.</p>
        <p class="small muted">{_e(review.statement)}</p><ul class="tight-list small">{"".join(f'<li>{_e(n)}</li>' for n in review.notes)}</ul></div>"""
        if review
        else ""
    )
    accounting = "No language model was used" if usage.total_llm_calls == 0 else usage.token_accounting.replace("_", " ")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>IIT Madras &times; FedEx SMART Technical Brief — {_e(package.incident_id)}</title>
  <style>
    :root {{
      --bg: #f7f7f8;
      --surface: #ffffff;
      --border: #e9eaee;
      --ink: #13151a;
      --muted: #6c707d;
      --num-grey: #a0a4b0;
      --accent: #f24e1e;
      --accent-soft: #ffede7;
      --iitm: #7a1c1c;
      --fedex-purple: #4d148c;
      --green: #0f766e;
      --mono: "JetBrains Mono", "Cascadia Code", Consolas, monospace;
      --sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; background: var(--bg); color: var(--ink);
      font-family: var(--sans); line-height: 1.55; font-size: 14px;
      -webkit-font-smoothing: antialiased;
    }}
    .inst-bar {{
      height: 4px;
      background: linear-gradient(90deg, var(--iitm) 0%, var(--fedex-purple) 52%, var(--accent) 100%);
    }}
    .top-strip {{
      background: rgba(255,255,255,0.88); backdrop-filter: blur(12px);
      border-bottom: 1px solid var(--border); position: sticky; top: 0; z-index: 20;
    }}
    .top-strip-inner {{
      max-width: 1140px; margin: 0 auto; padding: 12px 24px;
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
    }}
    .inst-tag {{
      display: flex; align-items: center; gap: 8px; font-size: 12px; font-weight: 600; color: var(--ink);
    }}
    .dot-iitm {{ width: 8px; height: 8px; border-radius: 50%; background: var(--iitm); }}
    .dot-fedex {{ width: 8px; height: 8px; border-radius: 50%; background: var(--accent); }}
    .wrap {{ max-width: 1140px; margin: 0 auto; padding: 28px 24px 68px; }}
    .mono {{ font-family: var(--mono); font-variant-numeric: tabular-nums; }}
    .small {{ font-size: 12px; }}
    .muted {{ color: var(--muted); }}
    .nowrap {{ white-space: nowrap; }}
    .num {{ text-align: right; }}

    .btn {{
      background: var(--surface); color: var(--ink); border: 1px solid var(--border);
      padding: 7px 13px; border-radius: 999px; font-size: 12px; font-weight: 600;
      cursor: pointer; transition: all 0.15s ease;
    }}
    .btn:hover {{ border-color: var(--ink); }}
    .btn-accent {{ background: var(--accent); border-color: var(--accent); color: #fff; }}
    .btn-accent:hover {{ background: #d93e12; }}

    /* Editorial Numbered Section Headers (01 Impact & Metrics style) */
    .sec-head {{
      display: flex; align-items: center; justify-content: space-between;
      margin: 26px 0 18px;
    }}
    .sec-title-wrap {{ display: flex; align-items: baseline; gap: 12px; }}
    .sec-num {{ font-size: 26px; font-weight: 300; color: var(--num-grey); letter-spacing: -0.02em; }}
    .sec-title {{ font-size: 23px; font-weight: 500; letter-spacing: -0.025em; margin: 0; color: var(--ink); }}

    .hero-meta {{
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
      padding: 18px 22px; background: var(--surface); border: 1px solid var(--border);
      border-radius: 18px; box-shadow: 0 8px 26px rgba(17,19,24,0.035); margin-bottom: 10px;
    }}
    h1 {{ margin: 0 0 4px; font-size: 21px; font-weight: 600; letter-spacing: -0.02em; }}
    h3 {{ margin: 0 0 10px; font-size: 15px; font-weight: 600; }}
    h4 {{ margin: 0 0 8px; font-size: 14px; font-weight: 600; }}
    p {{ margin: 0 0 10px; }}

    /* 20-Bar Segmented Vermilion Meters  */
    .meters-grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 28px; background: var(--surface); border: 1px solid var(--border);
      border-radius: 20px; padding: 28px 30px; box-shadow: 0 10px 30px rgba(17,19,24,0.035);
    }}
    .meter-scale {{
      display: flex; justify-content: space-between; font-size: 11px; color: var(--muted);
      margin-bottom: 8px;
    }}
    .seg-track {{ display: grid; grid-template-columns: repeat(20, 1fr); gap: 4px; height: 42px; margin-bottom: 18px; }}
    .seg-bar {{ border-radius: 4px; background: #e5e6ea; display: block; }}
    .seg-bar.active {{ background: var(--accent); }}
    .meter-num {{ font-size: 40px; font-weight: 300; letter-spacing: -0.03em; line-height: 1.05; color: var(--ink); margin-bottom: 8px; }}
    .meter-title {{ font-size: 13px; font-weight: 600; color: var(--ink); margin-bottom: 3px; }}
    .meter-sub {{ font-size: 12px; color: var(--muted); }}

    /* Radial Sunburst + Frosted Glass Split  */
    .radial-hero {{
      display: grid; grid-template-columns: 320px 1fr; gap: 0; align-items: center;
      background: var(--surface); border: 1px solid var(--border); border-radius: 22px;
      padding: 28px 30px; box-shadow: 0 10px 32px rgba(17,19,24,0.04); overflow: hidden;
      margin-bottom: 18px;
    }}
    .radial-left {{ display: grid; gap: 22px; z-index: 2; }}
    .callout-head {{ display: flex; align-items: center; gap: 14px; }}
    .callout-big {{ font-size: 32px; font-weight: 400; letter-spacing: -0.03em; color: var(--ink); white-space: nowrap; }}
    .leader-line {{
      flex: 1; height: 1px; background: linear-gradient(90deg, rgba(242,78,30,0.18), rgba(242,78,30,0.65));
      position: relative; min-width: 24px;
    }}
    .leader-dot {{
      position: absolute; right: -3px; top: -3px; width: 7px; height: 7px;
      border-radius: 50%; background: var(--accent);
    }}
    .callout-desc {{ font-size: 12px; color: var(--muted); margin: 4px 0 8px; max-width: 260px; }}
    .source-pill {{
      display: inline-block; padding: 5px 12px; border-radius: 999px;
      background: var(--bg); border: 1px solid var(--border);
      font-size: 11px; font-weight: 600; color: var(--ink);
    }}
    .radial-stage {{
      position: relative; min-height: 360px; display: flex; align-items: center; justify-content: flex-end;
    }}
    .sunburst-wrap {{
      position: absolute; left: -24px; top: 50%; transform: translateY(-50%);
      width: 360px; height: 360px; pointer-events: none;
    }}
    .sunburst-glow {{
      position: absolute; inset: 42px; border-radius: 50%;
      background: radial-gradient(circle, rgba(242,78,30,0.55) 0%, rgba(255,120,73,0.28) 55%, rgba(255,255,255,0) 76%);
      filter: blur(22px);
    }}
    .sunburst-svg {{ width: 360px; height: 360px; position: relative; z-index: 1; }}
    .frosted-veil {{
      position: absolute; top: -12px; bottom: -12px; left: 50%; right: -120px; z-index: 2;
      background: rgba(255,255,255,0.48); backdrop-filter: blur(18px); -webkit-backdrop-filter: blur(18px);
      border-left: 1px solid rgba(255,255,255,0.75);
    }}
    .glass-stack {{
      position: relative; z-index: 3; display: grid; gap: 12px; width: 290px;
    }}
    .glass-card {{
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
      padding: 14px 16px; border-radius: 16px;
      background: rgba(255,255,255,0.82); backdrop-filter: blur(14px);
      border: 1px solid rgba(255,255,255,0.95);
      box-shadow: 0 8px 24px rgba(17,19,24,0.06);
    }}
    .glass-title {{ font-size: 13px; font-weight: 600; color: var(--ink); }}
    .glass-sub {{ font-size: 11px; color: var(--muted); margin-top: 2px; word-break: break-word; }}
    .glass-cites {{ margin-top: 5px; }}
    .icon-orb {{
      width: 38px; height: 38px; border-radius: 50%; flex-shrink: 0;
      background: linear-gradient(135deg, #ff6c3e, var(--accent));
      display: flex; align-items: center; justify-content: center;
      box-shadow: 0 6px 14px rgba(242,78,30,0.32);
    }}

    /* Tabs & Cards */
    .tabs {{ display: flex; flex-wrap: wrap; gap: 8px; margin: 22px 0 18px; }}
    .tab-btn {{
      background: var(--surface); color: var(--muted); border: 1px solid var(--border);
      padding: 8px 15px; border-radius: 999px; cursor: pointer; font-weight: 600; font-size: 12px;
      transition: all 0.14s ease;
    }}
    .tab-btn:hover {{ color: var(--ink); border-color: #cfd2da; }}
    .tab-btn.active {{ background: var(--ink); color: #ffffff; border-color: var(--ink); }}
    .tab-panel {{ display: none; }}
    .tab-panel.active {{ display: block; }}

    .card {{
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 18px; padding: 20px 22px; margin-bottom: 16px;
      box-shadow: 0 6px 20px rgba(17,19,24,0.025);
    }}
    .card-alert {{ border-color: rgba(242,78,30,0.45); background: #fff9f7; }}
    .sub-card {{ padding: 12px 14px; border: 1px solid var(--border); border-radius: 12px; margin-bottom: 8px; background: var(--bg); }}
    .row-between {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 8px; }}
    .pill-group {{ display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }}
    .chip {{
      display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11px;
      font-weight: 600; font-family: var(--mono); background: var(--bg); color: var(--ink); border: 1px solid var(--border);
    }}
    .chip-orange {{ background: var(--accent-soft); color: #c4360c; border-color: #f9c2b0; }}
    .chip-green {{ background: #e8f6f3; color: var(--green); border-color: #a9dbd1; }}
    .chip-purple {{ background: #f3ecfa; color: var(--fedex-purple); border-color: #d6bff0; }}
    .ev-pill, .ev-pill-static {{
      display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px;
      font-family: var(--mono); font-weight: 600;
      background: #f3ecfa; color: var(--fedex-purple); border: 1px solid #d6bff0;
    }}
    .ev-pill {{ cursor: pointer; }}
    .ev-pill:hover {{ background: var(--fedex-purple); color: #fff; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }}
    .grid-2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }}
    .code-box {{ position: relative; background: #16181f; border-radius: 12px; padding: 14px 16px; overflow-x: auto; }}
    .code-box pre, pre.snippet {{ margin: 0; font-size: 12px; white-space: pre-wrap; word-break: break-word; color: #f1f5f9; }}
    pre.snippet {{ background: #16181f; border-radius: 10px; padding: 12px; max-height: 220px; overflow: auto; }}
    .copy-btn {{
      position: absolute; top: 10px; right: 10px; background: rgba(255,255,255,0.12); color: #fff;
      border: 1px solid rgba(255,255,255,0.22); border-radius: 999px; padding: 4px 11px; font-size: 11px; cursor: pointer;
    }}
    .copy-btn:hover {{ background: var(--accent); border-color: var(--accent); }}
    .upd-line {{ margin-top: 6px; padding-top: 6px; border-top: 1px dashed var(--border); }}
    .tight-list {{ margin: 0; padding-left: 18px; }}
    .tight-list li {{ margin-bottom: 6px; }}
    .evidence-card.highlight {{ border-color: var(--accent); box-shadow: 0 0 0 3px rgba(242,78,30,0.2); }}
    .signoff-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 18px; margin-top: 16px; padding-top: 14px; border-top: 1px solid var(--border); }}
    .sig-line {{ border-bottom: 1px solid #c5c8d1; height: 24px; margin-bottom: 5px; }}
    @media (max-width: 860px) {{
      .radial-hero {{ grid-template-columns: 1fr; gap: 24px; }}
      .sunburst-wrap {{ left: 50%; transform: translate(-50%, -50%); }}
      .glass-stack {{ width: 100%; }}
    }}
    @media print {{
      body {{ background: #fff; }}
      .no-print, .tabs {{ display: none !important; }}
      .tab-panel {{ display: block !important; }}
      .card, .meters-grid, .radial-hero {{ box-shadow: none; break-inside: avoid; }}
    }}
  </style>
</head>
<body>
  <div class="inst-bar"></div>
  <div class="top-strip">
    <div class="top-strip-inner">
      <div class="inst-tag">
        <span class="dot-iitm"></span>
        <span>IIT Madras</span>
        <span class="muted">&middot;</span>
        <span class="dot-fedex"></span>
        <span>FedEx SMART Center &bull; Shaastra 2027</span>
      </div>
      <div class="pill-group no-print">
        <span class="chip chip-green">READ-ONLY</span>
        <span class="chip chip-orange">{_e(package.status.value)}</span>
        <button type="button" class="btn" onclick="copyBrief(this)">Copy Slack Brief</button>
        <button type="button" class="btn btn-accent" onclick="window.print()">Print / Save PDF</button>
      </div>
    </div>
  </div>

  <div class="wrap">
    <div class="hero-meta">
      <div>
        <h1>{_e(sig.title)}</h1>
        <div class="small muted mono">
          {_e(package.incident_id)} &bull; Rev {package.revision} &bull; Service: {_e(sig.service)} ({_e(sig.environment)}) &bull; Domain: {_e(diag.failure_domain)} &bull; Digest: {_e(package.content_digest[:12])}
        </div>
      </div>
      <div class="pill-group">
        <span class="chip {'chip-orange' if diag.is_true_incident else 'chip-green'}">{'TRUE INCIDENT' if diag.is_true_incident else 'FALSE ALARM'}</span>
        <span class="chip">{_e(diag.severity.value)}</span>
        <span class="chip chip-purple">LEVEL {package.execution_level}</span>
      </div>
    </div>
    {f'<div class="card"><p><strong>The reviewer asked:</strong> {_e(package.reviewer_feedback_incorporated)}</p><p><strong>This revision:</strong> {_e(package.revision_note)}</p></div>' if package.revision_note else ''}

    <div class="sec-head">
      <div class="sec-title-wrap"><span class="sec-num mono">01</span><h2 class="sec-title">Impact &amp; Confidence Metrics</h2></div>
      {_render_ring_indicator(conf_pct)}
    </div>
    <div class="meters-grid">
      {meters_html}
    </div>

    <div class="sec-head">
      <div class="sec-title-wrap"><span class="sec-num mono">02</span><h2 class="sec-title">Diagnosis &amp; Causal Signal Map</h2></div>
      {_render_ring_indicator(cite_pct)}
    </div>
    {radial_html}

    <div class="card">
      <div class="row-between">
        <h3 style="margin:0">Primary Root Cause</h3>
        <div class="pill-group">{_cite_pills(diag.root_cause_evidence_ids)}</div>
      </div>
      <p style="font-size:15px">{_e(diag.primary_root_cause)}</p>
      <p class="small muted" style="margin-bottom:0"><strong>Why this confidence:</strong> {_e(diag.confidence_rationale)}</p>
    </div>

    {missing_section}

    <nav class="tabs no-print" role="tablist">
      <button class="tab-btn active" onclick="switchTab('tab-diag', this)">03 Timeline &amp; Hypotheses</button>
      <button class="tab-btn" onclick="switchTab('tab-rem', this)">04 Remediation Proposal</button>
      <button class="tab-btn" onclick="switchTab('tab-trace', this)">05 Reasoning Trace ({len(trace.investigation_steps)})</button>
      <button class="tab-btn" onclick="switchTab('tab-ev', this)">06 Evidence &amp; Security ({len(package.evidence_catalog)})</button>
      <button class="tab-btn" onclick="switchTab('tab-usage', this)">07 Usage &amp; Attribution</button>
    </nav>

    <section id="tab-diag" class="tab-panel active">
      <div class="card">
        <h3>Incident Timeline</h3>
        <table>
          <thead><tr><th>Timestamp (UTC)</th><th>Source</th><th>Type</th><th>Summary</th><th>Evidence</th></tr></thead>
          <tbody>{timeline_rows}</tbody>
        </table>
      </div>
      <div class="card">
        <h3>Alternative Hypotheses Evaluated</h3>
        {alt_items}
      </div>
      {candidates_html}
      {quotes_html}
      {review_html}
    </section>

    <section id="tab-rem" class="tab-panel">
      {remediation_html}
      <div class="card">
        <h4>Mandatory Human Approval Gate Sign-Off</h4>
        {decision_html}
      </div>
    </section>

    <section id="tab-trace" class="tab-panel">
      {trace_cards}
    </section>

    <section id="tab-ev" class="tab-panel">
      <div class="card">
        <h3>Security Guardrail Events</h3>
        <table>
          <thead><tr><th>Event ID</th><th>Type</th><th>Tool</th><th>Evidence</th><th>Description</th></tr></thead>
          <tbody>{sec_rows}</tbody>
        </table>
      </div>
      {ev_cards}
    </section>

    <section id="tab-usage" class="tab-panel">
      <div class="card">
        <h3>Usage Declaration &amp; Reproducibility</h3>
        <p class="mono small muted">
          Provider: {_e(usage.model_provider)} &bull; Model: {_e(usage.model_name)} ({_e(usage.model_version)}) &bull;
          Seed: {usage.seed} &bull; Temp: {usage.temperature} &bull; Config SHA-256: {_e(usage.config_sha256[:16])}... &bull; {_e(accounting)}
        </p>
        <table>
          <thead><tr><th>Stage</th><th class="num">Model calls</th><th class="num">Engine calls</th><th class="num">In Tok</th><th class="num">Out Tok</th><th class="num">Total</th><th class="num">Tools</th><th class="num">Latency</th></tr></thead>
          <tbody>{stage_rows}</tbody>
        </table>
      </div>
      <div class="grid-2">
        <div class="card">
          <h4>Prompt Versions</h4>
          <table><thead><tr><th>Stage</th><th>Version</th><th>SHA-256</th></tr></thead><tbody>{prompt_rows}</tbody></table>
        </div>
        <div class="card">
          <h4>Open-Source &amp; Model Attributions</h4>
          <table><thead><tr><th>Component</th><th>License</th><th>Purpose</th></tr></thead><tbody>{attr_rows}</tbody></table>
        </div>
      </div>
    </section>
  </div>

  <textarea id="slackBriefText" style="position:absolute;left:-9999px">{_e(slack_brief)}</textarea>
  <script>
    function switchTab(id, btn) {{
      document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      document.getElementById(id).classList.add('active');
      if (btn) btn.classList.add('active');
    }}
    function jumpToEvidence(evId) {{
      switchTab('tab-ev', document.querySelectorAll('.tab-btn')[3]);
      const el = document.getElementById('ev-' + evId);
      if (el) {{
        el.scrollIntoView({{ behavior: 'smooth', block: 'center' }});
        el.classList.add('highlight');
        setTimeout(() => el.classList.remove('highlight'), 2200);
      }}
    }}
    function copyCode(elId, btn) {{
      navigator.clipboard.writeText(document.getElementById(elId).innerText).then(() => {{
        const prev = btn.innerText; btn.innerText = 'Copied'; setTimeout(() => btn.innerText = prev, 1400);
      }});
    }}
    function copyBrief(btn) {{
      navigator.clipboard.writeText(document.getElementById('slackBriefText').value).then(() => {{
        const prev = btn.innerText; btn.innerText = 'Copied'; setTimeout(() => btn.innerText = prev, 1500);
      }});
    }}
  </script>
</body>
</html>
"""
