"""
formatter.py — Post-processes and structures Synapse Assistant responses.

For DATA MODE: builds a structured report directly from Neo4j data (no LLM needed).
For ADVISORY/MIXED MODE: wraps the LLM response in standard report metadata.
Computes a confidence score based on data availability and LLM error state.
"""

from datetime import datetime, timezone


def _score_color(score: float) -> str:
    if score >= 9.0:   return "CRITICAL"
    if score >= 7.0:   return "HIGH"
    if score >= 4.0:   return "MEDIUM"
    return "LOW"


def build_data_report(
    query: str,
    summary: dict,
    assets: list,
    risks: list,
    vulns: list,
    provider_summary: list | None = None,
) -> dict:
    """
    Builds a structured report purely from internal Neo4j data.
    Used in DATA MODE with no LLM call.
    """
    lines = []
    q_lower = query.lower()

    # Detect intent — is the user specifically asking about sources/providers?
    asking_sources = any(w in q_lower for w in [
        "source", "sources", "provider", "providers", "cloud", "how many source",
        "number of source", "total source", "list source", "show source",
    ])

    # ── Summary block ──
    lines.append("## 📋 Summary")
    if summary:
        lines.append(
            f"The platform currently tracks **{summary.get('total_assets', 'N/A')} assets** "
            f"with **{summary.get('total_vulns', 'N/A')} vulnerabilities**. "
            f"Average contextual risk score: **{summary.get('avg_score', 'N/A')}**, "
            f"maximum: **{summary.get('max_score', 'N/A')}**."
        )
    else:
        lines.append("No summary data available in the current dataset.")

    # ── Sources / Providers block (always shown; prominently when asked directly) ──
    lines.append("\n## 🌐 Sources & Providers")
    if provider_summary:
        source_count = len(provider_summary)
        lines.append(f"Data is collected from **{source_count} connected source(s)**:\n")
        lines.append("| Source | Assets | Vulnerabilities |")
        lines.append("|--------|--------|-----------------|")
        for p in provider_summary:
            name   = p.get("provider", "Unknown")
            assets_ = p.get("asset_count", 0)
            vulns_  = p.get("vuln_count", 0)
            lines.append(f"| {name} | {assets_} | {vulns_} |")
    else:
        lines.append("No source data available in the current dataset.")

    # ── If user was only asking about sources, skip the heavy tables ──
    if asking_sources and not any(w in q_lower for w in [
        "asset", "vuln", "risk", "list", "show", "top", "critical"
    ]):
        # Light summary is enough; append limitations and return
        lines.append("\n## ⚠️ Limitations")
        lines.append("- This report reflects data at the time of the last pipeline run.")
        lines.append("- Sources not yet scanned may not appear in this report.")
        lines.append(f"- Report generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
        structured = "\n".join(lines)
        data_conf = 0.0
        if summary and summary.get("total_assets", 0):
            data_conf = min(1.0, 0.5 + (0.3 if provider_summary else 0))
        return {
            "mode": "data",
            "structured_output": structured,
            "raw_output": structured,
            "confidence": round(data_conf, 2),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    # ── Asset Context block ──
    lines.append("\n## 🗂️ Asset Context")
    if assets:
        lines.append(f"Showing top {min(len(assets), 15)} assets by risk score:\n")
        lines.append("| Asset | Type | Vulns | Top Risk | Exposed | Environment | Owner |")
        lines.append("|-------|------|-------|----------|---------|-------------|-------|")
        for a in assets[:15]:
            score = float(a.get("top_score", 0))
            lines.append(
                f"| {a.get('asset_name', a.get('asset_id','?'))} "
                f"| {a.get('asset_type','?')} "
                f"| {a.get('vuln_count', 0)} "
                f"| {score:.1f} ({_score_color(score)}) "
                f"| {'⚠️ Yes' if a.get('is_exposed') else 'No'} "
                f"| {a.get('environment','?')} "
                f"| {a.get('owner','?')} |"
            )
    else:
        lines.append("No asset data available in the current dataset.")

    # ── Vulnerability Details block ──
    lines.append("\n## 🐛 Vulnerability Details")
    if vulns:
        lines.append(f"Showing top {min(len(vulns), 10)} vulnerabilities:\n")
        lines.append("| Finding | Severity | CVE | KEV | EPSS | Affected Assets |")
        lines.append("|---------|----------|-----|-----|------|-----------------|")
        for v in vulns[:10]:
            kev = "✅ YES" if v.get("in_kev") else "—"
            lines.append(
                f"| {v.get('title','?')} "
                f"| {v.get('severity','?')} "
                f"| {v.get('cve_id','N/A')} "
                f"| {kev} "
                f"| {float(v.get('epss_score',0)):.3f} "
                f"| {v.get('affected_assets', 0)} |"
            )
    else:
        lines.append("No vulnerability data available in the current dataset.")

    # ── Risk Analysis block ──
    lines.append("\n## ⚠️ Risk Analysis")
    if risks:
        lines.append(f"Top {min(len(risks), 10)} critical risk findings:\n")
        lines.append("| Asset | Finding | Score | Severity | CVE | EPSS |")
        lines.append("|-------|---------|-------|----------|-----|------|")
        for r in risks[:10]:
            kev_tag = " [CISA-KEV]" if r.get("in_kev") else ""
            lines.append(
                f"| {r.get('asset_id','?')} ({r.get('asset_type','?')}) "
                f"| {r.get('finding','?')}{kev_tag} "
                f"| **{float(r.get('score',0)):.1f}** ({_score_color(float(r.get('score',0)))}) "
                f"| {r.get('severity','?')} "
                f"| {r.get('cve_id','N/A')} "
                f"| {float(r.get('epss_score',0)):.3f} |"
            )
    else:
        lines.append("No risk findings available in the current dataset.")

    # ── Evidence & Confidence ──
    lines.append("\n## 🔍 Evidence & Confidence")
    if risks:
        conf_vals = [r.get("confidence") for r in risks if r.get("confidence") is not None]
        if conf_vals:
            try:
                avg_conf = sum(float(c) for c in conf_vals) / len(conf_vals)
                lines.append(f"- Average evidence confidence score: **{avg_conf:.2f}**")
            except Exception:
                pass
        kev_count = sum(1 for r in risks if r.get("in_kev"))
        lines.append(f"- CISA KEV findings: **{kev_count}** (actively exploited in the wild)")
        lines.append(f"- Data source: Internal Neo4j graph (authoritative)")

    # ── Limitations ──
    lines.append("\n## ⚠️ Limitations")
    lines.append("- This report reflects data at the time of the last pipeline run.")
    lines.append("- Assets not yet scanned may not appear in this report.")
    lines.append("- Advisory insights are not included in DATA MODE responses.")
    lines.append(f"- Report generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")

    structured = "\n".join(lines)

    # Confidence: based on data availability
    data_conf = 0.0
    if summary and summary.get("total_assets", 0):
        data_conf = min(1.0, 0.3 + (0.3 if assets else 0) + (0.2 if risks else 0) + (0.2 if vulns else 0))

    return {
        "mode": "data",
        "structured_output": structured,
        "raw_output": structured,
        "confidence": round(data_conf, 2),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def build_ai_report(query: str, mode: str, llm_result: dict, context_summary: str) -> dict:
    """
    Wraps an LLM response in standard report metadata.
    Used for ADVISORY and MIXED modes.
    """
    timestamp = datetime.now(timezone.utc).isoformat()
    text      = llm_result.get("text", "")
    has_error = bool(llm_result.get("error"))

    # Confidence: lower if LLM errored
    confidence = 0.0 if has_error else (0.75 if mode == "advisory" else 0.85)

    # Append technical metadata footer
    footer_lines = [
        "\n\n---",
        f"*Synapse Assistant | Mode: {mode.upper()} | Model: {llm_result.get('model','?')} "
        f"| Tokens: {llm_result.get('tokens', '?')} | {timestamp}*",
        "*AI Insights are clearly labeled and do not override internal platform data.*",
    ]
    if has_error:
        footer_lines.append(f"\n> ⚠️ **Engine Notice:** {llm_result.get('error')}")
    if mode in ("advisory", "mixed"):
        footer_lines.append(
            "\n> **Transparency:** All AI-generated insights are based on the injected internal "
            "platform context. No external data sources are referenced as ground truth."
        )

    full_output = text + "\n".join(footer_lines)

    return {
        "mode": mode,
        "structured_output": full_output,
        "raw_output": text,
        "confidence": round(confidence, 2),
        "timestamp": timestamp,
        "model": llm_result.get("model"),
        "tokens": llm_result.get("tokens", 0),
        "error": llm_result.get("error"),
    }
