"""
assistant_core.py — Orchestration layer for Synapse Assistant.

Flow:
  1. Classify query → query_router (DATA / ADVISORY / MIXED)
  2. Fetch internal data → data_engine (always, for context injection)
  3. DATA mode: build report directly from Neo4j data (no LLM call)
  4. ADVISORY/MIXED mode: inject context into LLM prompt → call Groq → format result
  5. Return structured response dict
"""

from .query_router import classify, QueryMode
from .data_engine  import get_summary, get_assets, get_top_risks, get_vulnerabilities, get_provider_summary, build_context, extract_provider
from .ai_engine    import call_llm
from .formatter    import build_data_report, build_ai_report


def handle_query(query: str, language: str = "auto") -> dict:
    """
    Main entry point. Accepts a user query and returns a structured response.

    Args:
        query:    User's natural language query (any language).
        language: Reserved for future use; language detection is automatic.

    Returns:
        {
            "mode":             "data" | "advisory" | "mixed",
            "structured_output": str,   # formatted markdown report
            "raw_output":        str,   # LLM raw text or same as structured for data mode
            "confidence":        float, # 0.0 – 1.0
            "timestamp":         str,
            "error":             str | None,
        }
    """
    if not query or not query.strip():
        return {
            "mode": "data",
            "structured_output": "⚠️ Please provide a query.",
            "raw_output": "",
            "confidence": 0.0,
            "timestamp": "",
            "error": "Empty query",
        }

    # ── Step 1: Classify ──────────────────────────────────────────────────────
    mode: QueryMode = classify(query)

    # ── Step 2: Fetch internal data (filtered by provider if detected) ────────
    prov             = extract_provider(query)
    summary          = get_summary(provider=prov)
    provider_summary = get_provider_summary(provider=prov)
    assets           = get_assets(limit=25, provider=prov)
    risks            = get_top_risks(limit=15, provider=prov)
    vulns            = get_vulnerabilities(limit=15, provider=prov)

    # ── Step 3: DATA MODE — answer directly from Neo4j, no LLM ──────────────
    if mode == QueryMode.DATA:
        from .formatter import build_data_report
        return build_data_report(
            query=query,
            summary=summary,
            provider_summary=provider_summary,
            assets=assets,
            risks=risks,
            vulns=vulns,
        )

    # ── Step 4: ADVISORY / MIXED — inject context into LLM prompt ────────────
    context    = build_context(query)
    llm_result = call_llm(query=query, context=context, mode=mode.value)

    return build_ai_report(
        query=query,
        mode=mode.value,
        llm_result=llm_result,
        context_summary=context[:500],  # abbreviated for metadata
    )
