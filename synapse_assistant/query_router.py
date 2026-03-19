"""
query_router.py — Classifies incoming user queries into one of three modes:
  - DATA:     Factual queries answered strictly from internal Neo4j data.
  - ADVISORY: Explanatory/remediation queries answered by LLM + cybersecurity knowledge.
  - MIXED:    Queries requiring both factual data and AI advisory reasoning.

Language-agnostic using broad regex patterns. The LLM handles multilingual interpretation.
"""

from enum import Enum
import re


class QueryMode(str, Enum):
    DATA     = "data"
    ADVISORY = "advisory"
    MIXED    = "mixed"


# ── Advisory signals — remediation, explanation, prediction ───────────────────
_ADVISORY_PATTERNS = [
    # English
    r"\bhow\s+to\s+(fix|remediat|prevent|mitigat|harden|patch|resolv|address)\b",
    r"\bhow\s+do\s+i\b",
    r"\bwhat\s+(could|would|might|will)\s+happen\b",
    r"\bwhat\s+is\s+the\s+risk\b",
    r"\bexplain\b",
    r"\bdescrib[ei]\b",
    r"\bwhy\s+(is|are|does|do)\b",
    r"\bimpact\s+of\b",
    r"\bconsequences?\s+of\b",
    r"\battack\s+(scenario|vector|path|surface)\b",
    r"\brecommend(ation)?s?\b",
    r"\bbest\s+practice\b",
    r"\bprevent\b",
    r"\bmitigat\b",
    r"\bremediat\b",
    r"\bwhat\s+if\b",
    r"\bdanger\b",
    r"\bthreat\b",
    r"\bexploit\b",
    r"\bshould\s+i\b",
    r"\badvice\b",
    r"\bsuggest\b",
    # Nepali / Hindi transliterated hints
    r"\bkasto\b",       # "how" / "what kind"
    r"\bkina\b",        # "why"
    r"\bsurakshit\b",   # "secure"
    r"\bsamadhan\b",    # "solution"
    r"\bkaise\b",       # Hindi "how"
    r"\bkyun\b",        # Hindi "why"
]

# ── Data signals — factual queries about recorded information ─────────────────
_DATA_PATTERNS = [
    r"\blist\b",
    r"\bshow\b",
    r"\bwhat\s+assets\b",
    r"\bhow\s+many\b",
    r"\bcount\s+of\b",
    r"\bnumber\s+of\b",
    r"\btotal\b",
    r"\bprovider[s]?\b",
    r"\bcloud\s+provider[s]?\b",
    r"\bvulnerabilit(y|ies)\b.*\b(found|detected|exist|have)\b",
    r"\bassets?\s+(do\s+we\s+have|exist|are\s+(there|available))\b",
    r"\brisk\s+score\b",
    r"\btop\s+(risk|finding|vulnerabilit)\b",
    r"\bsummar(y|ize)\b",
    r"\bover(all|view)\b",
    r"\bstatus\b",
    r"\bcoverage\b",
    r"\bblind\s+spot\b",
    r"\biam\s+role\b",
    r"\bsecurity\s+posture\b",
    r"\bcve[-\s]\d+\b",
    r"\bcritical\s+(asset|finding|vuln)\b",
    r"\bwhich\s+assets?\b",
    r"\bwhich\s+vulnerabilit\b",
    r"\bhow\s+secure\b",
    r"\bsources?\b",
    r"\bhow\s+many\s+sources?\b",
    r"\bsource\s+count\b",
    # Nepali / Hindi transliterated
    r"\bke\s+cha\b",    # "what is there"
    r"\bkati\b",        # "how many"
    r"\bkastaa\b",      # "how many/what"
]

_ADVISORY_RE = re.compile("|".join(_ADVISORY_PATTERNS), re.IGNORECASE)
_DATA_RE     = re.compile("|".join(_DATA_PATTERNS),     re.IGNORECASE)


def classify(query: str) -> QueryMode:
    """
    Returns the QueryMode appropriate for this user query.

    Logic:
      - Both advisory + data signals → MIXED.
      - Only advisory signals → ADVISORY.
      - Only data signals → DATA.
      - Non-ASCII script (Devanagari, CJK, Arabic, etc.) → MIXED for best coverage.
      - Short/casual queries (< 12 chars, e.g. 'hi', 'k xa', greetings) → ADVISORY so
        the LLM can respond contextually rather than falling back to a hardcoded answer.
      - Anything else unmatched → ADVISORY (LLM with platform context is always safest).
    """
    has_advisory  = bool(_ADVISORY_RE.search(query))
    has_data      = bool(_DATA_RE.search(query))
    has_non_ascii = bool(re.search(r'[^\x00-\x7F]', query))
    
    q_lower = query.lower()
    has_provider  = any(p in q_lower for p in ['aws', 'amazon', 'azure', 'gcp', 'google', 'github'])

    # If both advisory and data signals are present, it's MIXED.
    if has_advisory and has_data:
        return QueryMode.MIXED
    # If only advisory signals, it's ADVISORY.
    if has_advisory:
        return QueryMode.ADVISORY
    # If only data signals, it's DATA.
    if has_data:
        return QueryMode.DATA
    
    # If a provider is mentioned without other strong signals, it's MIXED
    # so the LLM can explain context constraints (like 0 AWS assets).
    # This check is placed after explicit DATA/ADVISORY checks to allow
    # "how many AWS assets" to go to DATA.
    if has_provider:
        return QueryMode.MIXED

    # Non-ASCII (Devanagari, Arabic, CJK, etc.): MIXED for full context + AI reasoning
    if has_non_ascii:
        return QueryMode.MIXED
    # Short casual / greeting queries — always route to LLM so it can give a
    # security-grounded response rather than a hardcoded empty data dump.
    return QueryMode.ADVISORY
