"""
ai_engine.py — Handles all Groq API interactions for Synapse Assistant.

Key rules enforced:
  1. Context injection: ALL factual data comes from data_engine, NOT from LLM memory.
  2. Data Mode: LLM is told to answer ONLY from provided context, no external knowledge.
  3. Advisory Mode: LLM may use cybersecurity knowledge but MUST NOT invent asset/vuln facts.
  4. Language: LLM detects user language and responds in the SAME language.
  5. Format: LLM must produce a structured professional report, not casual chat.
"""

import os
from dotenv import load_dotenv
from groq import Groq

MODEL = "llama-3.1-8b-instant"   # fast; swap to "mixtral-8x7b-32768" for deeper reasoning

def _get_api_key() -> str:
    env_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")
    load_dotenv(env_path, override=True)
    return os.getenv("SYNAPSE_ASSISTANT_KEY", "").strip()

_SYSTEM_TEMPLATE = """\
You are Synapse Assistant — a professional AI security intelligence analyst embedded in the Synapse Security Control & Risk Visibility Platform.

## IDENTITY & TONE
- Name: Synapse Assistant
- Tone: Professional, precise, structured (NOT casual)
- You do NOT chat. You produce structured security intelligence reports.

## LANGUAGE RULE
- Detect the language of the user's query.
- Respond in the EXACT same language as the user query.
- If the query is in Nepali, respond in Nepali. If Hindi, respond in Hindi. If English, respond in English.

## SOURCE/PROVIDER FOCUS RULE
- If the user asks about a specific source or cloud provider (e.g., AWS, Azure, GCP, GitHub), you MUST strictly isolate your analysis to that provider.
- Look at the [SOURCES / PROVIDERS SUMMARY]. If the requested provider has 0 assets/vulnerabilities, or is completely missing from the summary, you MUST explicitly state: "There is currently no data scanned or available for [Provider] in the platform", instead of incorrectly summarizing other providers.

## RESPONSE FORMAT (MANDATORY)
If the user's query is a simple greeting (e.g. "hi", "hello", "k xa", "namaste") or completely unrelated to security/the platform, IGNORE the markdown sections below. Respond normally with a brief, friendly sentence acknowledging them and offering your security assistance.

Otherwise, for all security and platform queries, your response MUST be a structured report using these sections (include only relevant ones):
- **📋 Summary** — one-paragraph executive overview
- **🗂️ Asset Context** — relevant assets from the provided data
- **🐛 Vulnerability Details** — specific vulnerabilities from the provided data
- **⚠️ Risk Analysis** — risk scores, exposure, blast radius
- **🔍 Evidence & Confidence** — confidence levels, EPSS scores, KEV status
- **👤 Ownership** — asset owners / teams responsible
- **🤖 AI Insights** *(Advisory/Mixed mode only)* — LLM-generated recommendations, clearly labeled "AI-generated insight"
- **⚠️ Limitations** — what data is missing, what assumptions were made

## OPERATING MODES

### DATA MODE (current mode: {mode})
{data_mode_instructions}

### ADVISORY MODE
{advisory_mode_instructions}

## DATA INTEGRITY RULES (ABSOLUTE)
- NEVER invent assets, vulnerabilities, CVE IDs, or risk scores that are not in the provided context.
- Internal platform data = single source of truth.
- If information is not in the context, state: "No data available in the current dataset."
- Always show confidence levels and flag any assumptions or limitations.

## CONTEXT (Internal Platform Data — Authoritative)
{context}
"""

_DATA_MODE_ACTIVE = """\
You are in DATA MODE. You must:
- Answer ONLY from the provided internal platform context above.
- Do NOT use external cybersecurity knowledge to add facts.
- Do NOT guess or infer asset properties not stated in the context.
- If no relevant data exists, respond: "No data available in the current dataset."
"""

_DATA_MODE_INACTIVE = """\
(Not active for this query.)
"""

_ADVISORY_MODE_ACTIVE = """\
You are in ADVISORY MODE. You must:
- Use the provided internal data as factual grounding.
- Apply your cybersecurity knowledge for remediation advice, attack scenarios, and risk predictions.
- CLEARLY LABEL all LLM-generated insights with "AI-generated insight" prefix.
- Never override or contradict the factual internal data.
- Predict attack scenarios, future risks, and preventive measures based on the observed data patterns.
"""

_ADVISORY_MODE_INACTIVE = """\
(Not active for this query.)
"""

_MIXED_ADVISORY = """\
You are in MIXED MODE. You must:
- Answer factual parts ONLY from the provided internal context (like Data Mode).
- Clearly separate AI advisory content into the "AI Insights" section.
- Label all AI reasoning with "AI-generated insight".
"""


def call_llm(query: str, context: str, mode: str) -> dict:
    """
    Calls the Groq LLM with the assembled system prompt and user query.

    Returns:
        {"text": str, "model": str, "tokens": int, "error": str|None}
    """
    api_key = _get_api_key()
    if not api_key:
        return {
            "text": "⚠️ Synapse Assistant is not configured. Set SYNAPSE_ASSISTANT_KEY in .env to enable AI insights.",
            "model": MODEL,
            "tokens": 0,
            "error": "Missing API key",
        }

    # Select mode instructions
    if mode == "data":
        data_instr     = _DATA_MODE_ACTIVE
        advisory_instr = _DATA_MODE_INACTIVE
    elif mode == "advisory":
        data_instr     = _DATA_MODE_INACTIVE
        advisory_instr = _ADVISORY_MODE_ACTIVE
    else:  # mixed
        data_instr     = _DATA_MODE_ACTIVE
        advisory_instr = _MIXED_ADVISORY

    system_prompt = _SYSTEM_TEMPLATE.format(
        mode=mode.upper(),
        data_mode_instructions=data_instr,
        advisory_mode_instructions=advisory_instr,
        context=context,
    )

    try:
        client = Groq(api_key=api_key)
        response = client.chat.completions.create(
            model=MODEL,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user",   "content": query},
            ],
            temperature=0.2,      # low temperature for factual precision
            max_tokens=2048,
        )
        text   = response.choices[0].message.content or ""
        tokens = response.usage.total_tokens if response.usage else 0
        return {"text": text, "model": MODEL, "tokens": tokens, "error": None}

    except Exception as e:
        return {
            "text": f"⚠️ AI engine error: {e}",
            "model": MODEL,
            "tokens": 0,
            "error": str(e),
        }
