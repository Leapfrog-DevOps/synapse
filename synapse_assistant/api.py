"""
api.py — Flask Blueprint exposing the Synapse Assistant REST endpoint.

Endpoint:
    POST /synapse/query
    Body: {"query": "...", "language": "auto"}
    Response: {"mode": "...", "structured_output": "...", "raw_output": "...", "confidence": 0.0}

CORS inherits from the main Flask app (flask-cors is already applied globally).
Does NOT modify any existing routes or functionality.
"""

from flask import Blueprint, request, jsonify
from .assistant_core import handle_query

synapse_bp = Blueprint("synapse", __name__, url_prefix="/synapse")


@synapse_bp.route("/query", methods=["POST"])
def query():
    """
    POST /synapse/query
    Accepts a user security query and returns a structured intelligence report.
    """
    body = request.get_json(silent=True) or {}
    user_query = (body.get("query") or "").strip()
    language   = (body.get("language") or "auto").strip()

    if not user_query:
        return jsonify({
            "mode": "error",
            "structured_output": "⚠️ Query field is required.",
            "raw_output": "",
            "confidence": 0.0,
            "error": "Missing query field",
        }), 400

    try:
        result = handle_query(query=user_query, language=language)
        return jsonify(result), 200
    except Exception as e:
        return jsonify({
            "mode": "error",
            "structured_output": f"⚠️ Internal error: {e}",
            "raw_output": "",
            "confidence": 0.0,
            "error": str(e),
        }), 500


@synapse_bp.route("/health", methods=["GET"])
def health():
    """Quick health check for the Synapse Assistant module."""
    import os
    has_key = bool(os.getenv("SYNAPSE_ASSISTANT_KEY", ""))
    return jsonify({
        "status": "ok",
        "assistant": "Synapse Assistant",
        "ai_enabled": has_key,
        "llm_model": "llama-3.1-8b-instant",
    })
