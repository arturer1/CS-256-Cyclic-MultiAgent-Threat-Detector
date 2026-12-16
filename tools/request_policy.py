"""Shared routing and context policy for baseline and cyclic analysis calls."""
import os

REFERENCE_MODEL = "meta-llama/llama-3.3-70b-instruct"
# These endpoint variants advertise >=128k context and JSON-schema support.
# Use a deliberately smaller common budget, not the model's maximum, and exclude
# the observed SambaNova endpoint regardless of its advertised context metadata.
DEFAULT_ENDPOINTS = ("parasail/fp8", "coreweave/fp16")
ENDPOINT_CONTEXT = {"parasail/fp8": 131072, "coreweave/fp16": 128000}


def routing_preferences(model):
    configured = os.getenv("OPENROUTER_PROVIDERS")
    endpoints = [p.strip() for p in configured.split(",") if p.strip()] if configured else list(DEFAULT_ENDPOINTS)
    if model != REFERENCE_MODEL and not configured:
        raise ValueError("Set OPENROUTER_PROVIDERS and ANALYSIS_CONTEXT_TOKENS for a different model")
    if not endpoints or any("sambanova" in p.lower() for p in endpoints):
        raise ValueError("OPENROUTER_PROVIDERS must exclude the observed SambaNova endpoint")
    return {"only": endpoints, "order": endpoints, "allow_fallbacks": True, "require_parameters": True}


def limits():
    result = {"context_tokens": int(os.getenv("ANALYSIS_CONTEXT_TOKENS", "24000")),
              "output_tokens": int(os.getenv("ANALYSIS_OUTPUT_TOKENS", "2048")),
              "margin_tokens": int(os.getenv("ANALYSIS_TOKEN_MARGIN", "1024")),
              "prompt_tokens": int(os.getenv("ANALYSIS_PROMPT_TOKENS", "16000"))}
    if any(v <= 0 for v in result.values()):
        raise ValueError("Analysis token limits must be positive")
    if os.getenv("LLM_PROVIDER", "openrouter").lower() == "openrouter":
        names = [p.strip() for p in (os.getenv("OPENROUTER_PROVIDERS") or ",".join(DEFAULT_ENDPOINTS)).split(",") if p.strip()]
        known = [ENDPOINT_CONTEXT[p] for p in names if p in ENDPOINT_CONTEXT]
        if known and result["context_tokens"] > min(known):
            raise ValueError("Analysis context budget exceeds an allowed provider endpoint's context capacity")
    result["input_ceiling"] = min(result["prompt_tokens"], result["context_tokens"] - result["output_tokens"] - result["margin_tokens"])
    if result["input_ceiling"] <= 0:
        raise ValueError("Context budget must leave space for input, output and safety margin")
    return result


def response_format(schema):
    return {"type": "json_schema", "json_schema": {
        "name": schema.__name__, "strict": True, "schema": schema.model_json_schema()}}
