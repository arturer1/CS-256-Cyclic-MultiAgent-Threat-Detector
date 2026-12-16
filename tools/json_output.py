"""Accept one complete JSON object, without guessing at truncated JSON."""
import json


def parse_object(content):
    if not isinstance(content, str):
        raise ValueError("Model response must be text containing a JSON object")
    text = content.strip()
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        pass
    else:
        if not isinstance(value, dict):
            raise ValueError("Expected a JSON object, not an array or scalar")
        return value, "json"
    if text.startswith("```"):
        first_line, _, rest = text.partition("\n")
        if first_line.strip().lower() in ("```", "```json"):
            text = rest.strip()
    if text.startswith("["):
        raise ValueError("Expected a JSON object, not an array")
    start = text.find("{")
    if start < 0:
        raise ValueError("No JSON object found in model response")
    if text[:start].rstrip().endswith("["):
        raise ValueError("Expected a JSON object, not an array")
    decoder = json.JSONDecoder()
    # Decode from the FIRST object boundary. Never salvage an inner object from
    # a broken/truncated outer object or invent missing braces/field values.
    value, end = decoder.raw_decode(text, start)
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    # Multiple objects are ambiguous even if only one happens to fit our schema.
    tail = text[end:]
    if "{" in tail:
        raise ValueError("Ambiguous response: multiple JSON objects")
    return value, "extracted_object"
