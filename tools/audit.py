"""Evaluation diagnostics, persisted without transport credentials."""
from contextvars import ContextVar
from datetime import datetime, timezone
import json
import time
import traceback
import uuid
from tools.redaction import sanitize,sanitize_error,annotated

audit_sink = ContextVar("audit_sink", default=None)
start_sink = ContextVar("start_sink", default=None)
transport_sink = ContextVar("transport_sink", default=None)
call_context = ContextVar("call_context", default={})


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def exception_details(exc):
    """Capture SDK/body metadata rather than only its generic error string."""
    result = {"exception_type": type(exc).__name__, "type": type(exc).__name__, "message": str(exc),
              "traceback": "".join(traceback.format_exception(exc))}
    for name in ("status_code", "request_id", "code", "type", "param", "body"):
        value = getattr(exc, name, None)
        if value is not None:
            result[name] = value
    response = getattr(exc, "response", None)
    if response is not None:
        result["status_code"] = getattr(response, "status_code", None)
        result["response_headers"] = dict(getattr(response, "headers", {}))
        try:
            result["response_body"] = response.json()
        except Exception:
            try:
                result["response_body"] = response.text
            except Exception:
                result["response_body"] = "[Response body unavailable; inspect transport log]"
    causes, seen = [], {id(exc)}
    cause = exc.__cause__ or exc.__context__
    while cause is not None and id(cause) not in seen and len(causes) < 5:
        seen.add(id(cause))
        causes.append({"type": type(cause).__name__, "message": str(cause),
                       "body": getattr(cause, "body", None), "status_code": getattr(cause, "status_code", None)})
        cause = cause.__cause__ or cause.__context__
    result["causes"] = causes
    return annotated(result,'error')


def model_settings(model):
    """An allowlist avoids serializing SDK clients or API-key attributes."""
    names = ("model_name", "openai_api_base", "temperature", "top_p", "seed", "max_tokens",
             "max_completion_tokens", "model_kwargs", "extra_body", "request_timeout", "max_retries", "streaming")
    return annotated({name: getattr(model, name, None) for name in names},'configuration')


def record_start(event):
    sink = start_sink.get()
    if sink is not None:
        sink(annotated(event))


def record_call(event):
    sink = audit_sink.get()
    if sink is not None:
        clean=annotated(event)
        if isinstance(event.get('response_metadata'),dict):
            clean['response_metadata']=annotated(event['response_metadata'],'configuration')
        sink(clean)


def http_request_hook(request):
    """Runs once per wire request, including retries internal to the SDK."""
    sink = transport_sink.get()
    if sink is None:
        return
    request.extensions["threat_diagnostic_id"] = uuid.uuid4().hex
    request.extensions["threat_diagnostic_start"] = time.perf_counter()
    try:
        body = json.loads(request.content)
    except Exception:
        body = "[Non-JSON request body]"
    sink(annotated({"event": "http_request", "at": timestamp(), **call_context.get(),
                   "http_id": request.extensions["threat_diagnostic_id"],
                   "method": request.method, "url": str(request.url),
                   "headers": dict(request.headers), "body": body},'transport'))


def http_response_hook(response):
    sink = transport_sink.get()
    if sink is None:
        return
    # Evaluators use invoke(), not streaming. Preserve streaming semantics if a
    # caller enables them: do not consume an SSE stream just to log its body.
    body = "[Streaming response; body captured by model layer]"
    if "text/event-stream" not in response.headers.get("content-type", ""):
        try:
            response.read()
            try:
                body = response.json()
            except ValueError:
                body = response.text
        except Exception as exc:
            body = {"read_error": str(exc)}
    request = response.request
    started = request.extensions.get("threat_diagnostic_start")
    sink(annotated({"event": "http_response", "at": timestamp(), **call_context.get(),
                   "http_id": request.extensions.get("threat_diagnostic_id"),
                   "elapsed_seconds": time.perf_counter() - started if started is not None else None,
                   "status_code": response.status_code, "headers": dict(response.headers), "body": body},'transport'))
