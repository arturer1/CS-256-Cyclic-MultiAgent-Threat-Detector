import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import httpx
from langchain_openai import ChatOpenAI
from state.findings import Finding
from tools.audit import (audit_sink, start_sink, transport_sink, http_request_hook,
                         http_response_hook)
from tools.reporting import ScenarioRecorder
from tools.structured_llm import invoke_validated


def finding():
    return dict(status="complete", verdict="benign", severity="low", confidence=.8,
                summary="Source assessment", evidence_ids=["x"], recommendations=[])


def response(content, finish_reason="stop"):
    return {"id":"chatcmpl-test", "object":"chat.completion", "created":1, "model":"test-model",
            "choices":[{"index":0,"message":{"role":"assistant","content":content},"finish_reason":finish_reason}],
            "usage":{"prompt_tokens":20,"completion_tokens":5,"total_tokens":25}}


class DiagnosticTests(unittest.TestCase):
    def model(self, handler, max_retries=0):
        client = httpx.Client(transport=httpx.MockTransport(handler), event_hooks={
            "request":[http_request_hook], "response":[http_response_hook]})
        model = ChatOpenAI(model="test-model", api_key="diagnostic-test-secret", base_url="https://unit.invalid/v1",
                           http_client=client, max_retries=max_retries)
        return model, client

    def test_provider_400_body_request_and_headers_survive(self):
        calls, wire, starts = [], [], []
        tokens = (audit_sink.set(calls.append), transport_sink.set(wire.append), start_sink.set(starts.append))
        def handler(request):
            return httpx.Response(400, headers={"x-request-id":"failed-123", "retry-after":"5", "set-cookie":"secret-cookie"},
                                  json={"error":{"message":"Context length exceeded", "code":400,
                                                 "metadata":{"provider_name":"TestProvider","raw":"input too long"}}})
        model, client = self.model(handler)
        try:
            with patch.dict(os.environ, {"OPENROUTER_API_KEY":"diagnostic-test-secret"}):
                with self.assertRaises(Exception):
                    invoke_validated(Finding, {}, ["x"], llm=model, role="email")
        finally:
            audit_sink.reset(tokens[0]); transport_sink.reset(tokens[1]); start_sink.reset(tokens[2]); client.close()
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["status"], "request_error")
        self.assertEqual(calls[0]["error"]["status_code"], 400)
        self.assertEqual(calls[0]["error"]["response_body"]["error"]["metadata"]["provider_name"], "TestProvider")
        self.assertEqual(wire[1]["headers"]["x-request-id"], "failed-123")
        self.assertEqual(wire[1]["headers"]["set-cookie"], "[REDACTED]")
        self.assertEqual(wire[0]["body"]["model"], "test-model")
        self.assertEqual(wire[0]["call_id"], calls[0]["call_id"])
        self.assertEqual(starts[0]["messages"], calls[0]["messages"])
        self.assertNotIn("diagnostic-test-secret", json.dumps([calls, wire, starts]))
        body = wire[0]["body"]
        self.assertEqual(body.get("max_tokens", body.get("max_completion_tokens")), 2048)
        self.assertEqual(body["response_format"]["type"], "json_schema")

    def test_truncation_and_repair_outputs_are_both_preserved(self):
        calls, wire = [], []
        tokens = (audit_sink.set(calls.append), transport_sink.set(wire.append))
        replies = iter([response('{"status":', "length"), response(json.dumps(finding()))])
        model, client = self.model(lambda req: httpx.Response(200, json=next(replies)))
        try:
            result, usage = invoke_validated(Finding, {}, ["x"], llm=model, role="email")
        finally:
            audit_sink.reset(tokens[0]); transport_sink.reset(tokens[1]); client.close()
        self.assertEqual(result["verdict"], "benign")
        self.assertEqual([c["status"] for c in calls], ["validation_error", "success"])
        self.assertTrue(calls[0]["possible_truncation"])
        self.assertEqual(calls[0]["response"], '{"status":')
        self.assertEqual(calls[1]["finish_reason"], "stop")
        self.assertTrue(calls[1]["is_repair"])
        self.assertEqual(usage["total_tokens"], 50)
        self.assertEqual(len(wire), 4)

    def test_internal_sdk_retry_has_separate_http_ids(self):
        calls, wire = [], []
        tokens = (audit_sink.set(calls.append), transport_sink.set(wire.append))
        replies = iter([httpx.Response(500, json={"error":{"message":"Temporary failure"}}),
                        httpx.Response(200, json=response(json.dumps(finding())))])
        model, client = self.model(lambda req: next(replies), max_retries=1)
        try:
            invoke_validated(Finding, {}, ["x"], llm=model, role="log")
        finally:
            audit_sink.reset(tokens[0]); transport_sink.reset(tokens[1]); client.close()
        self.assertEqual(len(calls), 1)
        self.assertEqual([e["status_code"] for e in wire if e["event"] == "http_response"], [500, 200])
        requests = [e for e in wire if e["event"] == "http_request"]
        self.assertNotEqual(requests[0]["http_id"], requests[1]["http_id"])
        self.assertEqual(requests[0]["call_id"], requests[1]["call_id"])

    def test_started_request_is_checkpointed_and_text_preserves_raw_output(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as directory:
            row = {"scenario_id":"example", "calls":[], "http_events":[], "errors":[]}
            recorder = ScenarioRecorder(directory, 0, row)
            event = {"call_id":"one", "role":"email", "attempt":1, "messages":[["human","source"]]}
            recorder.start(event)
            self.assertEqual(json.loads(Path(directory, "0000.json").read_text())["active_call"]["call_id"], "one")
            self.assertTrue(Path(directory, "0000/calls/001_email_attempt1.request.json").exists())
            recorder.complete({**event, "response":"A truncated answer: {", "status":"validation_error", "finish_reason":"length"})
            self.assertEqual(Path(directory, "0000/calls/001_email_attempt1.output.txt").read_text(), "A truncated answer: {")
            self.assertIn("A truncated answer: {", Path(directory, "0000.txt").read_text())
            self.assertNotIn("active_call", json.loads(Path(directory, "0000.json").read_text()))

    def test_legacy_text_export_does_not_modify_source_json(self):
        from export_agent_outputs import export_outputs
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as directory:
            path = Path(directory)/"0000.json"
            path.write_text(json.dumps({"scenario_id":"old", "calls":[{"role":"log","attempt":1,"response":"old output"}], "errors":[]}))
            original = path.read_bytes()
            self.assertEqual(export_outputs(directory), 1)
            self.assertEqual(path.read_bytes(), original)
            self.assertIn("old output", path.with_suffix(".txt").read_text())

    def test_local_budget_rejection_is_logged_without_calling_model(self):
        calls, starts = [], []
        model = SimpleNamespace(invoke=lambda messages: self.fail("Model must not be called"))
        tokens = (audit_sink.set(calls.append), start_sink.set(starts.append))
        try:
            with patch.dict(os.environ, {"ANALYSIS_PROMPT_TOKENS":"1"}):
                with self.assertRaisesRegex(ValueError, "token budget"):
                    invoke_validated(Finding, {}, [], llm=model, role="log")
        finally:
            audit_sink.reset(tokens[0]); start_sink.reset(tokens[1])
        self.assertEqual(calls[0]["status"], "local_rejection")
        self.assertEqual(starts[0]["call_id"], calls[0]["call_id"])


if __name__ == "__main__":
    unittest.main()
