import json
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from state.findings import Finding
from tools.audit import audit_sink
from tools.json_output import parse_object
from tools.request_policy import limits, routing_preferences
from tools.structured_llm import invoke_validated


def finding():
    return dict(status="complete", verdict="benign", severity="low", confidence=.8,
                summary="Quoted braces {and} stay in the string", evidence_ids=["real"], recommendations=[])


class RequestPolicyTests(unittest.TestCase):
    def test_wrapped_json_is_not_retried(self):
        for wrapped in ("Here is the JSON object:\n" + json.dumps(finding()),
                        "Explanation\n```json\n" + json.dumps(finding()) + "\n```\nSummary of the assessment."):
            calls = []
            token = audit_sink.set(calls.append)
            model = SimpleNamespace(invoke=lambda m: SimpleNamespace(content=wrapped))
            try:
                result, _ = invoke_validated(Finding, {}, ["real"], llm=model, role="email")
            finally:
                audit_sink.reset(token)
            self.assertEqual(result, finding())
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0]["validation"]["parse_mode"], "extracted_object")

    def test_truncated_or_ambiguous_objects_are_not_salvaged(self):
        valid = json.dumps(finding())
        for text in ('{"wrapper": ' + valid, valid + '\n' + valid,
                     valid + '\n{"unfinished":', 'Here is:\n[' + valid + ']', '[]', '"text"'):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    parse_object(text)

    def test_extraction_does_not_bypass_citation_validation(self):
        value = finding()
        value["evidence_ids"] = ["invented"]
        model = SimpleNamespace(invoke=lambda m: SimpleNamespace(content="Result:\n" + json.dumps(value)))
        with self.assertRaisesRegex(ValueError, "Unknown evidence"):
            invoke_validated(Finding, {}, ["real"], llm=model, role="email")

    def test_default_routing_excludes_failing_endpoint(self):
        with patch.dict(os.environ, {"OPENROUTER_PROVIDERS":""}):
            route = routing_preferences("meta-llama/llama-3.3-70b-instruct")
        self.assertEqual(route["only"], ["parasail/fp8", "coreweave/fp16"])
        self.assertTrue(route["require_parameters"])
        self.assertTrue(route["allow_fallbacks"])

    def test_sambanova_cannot_be_reintroduced_by_configuration(self):
        with patch.dict(os.environ, {"OPENROUTER_PROVIDERS":"SambaNova"}):
            with self.assertRaisesRegex(ValueError, "SambaNova"):
                routing_preferences("meta-llama/llama-3.3-70b-instruct")

    def test_real_factory_sends_the_common_provider_allowlist(self):
        from llm_factory import get_llm
        with patch.dict(os.environ, {"LLM_PROVIDER":"openrouter", "OPENROUTER_API_KEY":"test", "OPENROUTER_PROVIDERS":"", "OPENROUTER_MODEL":"meta-llama/llama-3.3-70b-instruct"}), patch("llm_factory.ChatOpenAI") as client:
            get_llm()
        self.assertEqual(client.call_args.kwargs["extra_body"]["provider"]["only"], ["parasail/fp8", "coreweave/fp16"])

    def test_context_reserves_output_and_margin(self):
        with patch.dict(os.environ, {"ANALYSIS_CONTEXT_TOKENS":"4096", "ANALYSIS_OUTPUT_TOKENS":"2048", "ANALYSIS_TOKEN_MARGIN":"1024", "ANALYSIS_PROMPT_TOKENS":"16000"}):
            self.assertEqual(limits()["input_ceiling"], 1024)
            model = SimpleNamespace(invoke=lambda m: self.fail("Oversized request must not be sent"))
            with self.assertRaisesRegex(ValueError, "token budget"):
                invoke_validated(Finding, {"source":"long source " * 1000}, ["real"], llm=model, role="email")

    def test_impossible_context_configuration_is_rejected(self):
        with patch.dict(os.environ, {"ANALYSIS_CONTEXT_TOKENS":"1000", "ANALYSIS_OUTPUT_TOKENS":"2048", "ANALYSIS_TOKEN_MARGIN":"1024"}):
            with self.assertRaises(ValueError):
                limits()

    def test_budget_cannot_exceed_known_allowed_endpoint_capacity(self):
        with patch.dict(os.environ, {"LLM_PROVIDER":"openrouter", "OPENROUTER_PROVIDERS":"coreweave/fp16", "ANALYSIS_CONTEXT_TOKENS":"131072"}):
            with self.assertRaisesRegex(ValueError, "capacity"):
                limits()

    def test_wire_request_keeps_routing_schema_and_output_reservation(self):
        import httpx
        from llm_factory import get_llm
        observed = []
        def handler(request):
            observed.append(json.loads(request.content))
            return httpx.Response(200, json={"id":"test", "object":"chat.completion", "created":1, "model":"meta-llama/llama-3.3-70b-instruct",
                "choices":[{"index":0,"message":{"role":"assistant","content":json.dumps(finding())},"finish_reason":"stop"}]})
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            with patch.dict(os.environ, {"LLM_PROVIDER":"openrouter", "OPENROUTER_API_KEY":"test", "OPENROUTER_PROVIDERS":"", "OPENROUTER_MODEL":"meta-llama/llama-3.3-70b-instruct"}), patch("openai.DefaultHttpxClient", return_value=client):
                model = get_llm()
                invoke_validated(Finding, {}, ["real"], llm=model, role="email")
        body = observed[0]
        self.assertEqual(body["model"], "meta-llama/llama-3.3-70b-instruct")
        self.assertEqual(body["provider"]["only"], ["parasail/fp8", "coreweave/fp16"])
        self.assertEqual(body["max_tokens"], 2048)
        self.assertEqual(body["response_format"]["type"], "json_schema")
        self.assertTrue(body["response_format"]["json_schema"]["strict"])


if __name__ == "__main__":
    unittest.main()
