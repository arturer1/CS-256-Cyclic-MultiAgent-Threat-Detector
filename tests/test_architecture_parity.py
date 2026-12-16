import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tools.audit import audit_sink
from tools.benchmark import run_evaluation, metric, assemble_inputs
from tools.evidence import record
from tools.evaluation import parse_detection_decision, parse_correlation_decision
from tools.workflow import build_investigation_graph


def finding(ids, verdict="benign"):
    return dict(status="complete", verdict=verdict, severity="low", confidence=.8,
                summary="Evidence assessment", evidence_ids=ids, recommendations=[])


class Model:
    def invoke(self, messages):
        context = json.loads(messages[1][1])
        ids = [r["evidence_id"] for r in context["evidence"]["records"]]
        result = finding(ids)
        if "relationships" in context:
            result.update(correlated=False, correlation_confidence=.2, relationship_ids=[], hypotheses=[])
        return SimpleNamespace(content=json.dumps(result), usage_metadata={"input_tokens": 2, "output_tokens": 1, "total_tokens": 3})


class ArchitectureParityTests(unittest.TestCase):
    def inputs(self):
        return {"email": "From: ops@example.org\nSubject: Maintenance\nApproved client 192.0.2.1.",
                "log": "local.json", "ip": "192.0.2.1"}

    def prepared(self):
        return {domain: {"structured_data": {"status": "complete"},
                         "evidence": [record(domain, domain, "192.0.2.1 maintenance")]}
                for domain in self.inputs()}

    def test_only_communication_changes_between_graphs(self):
        calls = {}
        source = self.prepared()
        before = json.dumps(source, sort_keys=True)
        for mode in (False, True):
            events = []
            token = audit_sink.set(events.append)
            try:
                with patch("tools.structured_llm.get_llm", return_value=Model()), patch("tools.analysis_engine.prepare") as prepare:
                    result = build_investigation_graph(mode).invoke({"raw_inputs": self.inputs(), "prepared_inputs": source,
                        "max_iterations": 12, "iteration_count": 0, "communication_enabled": not mode})
                    prepare.assert_not_called()
            finally:
                audit_sink.reset(token)
            calls[mode] = events
            self.assertEqual(len([e for e in events if e["role"] == "synthesis"]), 1)
            self.assertEqual(len(result.get("inquiries", [])), 6 if mode else 0)
            self.assertFalse(result["investigation_limits"])
            self.assertFalse(result["unresolved_inquiries"])
            if mode:
                self.assertTrue(any(json.loads(e["messages"][1][1]).get("peer_answers") for e in events))
        for domain in ("email", "log", "ip"):
            primary = [[e for e in calls[mode] if e["role"] == domain][0] for mode in (False, True)]
            self.assertEqual(primary[0]["messages"], primary[1]["messages"])
            self.assertEqual(len([e for e in calls[False] if e["role"] == domain]), 1)
            self.assertEqual(len([e for e in calls[True] if e["role"] == domain]), 2)
        self.assertEqual(json.dumps(source, sort_keys=True), before)
        # Same synthesis instructions; only peer-produced context can differ.
        self.assertEqual(calls[False][-1]["messages"][0], calls[True][-1]["messages"][0])

    def test_supported_detection_survives_missing_peer(self):
        state = {"email_reports": [{"finding": finding(["email"], "malicious")}],
                 "ip_reports": [{"finding": dict(finding([],"unknown"), status="unavailable")}],
                 "incident": dict(finding([],"unknown"), correlated=False, correlation_confidence=0,
                                  relationship_ids=[], hypotheses=[])}
        self.assertTrue(parse_detection_decision(state))
        with self.assertRaises(ValueError):
            parse_correlation_decision(state)

    def test_inquiry_budget_is_disclosed(self):
        with patch("tools.structured_llm.get_llm", return_value=Model()):
            result = build_investigation_graph(True).invoke({"raw_inputs":self.inputs(),
                "prepared_inputs":self.prepared(), "max_inquiries":0})
        self.assertEqual(result["incident"]["status"], "partial")
        self.assertTrue(any("inquiry budget" in item for item in result["investigation_limits"]))

    def test_suspicious_does_not_silently_become_confirmed_detection(self):
        self.assertFalse(parse_detection_decision({"email_reports": [{"finding": finding(["x"], "suspicious")}]}))
        with self.assertRaises(ValueError):
            parse_detection_decision({"ip_reports": [{"finding": finding([], "unknown")} ]})

    def test_shared_runner_saves_paired_evidence_and_audits(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as directory:
            root = Path(directory)
            dataset = root / "dataset.json"
            dataset.write_text(json.dumps([{"scenario_id":"case", "ground_truth_malicious":False,
                "ground_truth_correlated":False, "events":[{"task_type":d+"_analysis", "input_data":v,
                                                            "is_malicious":False} for d,v in self.inputs().items()]}]))
            with patch("builtins.print"), patch("tools.benchmark.validate_holdout"), patch("tools.structured_llm.get_llm", return_value=Model()), patch("tools.benchmark.prepare") as prepare:
                prepare.side_effect = lambda d,v: (self.prepared()[d]["structured_data"], self.prepared()[d]["evidence"])
                result = run_evaluation(("baseline","cyclic"), str(dataset), str(root/"out"), str(root/"snapshots.json"))
                self.assertEqual(prepare.call_count, 3)
            self.assertEqual(result["baseline"]["dataset_hash"], result["cyclic"]["dataset_hash"])
            self.assertEqual(result["baseline"]["tool_signature"], result["cyclic"]["tool_signature"])
            self.assertEqual(result["baseline"]["detection"]["accuracy"], 100)
            run = root/"out"/result["baseline"]["run_id"]
            self.assertTrue((run/"paired_summary.json").exists())
            self.assertEqual(len(json.loads((run/"baseline"/"0000.json").read_text())["calls"]), 4)

    def test_no_duplicate_domain_overwrite(self):
        with self.assertRaises(ValueError):
            assemble_inputs({"events":[{"task_type":"log_analysis","input_data":"a.log"},
                                       {"task_type":"log_analysis","input_data":"b.log"}]})

    def test_abstentions_have_their_own_denominator(self):
        result = metric([{"prediction":True,"truth":True}, {"prediction":None,"truth":False}], "prediction", "truth")
        self.assertEqual(result["scored"], 1)
        self.assertEqual(result["unscorable"], 1)
        self.assertEqual(result["attempted"], 2)

    def test_email_workflow_receives_headers_and_full_urls(self):
        from tools.email_parsers import execute_email_preprocessing
        text = "From: ops@company.org\nReply-To: other@example.org\nSubject: URGENT\n\nVerify https://example.org/login?account=1."
        with patch("tools.email_parsers.analyze_domain", return_value={}), patch("tools.email_parsers.analyze_sentiment", return_value={}):
            result = execute_email_preprocessing(text)
        self.assertEqual(result["sender_domain"], "company.org")
        self.assertTrue(result["symbolic_signals"]["sender_reply_to_mismatch"])
        from tools.email_parsers import extract_urls
        self.assertEqual(extract_urls(text), ["https://example.org/login?account=1"])

    def test_real_ids_alerts_remain_distinct_from_local_rules(self):
        from tools.log_processors import normalize_rows
        events = normalize_rows([{"timestamp":"2026-11-01T00:00:00Z", "src_ip":"192.0.2.1",
                                  "dest_ip":"192.0.2.2", "alert":{"signature":"Example IDS alert", "severity":2}}], "eve")
        self.assertEqual(events[0]["source_ip"], "192.0.2.1")
        self.assertEqual(events[0]["ids_alert"]["severity"], 2)
        self.assertIn("upstream_ids_alert", events[0]["alerts"])

    def test_elk_rejects_incomplete_query_batches(self):
        from tools.log_sources import elasticsearch_events
        from unittest.mock import Mock
        import os
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as directory:
            query = Path(directory)/"query.json"
            query.write_text('{}')
            response = Mock()
            response.json.return_value = {"hits":{"total":{"value":2},"hits":[{"_source":{"message":"event"}}]}}
            with patch.dict(os.environ, {"ELASTICSEARCH_URL":"http://example.invalid", "ELASTICSEARCH_INDEX":"events"}), patch("tools.log_sources.requests.post", return_value=response):
                with self.assertRaisesRegex(ValueError, "Incomplete Elasticsearch"):
                    elasticsearch_events(str(query))

    def test_paper_model_profile_uses_shared_factory(self):
        import os
        from llm_factory import get_llm
        with patch.dict(os.environ, {"LLM_PROVIDER":"groq", "GROQ_API_KEY":"test-key", "GROQ_MODEL":"llama-3.3-70b-versatile"}), patch("llm_factory.ChatOpenAI") as client:
            get_llm()
        self.assertEqual(client.call_args.kwargs["base_url"], "https://api.groq.com/openai/v1")
        self.assertEqual(client.call_args.kwargs["model"], "llama-3.3-70b-versatile")


if __name__ == "__main__":
    unittest.main()
