"""Regression coverage for punctuation at entity/correlation boundaries."""
import unittest

from tools.evidence import entities, record, relationships


class EntityCorrelationTests(unittest.TestCase):
    def test_ipv4_with_prose_punctuation(self):
        for suffix in ("", ".", ". Navigate", ",", ";", ":22", ")", "]", "!", "?", "..."):
            with self.subTest(suffix=suffix):
                self.assertEqual(entities("Observed 192.168.14.10" + suffix), ["192.168.14.10"])

    def test_invalid_or_embedded_addresses_do_not_match(self):
        for text in ("999.168.14.10", "192.168.14.999", "192.168.14.10.5",
                     "192.168.14.10.example.net", "x192.168.14.10", "192.168.14.10x"):
            with self.subTest(text=text):
                self.assertEqual(entities(text), [])

    def test_email_sentence_matches_log_without_prefix_matches(self):
        # The same sentence boundary used in the correlated evaluation tasks.
        email = record("email", "mail", "An unauthorized access was detected from 192.168.14.10. "
                       "Navigate to https://malicious-c2-node0.net/reset to verify your corporate identity.")
        log = record("log", "auth", "Failed password for invalid user admin from 192.168.14.10 port 48212 ssh2",
                     "2026-09-25T11:20:00Z")
        other = record("log", "other", "Failed password from 192.168.14.100 port 22 ssh2")
        links = relationships([email, log, other])
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["entities"], ["192.168.14.10"])
        self.assertEqual(set(links[0]["evidence_ids"]), {email["evidence_id"], log["evidence_id"]})
        self.assertEqual(links[0]["temporal_support"], "unknown")


if __name__ == "__main__":
    unittest.main()
