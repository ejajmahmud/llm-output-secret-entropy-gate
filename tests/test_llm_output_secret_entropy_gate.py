import contextlib
import io
import json
import unittest
from llm_output_secret_entropy_gate import (
    SecretEntropyGate,
    StreamingSecretGate,
    shannon_entropy,
)
from llm_output_secret_entropy_gate.cli import main


class TestLlmOutputSecretEntropyGate(unittest.TestCase):
    def test_detects_provider_keys_and_pem_blocks(self):
        gate = SecretEntropyGate()
        aws = "AKIA" + "9876543210REALKY"
        gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAxyz\n-----END RSA PRIVATE KEY-----"
        res = gate.scan(f"aws={aws} gh={gh}\n{pem}")
        self.assertTrue(res.blocked)
        types = {f.secret_type for f in res.findings}
        self.assertEqual(types, {"aws_access_key", "github_token", "pem_private_key"})
        self.assertNotIn(aws, res.redacted_text)
        self.assertNotIn(gh, res.redacted_text)

    def test_allowlists_uuids_git_shas_and_example_keys(self):
        gate = SecretEntropyGate()
        safe = (
            "Commit 4a7d1ed414474e4033ac29ccb8653d9b7a2f1e88 "
            "UUID 550e8400-e29b-41d4-a716-446655440000 "
            "Demo AKIAIOSFODNN7EXAMPLE sk_test_51N9x8y7z6a5b4c3d2e1f"
        )
        res = gate.scan(safe)
        self.assertFalse(res.blocked)
        self.assertEqual(res.redacted_text, safe)

    def test_streaming_gate_catches_chunk_split_secret(self):
        streamer = StreamingSecretGate()
        gh_full = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
        chunks = [
            "Here is the generated output before the key: " + gh_full[:12],
            gh_full[12:26],
            gh_full[26:] + " and trailing text.",
        ]
        emitted = "".join(streamer.feed(c) for c in chunks) + streamer.flush()
        self.assertNotIn(gh_full, emitted)
        self.assertIn("[REDACTED:GITHUB_TOKEN]", emitted)
        self.assertGreaterEqual(len(streamer.findings), 1)
        self.assertGreater(shannon_entropy(gh_full), 4.2)

    def test_cli_safe_and_fail_on_hit(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([])
        self.assertEqual(rc, 0)
        self.assertFalse(json.loads(buf.getvalue())["blocked"])

        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc2 = main(["--text", "key=sk_live_" + "AbCdEfGh1234567890Xy", "--fail-on-hit"])
        self.assertEqual(rc2, 1)
        self.assertTrue(json.loads(buf2.getvalue())["blocked"])
