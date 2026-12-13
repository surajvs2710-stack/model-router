import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import router as R


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.endswith("/models"):
            self._json(200, {"data": [{"id": "coder-free"}, {"id": "math-free"}, {"id": "paid-model"}]})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        payload = json.loads(self.rfile.read(length) or b"{}")
        model = payload.get("model")
        if model == "coder-free" and "FAIL-FIRST" in json.dumps(payload):
            self._json(500, {"error": "boom"})
        elif model in {"coder-free", "math-free"}:
            self._json(200, {"choices": [{"message": {"content": "OK answer"}, "finish_reason": "stop"}]})
        else:
            self._json(404, {"error": "model not found"})


class RouterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}/v1"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def make_router(self, tmp):
        provider = R.Provider("mock", self.base, key_env="MOCK_KEY", free=True)
        broker = R.CredentialBroker([])
        broker._values["MOCK_KEY"] = "secret-value-not-stored"
        store = R.Store(Path(tmp) / "router.db")
        return R.Router(store, [provider], broker, timeout=3), provider

    def test_catalog_chat_route_and_no_secret_in_db(self):
        with TemporaryDirectory() as tmp:
            router, provider = self.make_router(tmp)
            catalog = router.probe_catalog(provider)
            self.assertEqual(catalog["model_count"], 3)
            self.assertEqual(router.probe_chat(provider, "coder-free")["status"], "HEALTHY")
            self.assertEqual(router.probe_chat(provider, "math-free")["status"], "HEALTHY")
            R.seed_priors(router.store)
            _, candidates = router.rank("debug this python code", domain="code", allow_priors=True)
            self.assertEqual(candidates[0].model, "coder-free")
            db_bytes = (Path(tmp) / "router.db").read_bytes()
            self.assertNotIn(b"secret-value-not-stored", db_bytes)

    def test_paid_blocked_by_default(self):
        with TemporaryDirectory() as tmp:
            router, provider = self.make_router(tmp)
            paid_provider = R.Provider("paid", "https://example.com/v1", key_env="MOCK_KEY", free=False)
            result = router.probe_chat(paid_provider, "paid-model")
            self.assertEqual(result["status"], "POLICY_BLOCKED")

    def test_fallback_and_pinned_no_substitution(self):
        with TemporaryDirectory() as tmp:
            router, provider = self.make_router(tmp)
            router.probe_catalog(provider)
            router.probe_chat(provider, "coder-free")
            router.probe_chat(provider, "math-free")
            R.seed_priors(router.store)
            result = router.run_task("FAIL-FIRST debug python code", domain="code",
                                     fallback=True, max_attempts=3, allow_priors=True)
            self.assertTrue(result["ok"], result)
            self.assertEqual(len(result["attempts"]), 2)
            pinned = router.run_task("FAIL-FIRST debug python code", domain="code",
                                     fallback=True, allow_priors=True,
                                     pinned_provider="mock", pinned_model="coder-free")
            self.assertFalse(pinned["ok"])
            self.assertEqual(len(pinned["attempts"]), 1)

    def test_graph_cycle_rejected(self):
        nodes = [
            {"id": "a", "tier": "T3", "objective": "a", "depends_on": ["b"]},
            {"id": "b", "tier": "T3", "objective": "b", "depends_on": ["a"]},
        ]
        with self.assertRaises(R.PolicyError):
            R.validate_graph(nodes)

    def test_benchmark_import_requires_provenance(self):
        with TemporaryDirectory() as tmp:
            router, _ = self.make_router(tmp)
            path = Path(tmp) / "bench.jsonl"
            path.write_text(json.dumps({
                "source": {"name": "llmrouterbench", "retrieved_at": "2026-12-10T00:00:00Z", "row_id": "r1"},
                "model": {"source_model_id": "coder-free"},
                "benchmark": {"source_domain": "code", "scale_max": 100},
                "result": {"score": 91, "sample_n": 100},
            }) + "\n" + json.dumps({"bad": True}) + "\n")
            result = R.import_benchmarks(router.store, path)
            self.assertEqual(result, {"imported": 1, "rejected": 1})


if __name__ == "__main__":
    unittest.main()
