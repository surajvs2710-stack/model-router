#!/usr/bin/env python3
"""Benchmark-aware model router control plane.

Safety defaults: discovery is automatic; spending is not. Catalog probing does
not imply chat validation. Paid/unknown-price chat calls are blocked unless the
operator explicitly enables them with a positive cost cap. Credentials are read
just-in-time from named environment variables and are never persisted; state
stores only an HMAC fingerprint.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parent
DEFAULT_STATE = ROOT / "state" / "router.db"
DOMAINS = ("code", "math", "research", "tool_use", "writing", "general")
DOMAIN_KEYWORDS = {
    "code": ("code", "python", "javascript", "typescript", "bug", "debug", "function", "api", "sql", "compile", "refactor", "repository"),
    "math": ("math", "calculate", "equation", "proof", "probability", "algebra", "geometry", "integral", "derivative", "optimise", "optimize"),
    "research": ("research", "compare", "evidence", "source", "literature", "investigate", "analyse", "analyze", "survey"),
    "tool_use": ("tool", "browser", "file", "execute", "run command", "search the web", "database", "calendar", "email"),
    "writing": ("write", "draft", "essay", "story", "poem", "rewrite", "summarise", "summarize", "email"),
}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


@dataclass(frozen=True)
class Provider:
    name: str
    base_url: str
    key_env: str | None = None
    default_model: str | None = None
    api_mode: str = "openai"
    free: bool = False
    privacy_tier: str = "standard"
    fallback_base_urls: tuple[str, ...] = ()

    @property
    def origin(self) -> str:
        u = urllib.parse.urlsplit(self.base_url)
        return f"{u.scheme}://{u.netloc}"

    @property
    def is_local(self) -> bool:
        host = (urllib.parse.urlsplit(self.base_url).hostname or "").lower()
        return host in {"localhost", "127.0.0.1", "::1"}


@dataclass
class Candidate:
    provider: str
    model: str
    status: str
    benchmark_score: float | None
    benchmark_source: str | None
    cost_per_1k_usd: float | None
    latency_ms: float | None
    reliability: float
    rank_score: float
    free: bool
    fingerprint: str | None = None
    reasons: list[str] = field(default_factory=list)


class PolicyError(RuntimeError):
    pass


def validate_base_url(url: str, *, allow_local_http: bool = True) -> str:
    u = urllib.parse.urlsplit(url.strip())
    if u.username or u.password or u.query or u.fragment:
        raise PolicyError("base_url must not contain credentials, query, or fragment")
    host = (u.hostname or "").lower()
    if not host:
        raise PolicyError("base_url has no host")
    local = host in {"localhost", "127.0.0.1", "::1"}
    if u.scheme != "https" and not (allow_local_http and local and u.scheme == "http"):
        raise PolicyError("base_url must be HTTPS (HTTP only for localhost)")
    if not local and (host.endswith(".local") or host.startswith("169.254.") or host.startswith("10.") or host.startswith("192.168.") or re.match(r"172\.(1[6-9]|2\d|3[01])\.", host)):
        raise PolicyError("private-network provider URL blocked")
    return url.rstrip("/")


def parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for raw in path.read_text(errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        values[key] = value
    return values


class CredentialBroker:
    """Reads named env vars from process env plus explicit env files.

    Values stay in memory only. Callers receive a value only at dispatch time.
    """

    def __init__(self, env_files: Iterable[Path] = ()): 
        self._values: dict[str, str] = {}
        for path in env_files:
            self._values.update(parse_env_file(Path(path).expanduser()))
        self._values.update(os.environ)

    def get(self, key_env: str | None) -> str | None:
        if not key_env:
            return None
        value = self._values.get(key_env)
        return value if value else None


def load_yaml_providers(config_path: Path) -> list[Provider]:
    if not config_path.exists():
        return []
    try:
        import yaml  # type: ignore
    except Exception as exc:
        raise PolicyError("PyYAML is required to read YAML provider config") from exc
    data = yaml.safe_load(config_path.read_text()) or {}
    providers: list[Provider] = []
    raw = data.get("providers") or {}
    items = raw.items() if isinstance(raw, dict) else [(x.get("name"), x) for x in raw if isinstance(x, dict)]
    for name, cfg in items:
        if not name or not isinstance(cfg, dict) or not cfg.get("base_url"):
            continue
        try:
            base = validate_base_url(str(cfg["base_url"]))
        except PolicyError:
            continue
        fallbacks = []
        for fb in cfg.get("fallback_base_urls") or []:
            try:
                fb_url = validate_base_url(str(fb))
            except PolicyError:
                continue
            # A credential is bound to one origin. Same-origin path fallbacks only.
            if urllib.parse.urlsplit(fb_url).netloc == urllib.parse.urlsplit(base).netloc:
                fallbacks.append(fb_url)
        providers.append(Provider(
            name=str(cfg.get("name") or name),
            base_url=base,
            key_env=str(cfg["key_env"]) if cfg.get("key_env") else None,
            default_model=str(cfg["default_model"]) if cfg.get("default_model") else None,
            api_mode=str(cfg.get("api_mode") or "openai"),
            free=bool(cfg.get("free", False)),
            privacy_tier=str(cfg.get("privacy_tier") or "standard"),
            fallback_base_urls=tuple(fallbacks),
        ))
    return providers


def load_registry(path: Path | None) -> list[Provider]:
    if not path or not path.exists():
        return []
    data = json.loads(path.read_text())
    out = []
    for cfg in data.get("providers", []):
        base = validate_base_url(str(cfg["base_url"]))
        out.append(Provider(
            name=str(cfg["name"]), base_url=base,
            key_env=cfg.get("key_env"), default_model=cfg.get("default_model"),
            api_mode=str(cfg.get("api_mode") or "openai"), free=bool(cfg.get("free", False)),
            privacy_tier=str(cfg.get("privacy_tier") or "standard"),
        ))
    return out


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


class HttpClient:
    def __init__(self, timeout: float = 15.0):
        self.timeout = timeout
        self.opener = urllib.request.build_opener(NoRedirect())

    def request_json(self, method: str, url: str, *, api_key: str | None, payload: dict | None = None) -> tuple[int, dict, float, dict]:
        body = canonical_json(payload).encode() if payload is not None else None
        headers = {"Accept": "application/json", "User-Agent": "model-router/1.0"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        started = time.monotonic()
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read(2_000_000)
                status = int(resp.status)
                response_headers = {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as exc:
            raw = exc.read(200_000)
            status = int(exc.code)
            response_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        latency = (time.monotonic() - started) * 1000
        try:
            parsed = json.loads(raw.decode(errors="replace")) if raw else {}
            if not isinstance(parsed, dict):
                parsed = {"data": parsed}
        except Exception:
            parsed = {"_raw_non_json": True}
        return status, parsed, latency, response_headers


def endpoint(base_url: str, suffix: str) -> str:
    base = base_url.rstrip("/")
    if base.endswith("/v1") or "/v1/" in base:
        return f"{base}/{suffix.lstrip('/')}"
    return f"{base}/v1/{suffix.lstrip('/')}"


def classify_failure(status: int | None, payload: dict | None = None, exc: Exception | None = None) -> str:
    if exc is not None:
        name = type(exc).__name__.lower()
        if "timeout" in name or "timed out" in str(exc).lower():
            return "TIMEOUT_TOTAL"
        return "NETWORK_ERROR"
    if status == 401:
        return "AUTH_FAILED"
    if status == 403:
        return "FORBIDDEN"
    if status == 404:
        return "MODEL_NOT_FOUND"
    if status == 402:
        return "QUOTA_EXHAUSTED"
    if status == 429:
        return "RATE_LIMITED"
    if status and status >= 500:
        return "UPSTREAM_5XX"
    if status and status >= 400:
        text = canonical_json(payload or {}).lower()
        if "context" in text and ("length" in text or "limit" in text):
            return "CONTEXT_LIMIT"
        if "unsupported" in text or "unknown parameter" in text:
            return "UNSUPPORTED_PARAMETER"
        return "INVALID_RESPONSE"
    return "INCONCLUSIVE"


def is_gate_text(text: str) -> bool:
    low = text.lower()
    markers = (
        "prevent abuse of free resources",
        "can only try",
        "free quota after recharging",
        "insufficient_user_quota",
        "insufficient quota",
        "please recharge",
        "topup",
        "top-up",
    )
    return any(marker in low for marker in markers)


def is_free_model(provider: Provider, model: str) -> bool:
    m = model.lower()
    return provider.free or provider.is_local or ":free" in m or m.endswith("/free") or "-free" in m or "free/" in m


class Store:
    def __init__(self, path: Path):
        self.path = path.expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except Exception:
            pass
        self.lock = threading.RLock()
        self._defer_commit = 0
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA secure_delete=ON")
        self._migrate()
        try:
            os.chmod(self.path, 0o600)
        except Exception:
            pass
        self._pepper = self._load_pepper()

    @contextmanager
    def transaction(self):
        with self.lock:
            self._defer_commit += 1
            try:
                yield
            finally:
                self._defer_commit -= 1
                if self._defer_commit == 0:
                    self.commit()

    def commit(self):
        if self._defer_commit == 0:
            self.db.commit()

    def _load_pepper(self) -> bytes:
        pepper_path = self.path.parent / ".fingerprint-pepper"
        if pepper_path.exists():
            return pepper_path.read_bytes().strip()
        pepper = secrets.token_bytes(32)
        pepper_path.write_bytes(pepper)
        os.chmod(pepper_path, 0o600)
        return pepper

    def fingerprint(self, provider: str, secret: str | None) -> str | None:
        if not secret:
            return None
        return hmac.new(self._pepper, f"{provider}\0{secret}".encode(), hashlib.sha256).hexdigest()[:20]

    def _migrate(self) -> None:
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS deployments(
          provider TEXT NOT NULL, model TEXT NOT NULL, fingerprint TEXT,
          status TEXT NOT NULL, failure_class TEXT, latency_ms REAL,
          cost_per_1k_usd REAL, free INTEGER NOT NULL DEFAULT 0,
          observed_at TEXT NOT NULL, expires_at TEXT,
          successes INTEGER NOT NULL DEFAULT 0, failures INTEGER NOT NULL DEFAULT 0,
          PRIMARY KEY(provider, model, fingerprint));
        CREATE TABLE IF NOT EXISTS probes(
          id TEXT PRIMARY KEY, provider TEXT, model TEXT, fingerprint TEXT,
          probe_type TEXT, status TEXT, failure_class TEXT, http_status INTEGER,
          latency_ms REAL, observed_at TEXT);
        CREATE TABLE IF NOT EXISTS benchmarks(
          source TEXT NOT NULL, source_version TEXT, retrieved_at TEXT NOT NULL,
          model TEXT NOT NULL, domain TEXT NOT NULL, score REAL NOT NULL,
          sample_n INTEGER, cost_per_1k_usd REAL, row_id TEXT,
          PRIMARY KEY(source, model, domain, row_id));
        CREATE TABLE IF NOT EXISTS decisions(
          id TEXT PRIMARY KEY, created_at TEXT, domain TEXT, policy_json TEXT,
          candidates_json TEXT, chosen_provider TEXT, chosen_model TEXT);
        CREATE TABLE IF NOT EXISTS attempts(
          id TEXT PRIMARY KEY, decision_id TEXT, attempt_no INTEGER,
          attempt_type TEXT, provider TEXT, model TEXT, outcome TEXT,
          failure_class TEXT, latency_ms REAL, created_at TEXT);
        CREATE TABLE IF NOT EXISTS audit_events(
          seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE,
          created_at TEXT, event_type TEXT, payload_json TEXT,
          prev_hash TEXT, event_hash TEXT);
        """)
        self.commit()

    def audit(self, event_type: str, payload: dict) -> None:
        with self.lock:
            return self._audit_locked(event_type, payload)

    def _audit_locked(self, event_type: str, payload: dict) -> None:
        prev = self.db.execute("SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = prev[0] if prev else "GENESIS"
        event = {"event_id": str(uuid.uuid4()), "created_at": utcnow(), "event_type": event_type, "payload": payload}
        event_hash = sha256_text(prev_hash + canonical_json(event))
        self.db.execute(
            "INSERT INTO audit_events(event_id,created_at,event_type,payload_json,prev_hash,event_hash) VALUES(?,?,?,?,?,?)",
            (event["event_id"], event["created_at"], event_type, canonical_json(payload), prev_hash, event_hash),
        )
        self.commit()

    def record_probe(self, provider: Provider, model: str, fingerprint: str | None, probe_type: str,
                     status: str, failure: str | None, http_status: int | None, latency: float | None) -> None:
        with self.lock:
            return self._record_probe_locked(provider, model, fingerprint, probe_type, status, failure, http_status, latency)

    def _record_probe_locked(self, provider: Provider, model: str, fingerprint: str | None, probe_type: str,
                     status: str, failure: str | None, http_status: int | None, latency: float | None) -> None:
        now = utcnow()
        self.db.execute(
            "INSERT INTO probes VALUES(?,?,?,?,?,?,?,?,?,?)",
            (str(uuid.uuid4()), provider.name, model, fingerprint, probe_type, status, failure, http_status, latency, now),
        )
        success = 1 if status == "HEALTHY" else 0
        failure_inc = 1 if status in {"DEGRADED", "QUARANTINED", "RATE_LIMITED"} else 0
        if probe_type == "catalog":
            existing = self.db.execute(
                "SELECT status FROM deployments WHERE provider=? AND model=? AND fingerprint IS ?",
                (provider.name, model, fingerprint)).fetchone()
            if existing and existing[0] in {"HEALTHY", "QUARANTINED", "RATE_LIMITED"}:
                status = existing[0]
        self.db.execute("""
          INSERT INTO deployments(provider,model,fingerprint,status,failure_class,latency_ms,cost_per_1k_usd,free,observed_at,expires_at,successes,failures)
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
          ON CONFLICT(provider,model,fingerprint) DO UPDATE SET
            status=excluded.status, failure_class=excluded.failure_class,
            latency_ms=excluded.latency_ms, free=excluded.free,
            observed_at=excluded.observed_at,
            successes=deployments.successes+excluded.successes,
            failures=deployments.failures+excluded.failures
        """, (provider.name, model, fingerprint, status, failure, latency, None,
              1 if is_free_model(provider, model) else 0, now, None, success, failure_inc))
        self.commit()

    def deployments(self) -> list[sqlite3.Row]:
        return list(self.db.execute("SELECT * FROM deployments ORDER BY provider, model"))

    def benchmark(self, model: str, domain: str) -> sqlite3.Row | None:
        # Exact model first, then exact suffix after provider namespace. No fuzzy joins.
        row = self.db.execute(
            "SELECT * FROM benchmarks WHERE lower(model)=lower(?) AND domain=? ORDER BY retrieved_at DESC LIMIT 1",
            (model, domain),
        ).fetchone()
        if row:
            return row
        suffix = model.split("/")[-1]
        return self.db.execute(
            "SELECT * FROM benchmarks WHERE lower(model)=lower(?) AND domain=? ORDER BY retrieved_at DESC LIMIT 1",
            (suffix, domain),
        ).fetchone()


def classify_domain(text: str) -> dict[str, float]:
    low = text.lower()
    scores = {d: 0.05 for d in DOMAINS}
    scores["general"] = 0.20
    for domain, words in DOMAIN_KEYWORDS.items():
        scores[domain] += sum(1.0 for w in words if w in low)
    total = sum(scores.values())
    return {k: v / total for k, v in scores.items()}


def prior_score(model: str, domain: str) -> float:
    """Local heuristic prior only. Never presented as a benchmark."""
    m = model.lower()
    score = 0.50
    if any(x in m for x in ("opus", "gpt-5", "fable", "ultra", "max")):
        score += 0.18
    if any(x in m for x in ("sonnet", "pro", "large", "70b", "72b", "235b", "405b")):
        score += 0.10
    if any(x in m for x in ("mini", "flash", "small", "8b", "7b", "3b")):
        score -= 0.06
    if domain == "code" and any(x in m for x in ("coder", "coding", "code", "devstral", "deepseek")):
        score += 0.12
    if domain == "math" and any(x in m for x in ("math", "qwen", "deepseek", "reason")):
        score += 0.08
    if domain == "tool_use" and any(x in m for x in ("gpt", "claude", "qwen", "deepseek")):
        score += 0.06
    return max(0.05, min(0.95, score))


class Router:
    def __init__(self, store: Store, providers: list[Provider], broker: CredentialBroker, timeout: float = 15.0):
        self.store = store
        self.providers = {p.name: p for p in providers}
        self.broker = broker
        self.http = HttpClient(timeout=timeout)

    def provider_key(self, provider: Provider) -> tuple[str | None, str | None]:
        secret = self.broker.get(provider.key_env)
        return secret, self.store.fingerprint(provider.name, secret)

    def probe_catalog(self, provider: Provider) -> dict:
        secret, fp = self.provider_key(provider)
        errors = []
        for base in (provider.base_url, *provider.fallback_base_urls):
            try:
                status, payload, latency, _ = self.http.request_json(
                    "GET", endpoint(base, "models"), api_key=secret)
            except Exception as exc:
                errors.append({"base_origin": provider.origin, "failure_class": classify_failure(None, exc=exc)})
                continue
            raw_models = payload.get("data") or payload.get("models") or []
            if isinstance(raw_models, dict):
                raw_models = raw_models.get("data") or raw_models.get("models") or list(raw_models.values())
            if status == 200 and isinstance(raw_models, list):
                self.store._defer_commit += 1
                models = []
                seen = set()
                for item in raw_models:
                    model = (item.get("id") or item.get("name") or item.get("model")) if isinstance(item, dict) else item if isinstance(item, str) else None
                    if model and model not in seen:
                        seen.add(model)
                        models.append(str(model))
                        self.store.record_probe(provider, str(model), fp, "catalog", "CATALOG_ONLY", None, status, latency)
                self.store._defer_commit -= 1
                self.store.commit()
                if not models:
                    errors.append({"http_status": status, "failure_class": "EMPTY_CATALOG"})
                    continue
                result = {"provider": provider.name, "status": "CATALOG_ONLY", "models": models,
                          "model_count": len(models), "latency_ms": round(latency, 1), "fingerprint": fp}
                self.store.audit("catalog_probe", {k: result[k] for k in ("provider", "status", "model_count", "fingerprint")})
                return result
            failure = classify_failure(status, payload)
            errors.append({"http_status": status, "failure_class": failure})
            if status in {401, 403, 429}:
                break
        result = {"provider": provider.name, "status": "QUARANTINED", "models": [], "model_count": 0,
                  "errors": errors, "fingerprint": fp}
        self.store.audit("catalog_probe", {"provider": provider.name, "status": "QUARANTINED",
                                           "errors": errors, "fingerprint": fp})
        return result

    def probe_chat(self, provider: Provider, model: str, *, max_tokens: int = 512,
                   allow_paid: bool = False, max_cost_usd: float = 0.0) -> dict:
        free = is_free_model(provider, model)
        if not free and not (allow_paid and max_cost_usd > 0):
            return {"provider": provider.name, "model": model, "status": "POLICY_BLOCKED",
                    "failure_class": "PAID_BLOCKED", "free": False}
        secret, fp = self.provider_key(provider)
        nonce = secrets.token_hex(4)
        payload = {
            "model": model,
            "messages": [{"role": "user", "content": f"Reply with exactly: OK-{nonce}"}],
            "temperature": 0,
            "max_tokens": max_tokens,
        }
        try:
            status, data, latency, headers = self.http.request_json(
                "POST", endpoint(provider.base_url, "chat/completions"), api_key=secret, payload=payload)
        except Exception as exc:
            failure = classify_failure(None, exc=exc)
            self.store.record_probe(provider, model, fp, "chat", "DEGRADED", failure, None, None)
            return {"provider": provider.name, "model": model, "status": "DEGRADED",
                    "failure_class": failure, "free": free, "fingerprint": fp}
        content = ""
        reasoning = ""
        finish = None
        try:
            choice = (data.get("choices") or [{}])[0]
            message = choice.get("message") or {}
            content = str(message.get("content") or "")
            reasoning = str(message.get("reasoning_content") or "")
            finish = choice.get("finish_reason")
        except Exception:
            pass
        if status == 200 and is_gate_text(content + " " + reasoning):
            state, failure = "QUARANTINED", "QUOTA_EXHAUSTED"
        elif status == 200 and (content.strip() or reasoning.strip()):
            state, failure = "HEALTHY", None
        elif status == 200 and finish == "length":
            state, failure = "DEGRADED", "INCONCLUSIVE"
        elif status == 429:
            state, failure = "RATE_LIMITED", "RATE_LIMITED"
        elif status in {401, 403, 404, 402}:
            state, failure = "QUARANTINED", classify_failure(status, data)
        else:
            state, failure = "DEGRADED", classify_failure(status, data)
        self.store.record_probe(provider, model, fp, "chat", state, failure, status, latency)
        result = {"provider": provider.name, "model": model, "status": state,
                  "failure_class": failure, "http_status": status,
                  "latency_ms": round(latency, 1), "free": free, "fingerprint": fp}
        if headers.get("retry-after"):
            result["retry_after"] = headers["retry-after"]
        self.store.audit("chat_probe", {k: result.get(k) for k in
                                        ("provider", "model", "status", "failure_class", "http_status", "fingerprint")})
        return result

    def rank(self, task: str, *, domain: str | None = None, allow_paid: bool = False,
             max_cost_usd: float = 0.0, allow_priors: bool = False,
             require_healthy: bool = True, limit: int = 10) -> tuple[dict[str, float], list[Candidate]]:
        probabilities = classify_domain(task)
        if domain:
            probabilities = {d: (1.0 if d == domain else 0.0) for d in DOMAINS}
        candidates: list[Candidate] = []
        for row in self.store.deployments():
            provider = self.providers.get(row["provider"])
            if not provider:
                continue
            if require_healthy and row["status"] != "HEALTHY":
                continue
            free = bool(row["free"]) or is_free_model(provider, row["model"])
            if not free and not (allow_paid and max_cost_usd > 0):
                continue
            weighted = 0.0
            weight_used = 0.0
            sources = []
            cost = row["cost_per_1k_usd"]
            for dom, prob in probabilities.items():
                if prob <= 0:
                    continue
                bench = self.store.benchmark(row["model"], dom)
                if bench:
                    weighted += prob * float(bench["score"])
                    weight_used += prob
                    sources.append(str(bench["source"]))
                    if cost is None and bench["cost_per_1k_usd"] is not None:
                        cost = float(bench["cost_per_1k_usd"])
                elif allow_priors:
                    weighted += prob * prior_score(row["model"], dom)
                    weight_used += prob
                    sources.append("local-heuristic-prior")
            if weight_used == 0:
                continue
            quality = weighted / weight_used
            successes, failures = int(row["successes"]), int(row["failures"])
            reliability = (successes + 1) / (successes + failures + 2)
            latency = float(row["latency_ms"]) if row["latency_ms"] is not None else None
            cost_penalty = 0.0 if free else min(0.35, float(cost or 0) * 20)
            latency_penalty = min(0.20, (latency or 5000) / 50000)
            rank_score = (0.80 * math.log(max(quality, 0.01))
                          + 0.60 * math.log(max(reliability, 0.01))
                          - 0.35 * cost_penalty - 0.25 * latency_penalty)
            candidates.append(Candidate(
                provider=row["provider"], model=row["model"], status=row["status"],
                benchmark_score=round(quality, 4),
                benchmark_source=",".join(sorted(set(sources))) or None,
                cost_per_1k_usd=cost, latency_ms=latency,
                reliability=round(reliability, 4), rank_score=round(rank_score, 6),
                free=free, fingerprint=row["fingerprint"],
                reasons=[f"quality={quality:.3f}", f"reliability={reliability:.3f}",
                         f"latency_ms={latency}", f"free={free}"],
            ))
        candidates.sort(key=lambda c: (-c.rank_score, c.cost_per_1k_usd or 0,
                                       c.latency_ms or 10**9, c.provider, c.model))
        return probabilities, candidates[:limit]

    def chat_once(self, candidate: Candidate, messages: list[dict], *, max_tokens: int = 1024) -> dict:
        provider = self.providers[candidate.provider]
        secret, _ = self.provider_key(provider)
        payload = {"model": candidate.model, "messages": messages,
                   "temperature": 0.2, "max_tokens": max_tokens}
        try:
            status, data, latency, headers = self.http.request_json(
                "POST", endpoint(provider.base_url, "chat/completions"), api_key=secret, payload=payload)
        except Exception as exc:
            return {"ok": False, "provider": candidate.provider, "model": candidate.model,
                    "failure_class": classify_failure(None, exc=exc), "latency_ms": None}
        content = ""
        try:
            message = (data.get("choices") or [{}])[0].get("message") or {}
            content = str(message.get("content") or message.get("reasoning_content") or "")
        except Exception:
            pass
        if status == 200 and is_gate_text(content):
            return {"ok": False, "provider": candidate.provider, "model": candidate.model,
                    "failure_class": "QUOTA_EXHAUSTED", "http_status": status,
                    "latency_ms": round(latency, 1)}
        if status == 200 and content.strip():
            return {"ok": True, "provider": candidate.provider, "model": candidate.model,
                    "content": content, "latency_ms": round(latency, 1), "http_status": status}
        return {"ok": False, "provider": candidate.provider, "model": candidate.model,
                "failure_class": classify_failure(status, data), "http_status": status,
                "latency_ms": round(latency, 1),
                "retry_after": headers.get("retry-after")}

    def run_task(self, task: str, *, domain: str | None = None, fallback: bool = False,
                 max_attempts: int = 3, allow_paid: bool = False, max_cost_usd: float = 0.0,
                 allow_priors: bool = False, pinned_provider: str | None = None,
                 pinned_model: str | None = None, min_chars: int = 1,
                 required_regex: str | None = None, require_json: bool = False) -> dict:
        probabilities, candidates = self.rank(
            task, domain=domain, allow_paid=allow_paid, max_cost_usd=max_cost_usd,
            allow_priors=allow_priors, require_healthy=True, limit=max(10, max_attempts))
        if pinned_provider or pinned_model:
            candidates = [c for c in candidates
                          if (not pinned_provider or c.provider == pinned_provider)
                          and (not pinned_model or c.model == pinned_model)]
            fallback = False
            max_attempts = 1
        decision_id = str(uuid.uuid4())
        with self.store.lock:
            self.store.db.execute(
            "INSERT INTO decisions VALUES(?,?,?,?,?,?,?)",
            (decision_id, utcnow(), domain or max(probabilities, key=probabilities.get),
             canonical_json({"fallback": fallback, "max_attempts": max_attempts,
                             "allow_paid": allow_paid, "max_cost_usd": max_cost_usd,
                             "allow_priors": allow_priors}),
             canonical_json([asdict(c) for c in candidates]),
             candidates[0].provider if candidates else None,
             candidates[0].model if candidates else None))
            self.store.commit()
        if not candidates:
            return {"ok": False, "decision_id": decision_id, "domain_probabilities": probabilities,
                    "attempts": [], "failure_class": "NO_ELIGIBLE_MODEL"}
        attempts = []
        allowed = candidates if fallback else candidates[:1]
        for idx, candidate in enumerate(allowed[:max_attempts], 1):
            result = self.chat_once(candidate, [{"role": "user", "content": task}])
            attempt_type = "primary" if idx == 1 else "failover"
            if result.get("ok"):
                content = result["content"]
                quality_ok = len(content.strip()) >= min_chars
                if required_regex and not re.search(required_regex, content, re.S):
                    quality_ok = False
                if require_json:
                    try:
                        json.loads(content)
                    except Exception:
                        quality_ok = False
                if not quality_ok:
                    result = {**result, "ok": False, "failure_class": "QUALITY_FAILURE"}
                    attempt_type = "primary" if idx == 1 else "quality_escalation"
            attempts.append({k: v for k, v in result.items() if k != "content"} | {"attempt_type": attempt_type})
            with self.store.lock:
                self.store.db.execute(
                "INSERT INTO attempts VALUES(?,?,?,?,?,?,?,?,?,?)",
                (str(uuid.uuid4()), decision_id, idx, attempt_type, candidate.provider,
                 candidate.model, "success" if result.get("ok") else "failure",
                 result.get("failure_class"), result.get("latency_ms"), utcnow()))
                self.store.commit()
            if result.get("ok"):
                self.store.audit("routed_task", {"decision_id": decision_id, "provider": candidate.provider,
                                                 "model": candidate.model, "attempts": idx})
                return {"ok": True, "decision_id": decision_id, "domain_probabilities": probabilities,
                        "provider": candidate.provider, "model": candidate.model,
                        "content": result["content"], "attempts": attempts}
            if result.get("failure_class") in {"INVALID_RESPONSE", "UNSUPPORTED_PARAMETER", "CONTEXT_LIMIT"}:
                break
        return {"ok": False, "decision_id": decision_id, "domain_probabilities": probabilities,
                "attempts": attempts, "failure_class": attempts[-1].get("failure_class") if attempts else "NO_ELIGIBLE_MODEL"}


def validate_graph(nodes: list[dict], *, max_nodes: int = 40, max_depth: int = 3) -> list[list[dict]]:
    if len(nodes) > max_nodes:
        raise PolicyError(f"task graph exceeds max_nodes={max_nodes}")
    by_id: dict[str, dict] = {}
    for node in nodes:
        nid = str(node.get("id") or "")
        if not nid or nid in by_id:
            raise PolicyError("each node needs a unique id")
        if node.get("tier") not in {"T1", "T2", "T3"}:
            raise PolicyError(f"node {nid} has invalid tier")
        by_id[nid] = node
    for node in nodes:
        for dep in node.get("depends_on") or []:
            if dep not in by_id:
                raise PolicyError(f"node {node['id']} depends on missing node {dep}")
    levels: list[list[dict]] = []
    done: set[str] = set()
    remaining = dict(by_id)
    depth = {nid: 1 for nid in by_id}
    while remaining:
        ready = [n for nid, n in remaining.items()
                 if all(d in done for d in (n.get("depends_on") or []))]
        if not ready:
            raise PolicyError("task graph contains a cycle")
        for node in ready:
            deps = node.get("depends_on") or []
            depth[node["id"]] = 1 + max([depth[d] for d in deps], default=0)
            if depth[node["id"]] > max_depth + 2:
                raise PolicyError("task graph exceeds max depth")
        levels.append(sorted(ready, key=lambda n: n["id"]))
        for node in ready:
            done.add(node["id"])
            remaining.pop(node["id"])
    return levels


def run_swarm(router: Router, graph: dict, **run_kwargs: Any) -> dict:
    nodes = graph.get("nodes") or []
    max_nodes = int(graph.get("max_nodes") or 40)
    max_concurrent = max(1, min(8, int(graph.get("max_concurrent") or 4)))
    levels = validate_graph(nodes, max_nodes=max_nodes)
    outputs: dict[str, dict] = {}
    attempts_used = 0
    max_total_attempts = int(graph.get("max_total_attempts") or max_nodes * 3)
    for level in levels:
        def execute(node: dict) -> tuple[str, dict]:
            deps = node.get("depends_on") or []
            if any(not outputs.get(d, {}).get("ok") for d in deps):
                return node["id"], {"ok": False, "failure_class": "DEPENDENCY_FAILED", "attempts": []}
            context = "\n\n".join(
                f"[{d}] {str(outputs[d].get('content') or '')[:4000]}" for d in deps)
            prompt = str(node.get("objective") or "")
            if context:
                prompt += "\n\nUpstream results:\n" + context
            result = router.run_task(prompt, domain=node.get("domain"), **run_kwargs)
            return node["id"], result
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_concurrent) as pool:
            for nid, result in pool.map(execute, level):
                outputs[nid] = result
                attempts_used += len(result.get("attempts") or [])
                if attempts_used > max_total_attempts:
                    return {"ok": False, "failure_class": "GLOBAL_ATTEMPT_BUDGET_EXHAUSTED",
                            "outputs": outputs, "attempts_used": attempts_used}
    return {"ok": all(v.get("ok") for v in outputs.values()), "outputs": outputs,
            "attempts_used": attempts_used}


def import_benchmarks(store: Store, path: Path) -> dict:
    imported = rejected = 0
    for line_no, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            source = row["source"]; model = row["model"]; bench = row["benchmark"]; result = row["result"]
            if not source.get("name") or not source.get("retrieved_at") or not source.get("row_id"):
                raise ValueError("missing provenance")
            if not model.get("source_model_id") or not bench.get("source_domain"):
                raise ValueError("missing model/domain")
            score = float(result["score"])
            scale_max = bench.get("scale_max")
            if scale_max and float(scale_max) > 0:
                score = score / float(scale_max)
            elif score > 1:
                score = score / 100.0
            if not 0 <= score <= 1:
                raise ValueError("score outside scale")
            domain = str(bench["source_domain"]).lower().replace("-", "_").replace(" ", "_")
            if domain not in DOMAINS:
                raise ValueError("unmapped domain")
            store.db.execute(
                "INSERT OR REPLACE INTO benchmarks VALUES(?,?,?,?,?,?,?,?,?)",
                (str(source["name"]), source.get("version"), str(source["retrieved_at"]),
                 str(model["source_model_id"]), domain, score, result.get("sample_n"),
                 result.get("cost_per_1k_usd"), str(source["row_id"])))
            imported += 1
        except Exception:
            rejected += 1
    store.commit()
    store.audit("benchmark_import", {"file": path.name, "imported": imported, "rejected": rejected})
    return {"imported": imported, "rejected": rejected}


def seed_priors(store: Store) -> dict:
    count = 0
    now = utcnow()
    for row in store.deployments():
        for domain in DOMAINS:
            store.db.execute(
                "INSERT OR REPLACE INTO benchmarks VALUES(?,?,?,?,?,?,?,?,?)",
                ("local-heuristic-prior", "v1", now, row["model"], domain,
                 prior_score(row["model"], domain), None, 0.0 if row["free"] else None,
                 f"prior:{row['provider']}:{row['model']}:{domain}"))
            count += 1
    store.commit()
    return {"seeded": count, "source": "local-heuristic-prior", "warning": "heuristic prior, not benchmark evidence"}


def build_router(args: argparse.Namespace) -> Router:
    providers = load_yaml_providers(Path(args.config) if args.config else Path('providers.yaml').expanduser())
    providers += load_registry(Path(args.registry).expanduser() if args.registry else None)
    # Last registration wins by name; explicit registry can override YAML config.
    deduped = {p.name: p for p in providers}
    env_files = [Path(p).expanduser() for p in args.env_file]
    broker = CredentialBroker(env_files)
    return Router(Store(Path(args.state)), list(deduped.values()), broker, timeout=args.timeout)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="model-router")
    parser.add_argument("--state", default=str(DEFAULT_STATE))
    parser.add_argument("--config", help="optional YAML provider config (default: providers.yaml if present)")
    parser.add_argument("--registry")
    parser.add_argument("--env-file", action="append", default=[], help="env file(s) to read named credentials from; repeatable")
    parser.add_argument("--timeout", type=float, default=15.0)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("providers")
    p = sub.add_parser("probe")
    p.add_argument("--provider", action="append")
    p.add_argument("--chat", action="store_true", help="also chat-validate selected models")
    p.add_argument("--models-per-provider", type=int, default=1)
    p.add_argument("--max-requests", type=int, default=50)
    p.add_argument("--concurrency", type=int, default=2)
    p.add_argument("--max-tokens", type=int, default=512)
    p.add_argument("--allow-paid", action="store_true")
    p.add_argument("--max-cost-usd", type=float, default=0.0)

    p = sub.add_parser("import-benchmarks"); p.add_argument("file")
    sub.add_parser("seed-priors")
    sub.add_parser("report")

    for name in ("route", "run"):
        p = sub.add_parser(name)
        p.add_argument("task")
        p.add_argument("--domain", choices=DOMAINS)
        p.add_argument("--allow-paid", action="store_true")
        p.add_argument("--max-cost-usd", type=float, default=0.0)
        p.add_argument("--allow-priors", action="store_true")
        if name == "run":
            p.add_argument("--fallback", action="store_true")
            p.add_argument("--max-attempts", type=int, default=3)
            p.add_argument("--pinned-provider")
            p.add_argument("--pinned-model")
            p.add_argument("--min-chars", type=int, default=1)
            p.add_argument("--required-regex")
            p.add_argument("--require-json", action="store_true")

    p = sub.add_parser("swarm")
    p.add_argument("file")
    p.add_argument("--fallback", action="store_true")
    p.add_argument("--max-attempts", type=int, default=3)
    p.add_argument("--allow-paid", action="store_true")
    p.add_argument("--max-cost-usd", type=float, default=0.0)
    p.add_argument("--allow-priors", action="store_true")

    args = parser.parse_args(argv)
    router = build_router(args)

    if args.command == "providers":
        out = []
        for provider in router.providers.values():
            _, fp = router.provider_key(provider)
            out.append({"name": provider.name, "origin": provider.origin,
                        "default_model": provider.default_model, "free": provider.free,
                        "privacy_tier": provider.privacy_tier, "fingerprint": fp,
                        "key_configured": bool(router.broker.get(provider.key_env))})
        print(json.dumps({"providers": out, "count": len(out)}, indent=2))
        return 0

    if args.command == "probe":
        selected = [p for p in router.providers.values() if not args.provider or p.name in args.provider]
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(8, args.concurrency))) as pool:
            catalog = list(pool.map(router.probe_catalog, selected))
        chat_results = []
        if args.chat:
            jobs = []
            for item in catalog:
                provider = router.providers[item["provider"]]
                ranked_models = sorted(item["models"], key=lambda m: (
                    0 if is_free_model(provider, m) else 1,
                    0 if m == provider.default_model else 1,
                    m))
                models = ranked_models[:max(0, args.models_per_provider)]
                for model in models:
                    if len(jobs) >= args.max_requests:
                        break
                    jobs.append((provider, model))
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(8, args.concurrency))) as pool:
                chat_results = list(pool.map(
                    lambda job: router.probe_chat(job[0], job[1], max_tokens=args.max_tokens,
                                                  allow_paid=args.allow_paid,
                                                  max_cost_usd=args.max_cost_usd), jobs))
        summary = {
            "catalog_providers": len(catalog),
            "catalog_models": sum(x["model_count"] for x in catalog),
            "catalog_ok": sum(1 for x in catalog if x["status"] == "CATALOG_ONLY"),
            "chat_probed": len(chat_results),
            "chat_healthy": sum(1 for x in chat_results if x["status"] == "HEALTHY"),
            "policy": {"allow_paid": args.allow_paid, "max_cost_usd": args.max_cost_usd,
                       "max_requests": args.max_requests},
            "catalog": [{k: v for k, v in x.items() if k != "models"} for x in catalog],
            "chat": chat_results,
        }
        print(json.dumps(summary, indent=2))
        return 0

    if args.command == "import-benchmarks":
        print(json.dumps(import_benchmarks(router.store, Path(args.file)), indent=2)); return 0
    if args.command == "seed-priors":
        print(json.dumps(seed_priors(router.store), indent=2)); return 0
    if args.command == "report":
        rows = router.store.deployments()
        by_status: dict[str, int] = {}
        for row in rows:
            by_status[row["status"]] = by_status.get(row["status"], 0) + 1
        bench = router.store.db.execute("SELECT source, COUNT(*) c FROM benchmarks GROUP BY source").fetchall()
        print(json.dumps({"deployments": len(rows), "by_status": by_status,
                          "benchmarks": {r["source"]: r["c"] for r in bench},
                          "providers": len(router.providers)}, indent=2))
        return 0
    if args.command == "route":
        probabilities, candidates = router.rank(
            args.task, domain=args.domain, allow_paid=args.allow_paid,
            max_cost_usd=args.max_cost_usd, allow_priors=args.allow_priors)
        print(json.dumps({"domain_probabilities": probabilities,
                          "candidates": [asdict(c) for c in candidates]}, indent=2))
        return 0 if candidates else 3
    if args.command == "run":
        result = router.run_task(
            args.task, domain=args.domain, fallback=args.fallback,
            max_attempts=max(1, min(5, args.max_attempts)), allow_paid=args.allow_paid,
            max_cost_usd=args.max_cost_usd, allow_priors=args.allow_priors,
            pinned_provider=args.pinned_provider, pinned_model=args.pinned_model,
            min_chars=args.min_chars, required_regex=args.required_regex,
            require_json=args.require_json)
        print(json.dumps(result, indent=2))
        return 0 if result.get("ok") else 4
    if args.command == "swarm":
        graph = json.loads(Path(args.file).read_text())
        result = run_swarm(router, graph, fallback=args.fallback,
                           max_attempts=max(1, min(5, args.max_attempts)),
                           allow_paid=args.allow_paid, max_cost_usd=args.max_cost_usd,
                           allow_priors=args.allow_priors)
        print(json.dumps(result, indent=2))
        return 0 if result.get("ok") else 4
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
