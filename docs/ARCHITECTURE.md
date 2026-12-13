# Architecture

Model Router is a single-file Python control plane (`router.py`, standard
library only; PyYAML optional for YAML provider config) with a thin launcher
at `bin/model-router`.

## Components

- **Provider discovery** — `load_yaml_providers` reads an optional YAML
  config; `load_registry` reads an explicit JSON registry. Last registration
  wins by name, so the registry can override YAML entries. Every base URL is
  validated (`validate_base_url`): HTTPS only except localhost HTTP,
  private-network hosts blocked, no credentials/query/fragment in the URL,
  fallback base URLs restricted to the same origin.
- **Credential broker** — `CredentialBroker` resolves a provider's `key_env`
  name from the process environment plus env files the operator explicitly
  names with `--env-file`. Values exist in memory only and are handed out at
  dispatch time. State stores an HMAC fingerprint, never the value.
- **HTTP client** — `HttpClient` refuses redirects so an Authorization header
  cannot leak cross-origin.
- **Probing** — catalog probing (`GET /models`) and chat validation
  (`POST /chat/completions`, minimal) are separate states. A deployment is
  routable only after chat health is proven. Status handling quarantines on
  401/403/404/402, marks 429 `RATE_LIMITED`, and degrades on transient
  failures instead of deleting.
- **Benchmarks and priors** — imported observations must carry provenance
  (source, row id, retrieval time); missing scores are not imputed.
  `seed_priors` writes clearly-labelled `local-heuristic-prior` rows for
  cold start; routing without `--allow-priors` ignores them.
- **Ranking and routing** — healthy deployments are ranked by domain quality,
  reliability, latency and cost. Domains are inferred by keyword scoring
  unless `--domain` is given. Fallback is opt-in, capped, never wraps, and
  never substitutes for a pinned provider/model. Optional quality gates
  (min chars, required regex, valid JSON) can advance to the next candidate.
- **Swarm graphs** — task files define T1/T2/T3 nodes with dependencies;
  the graph is validated as a DAG with node, concurrency and total-attempt
  caps before execution.
- **State** — SQLite (`state/router.db` by default, gitignored) holds
  deployments, probes, benchmarks, decisions, attempts and a hash-chained
  audit log. Prompts, responses, headers and secrets are never stored.

## Spend safety

Paid or unknown-price models are policy-blocked by default. Chat validation
or routing against them requires both `--allow-paid` and a positive
`--max-cost-usd`. Free/local determination is explicit (`free` flag) plus a
conservative model-name heuristic.
