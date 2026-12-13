# Model Router

Local, fail-closed control plane for OpenAI-compatible model providers, by Suraj Singh.

Discovery is automatic; spending is not. Catalog probing does not imply chat
validation, and paid or unknown-price chat calls are blocked unless the
operator explicitly enables them with a positive cost cap.

## What it does

- Discovers providers from an optional YAML config (`providers.yaml`) plus an
  optional explicit JSON registry (`--registry`).
- Reads credentials just-in-time by environment-variable name; state stores
  only HMAC fingerprints. Prompts, responses, headers and secrets are not stored.
- Probes `/models` catalogs separately from minimal chat validation.
  `CATALOG_ONLY` is never treated as usable.
- Chat-validates only free/local models by default. Paid or unknown-price
  models require `--allow-paid` and a positive `--max-cost-usd`.
- Imports benchmark observations only with provenance. Missing scores are
  not imputed. Optional local heuristic priors are labelled
  `local-heuristic-prior`; they are not benchmark evidence.
- Ranks healthy deployments by domain quality, reliability, latency and cost.
- Fallback is explicit (`--fallback`), capped, and disabled for pinned
  provider/model tasks. Quality checks (`--min-chars`, `--required-regex`,
  `--require-json`) can trigger the next candidate when fallback is authorised.
- T1/T2/T3 swarm graphs are validated as DAGs with node, concurrency and
  global attempt caps.
- SQLite state holds deployments, probes, benchmarks, decisions, attempts
  and a hash-chained audit log.

## Quick start

Requires Python 3.10+. PyYAML is needed only for the YAML provider config;
the JSON registry path uses the standard library only.

```bash
cp providers.example.json providers.local.json   # edit: your endpoints + env-var NAMES
export EXAMPLE_PROVIDER_API_KEY="..."            # value lives in your shell/env file, never in config
./bin/model-router --registry providers.local.json providers
./bin/model-router --registry providers.local.json probe --chat --models-per-provider 1 --max-requests 20
./bin/model-router --registry providers.local.json seed-priors
./bin/model-router --registry providers.local.json report
./bin/model-router --registry providers.local.json route "debug this Python function" --domain code --allow-priors
./bin/model-router --registry providers.local.json run "Explain recursion briefly" --allow-priors --fallback --max-attempts 3
./bin/model-router --registry providers.local.json swarm examples/tasks.example.json --allow-priors --fallback
```

Credentials may also come from env files you name explicitly:
`--env-file path/to/.env` (repeatable). No env file is read by default.

Import real benchmark data in the JSONL format shown in
`examples/benchmarks.example.jsonl`:

```bash
./bin/model-router --registry providers.local.json import-benchmarks benchmarks.jsonl
./bin/model-router --registry providers.local.json route "solve this equation" --domain math
```

Without `--allow-priors`, routing requires imported benchmark observations
for the domain.

## Configuration

`providers.example.json` shows the registry shape. Every value is a
placeholder: `base_url` is your provider endpoint, `key_env` is the NAME of
the environment variable holding the key — never put a key value in config.
`providers.local.json`, `providers.yaml`, `.env*` and `state/` are gitignored.

## Safety defaults

- HTTPS provider URLs only, except localhost HTTP.
- Private-network provider URLs and credential-bearing URLs are blocked.
- Redirects are not followed, so authorization cannot leak cross-origin.
- Same-origin fallback base URLs only.
- Catalog success does not make a model routable; chat health is required.
- Reasoning-model probes accept non-empty `reasoning_content`; empty
  length-limited output is `INCONCLUSIVE`.
- 401/403/404/402 quarantine the deployment; 429 is `RATE_LIMITED`;
  transient failures degrade rather than delete.
- Fallback never wraps around and never substitutes for a pinned model.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

Apache-2.0. See `LICENSE`. Author: Suraj Singh.
