# AGENTS.md

Guidance for coding agents working in this repository.

- Single-file design: `router.py` is the whole control plane; `bin/model-router`
  is a thin launcher. Keep it that way unless a split is clearly justified.
- Fail-closed is the core invariant: catalog success is not routability,
  paid/unknown-price calls need `--allow-paid` plus a positive cost cap,
  fallback is explicit and capped, pinned models are never substituted.
- Secrets: credentials are read by env-var name at dispatch time and never
  persisted (HMAC fingerprints only). Never add key values, provider routes,
  or personal config to the repo; `providers.example.json` placeholders only.
- No env file or provider config is read by default beyond `providers.yaml`
  if present; keep defaults generic.
- Benchmark data needs provenance; never impute missing scores. Heuristic
  priors must stay labelled `local-heuristic-prior`.
- Run tests before committing: `python3 -m unittest discover -s tests -v`.
