# Contributing

Thanks for your interest in Model Router.

1. Fork and branch from `main`.
2. Keep the fail-closed invariants intact (see `AGENTS.md` and
   `docs/ARCHITECTURE.md`): no routability from catalog alone, no paid calls
   without explicit opt-in and cost cap, no secrets in state or config.
3. Never commit real provider endpoints with credentials, key values, env
   files, or `state/` databases. Examples use placeholders only.
4. Add or update tests in `tests/` and run:
   `python3 -m unittest discover -s tests -v`
5. Open a pull request describing the change and its safety impact.

By contributing you agree your contributions are licensed under Apache-2.0.
