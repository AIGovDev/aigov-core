# aigov-py

Python package for AIGov Core: CLI (`aigov`), audit HTTP client helpers, standards validators, and evidence tooling.

Full repository documentation: [README.md](../README.md).

## Reproducible development

From the repository root, install `uv==0.13.15` and run

```bash
uv sync --frozen --project python --extra dev --extra pqc --extra runs-postgres
uv run --frozen --project python python -m pytest python/tests
```

Update `python/uv.lock` with `uv lock --project python` after changing dependencies. The optional `pqc` extra enables [hybrid audit-export signatures](../docs/security/hybrid-audit-export.md).
