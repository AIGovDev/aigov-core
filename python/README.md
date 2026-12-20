# aigov-py

`aigov-py` is the Python client and command-line package for the self-hosted AIGov Core audit runtime. It provides HTTP helpers for submitting and inspecting audit evidence, the `aigov` CLI, and utilities for local validation of supported evidence formats. The Rust audit service is a separate component and is not started by installing this package.

- [Source repository](https://github.com/AIGovDev/aigov-core)
- [AIGov Core documentation](https://github.com/AIGovDev/aigov-core/tree/main/docs)
- [Report an issue](https://github.com/AIGovDev/aigov-core/issues)

## Reproducible development

From the repository root, install `uv==0.13.15` and run

```bash
uv sync --frozen --project python --extra dev --extra pqc --extra runs-postgres
uv run --frozen --project python python -m pytest python/tests
```

Update `python/uv.lock` with `uv lock --project python` after changing dependencies. The optional `pqc` extra enables [hybrid audit-export signatures](../docs/security/hybrid-audit-export.md).
