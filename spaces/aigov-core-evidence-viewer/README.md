---
title: AIGov Core Evidence Viewer
sdk: static
app_file: index.html
license: agpl-3.0
short_description: Inspect a synthetic AIGov audit export and check its record hash chain in your browser.
tags:
  - ai-governance
  - audit
  - evidence
---

# AIGov Core evidence viewer

A browser-only viewer for AIGov Core audit-export JSON. It displays the export's recorded run metadata, verdict and gates, ordered evidence events, raw JSON, and a recomputed record hash-chain check.

**Open the public Space:** https://huggingface.co/spaces/MonikaDvorackova/aigov-core-evidence-viewer

The public viewer was synchronized successfully from AIGov Core's `staging` branch by the repository's GitHub Actions OIDC publisher. The bundled `sample-evidence-export.json` loads in the public app and its included record hash and link verify successfully.

## Try the sample

1. Open the public Space.
2. In **Or load a JSON path from this same origin**, enter `sample-evidence-export.json`.
3. Select **Load path** to inspect the synthetic record, recorded gates, and chain-check result.
4. Optionally edit the event in a local copy of the JSON and load it again; changing event bytes without recomputing the record hash should fail verification.

The sample is deterministic synthetic data. Its recorded `VALID` label is part of that fixture; it is not a verdict produced by a live governance evaluation.

## Recorded trusted-execution trace

The viewer can load `execution-trace.json` emitted by the [Core-backed smolagents demo](../../examples/integrations/huggingface/README.md#reproducible-smolagents-trusted-execution-demonstration). It displays the recorded read, approval-required write, modified-argument refusal, authorized execution, replay refusal, and verification outputs. The page does not run policy evaluation or independently re-verify those trace outputs. Run the linked example against Core to reproduce them.

The demo uses a deterministic model stub and a synthetic in-process performer. It does not call a live LLM or external business system. Use a trace and audit export from a local run or CI; do not upload private operational evidence.

## What the viewer verifies

The page reads a selected file in the browser tab; it has no upload endpoint or external script. The optional JSON path only loads from the same origin. The viewer is bounded to 8 MiB and 5,000 records.

It recomputes each included record hash using SHA-256 over `prev_hash + newline + event_json`, checks the links from `GENESIS`, and compares the final record with the export's declared chain head.

A passing result establishes internal consistency of the records against the supplied chain head. It does **not** establish a trusted chain head, signer identity, that an AI action occurred, or legal compliance. The viewer does not verify signed export bundles and is not a production verifier. Do not use confidential evidence in a hosted Space.

## Trust and publishing

The canonical viewer source is [`examples/reconstructible-agent-demo/viewer/index.html`](https://github.com/AIGovDev/aigov-core/blob/staging/examples/reconstructible-agent-demo/viewer/index.html). The Space package lives in [`spaces/aigov-core-evidence-viewer/`](https://github.com/AIGovDev/aigov-core/tree/staging/spaces/aigov-core-evidence-viewer).

To validate and prepare the package from a repository checkout:

```bash
python3 scripts/generate_hf_space_sample.py
python3 scripts/prepare_hf_space.py
python3 scripts/prepare_hf_space.py --check
node examples/reconstructible-agent-demo/viewer/test_hash_chain.mjs
```

The workflow uses Hugging Face's repository-scoped GitHub Actions OIDC publisher; it does not use a long-lived `HF_TOKEN` secret. Its claims are restricted to repository `AIGovDev/aigov-core`, branch `staging`, and workflow `.github/workflows/sync-huggingface-space.yml`. See the [workflow](https://github.com/AIGovDev/aigov-core/blob/staging/.github/workflows/sync-huggingface-space.yml).
