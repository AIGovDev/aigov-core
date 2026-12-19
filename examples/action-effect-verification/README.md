# Synthetic action-effect examples
These examples separate authorization, an agent's execution claim and the independently observed outcome in a fixture. They make no production or compliance claim.

- [n8n and staging GitHub Actions](workflows/README.md): manual synthetic support workflow and a read-only Kubernetes API observer. The nested Actions example is not enabled in the host repo.
- [Inspect AI and synthetic refunds](evaluation/README.md): deterministic benchmark of the verifier, not the model.
- [Offline evidence and in-toto shape](evidence/README.md): verifies the public demo archive; unsigned candidate only, not a deployed Sigstore integration.

Run `python public-tests/smoke.py` from this example directory. No live credentials or external data.
