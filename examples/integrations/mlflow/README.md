# MLflow + AIGov example

Bridge MLflow runs to AIGov using tags and promotion gates.

## Outline

1. `mlflow.start_run()` then `mlflow.set_tag("aigov.run_id", "<uuid>")`.
2. After training or evaluation milestones, POST evidence to AIGov with the same UUID.
3. Before registry stage transition to Production, run `aigov check --run-id <uuid>`.

## Docs

`docs/integrations/mlflow-integration.md`.
