# Operational workflows (not engineering validation)

Files here are **not executed** by GitHub Actions. GitHub runs only workflows under `.github/workflows/`.

They are kept in the repository so that the operational automation is versioned, reviewed, and separated from the engineering
validation gates (which decide whether a change may merge).

- `weekly-adoption-metrics.yml`: a weekly adoption snapshot. It measures community metrics and is not a validation control. To run
  it, an operator copies it to the operations repository, or runs it from there, with its own credentials and owner approval.
