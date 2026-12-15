# AIGov Example Repositories Plan

## Purpose

This document defines the planned public example repositories for AIGov.

Example repositories are adoption assets. They should show how AIGov is used in realistic AI, CI/CD, and runtime governance workflows.

## Goals

The example repositories should help users:

- Understand AIGov quickly
- Run working integrations
- Copy production-oriented patterns
- Evaluate decision-level auditability
- Understand fail-closed governance
- Integrate AIGov into existing AI workflows

## Planned Example Repositories

## 1. aigov-github-actions-example

This repository should demonstrate AIGov in a GitHub Actions compliance workflow.

It should include:

- Minimal Python project
- GitHub Actions workflow
- AIGov compliance gate
- Evidence bundle generation
- Human approval example
- Passing and failing examples

Acceptance criteria:

- A new user can clone the repo and understand the workflow within minutes
- The workflow clearly demonstrates VALID, INVALID, and BLOCKED outcomes
- The README explains each step

## 2. aigov-runtime-governance-demo

This repository should demonstrate runtime governance checks.

It should include:

- Minimal API service
- Runtime decision event submission
- Audit server integration
- Example policy decision
- Example blocked decision

Acceptance criteria:

- The demo can run locally
- Runtime events are visible in the audit flow
- The README explains the governance boundary

## 3. aigov-langchain-example

This repository should demonstrate AIGov with an LLM application workflow.

It should include:

- Simple LangChain application
- Decision logging
- Evidence bundle creation
- Governance check before deployment
- Example unsafe or incomplete workflow blocked by AIGov

Acceptance criteria:

- The example is understandable without deep LangChain expertise
- The governance value is visible
- The README explains how AIGov complements LLM app development

## 4. aigov-mlflow-example

This repository should demonstrate AIGov with model lifecycle tracking.

It should include:

- Minimal ML training workflow
- MLflow tracking
- Evaluation artifact
- AIGov evidence bundle
- Approval gate
- Promotion decision

Acceptance criteria:

- The example shows how model tracking and governance differ
- AIGov validates decision-level evidence, not only model metrics
- The README explains the auditability gap

## Repository Standards

Each example repository should include:

- README.md
- LICENSE
- Minimal working code
- GitHub Actions workflow where relevant
- Clear setup instructions
- Expected output
- Troubleshooting section
- Link back to the main AIGov repository

## Priority Order

Recommended implementation order:

1. aigov-github-actions-example
2. aigov-runtime-governance-demo
3. aigov-langchain-example
4. aigov-mlflow-example

## Maintenance Model

Example repositories should be treated as supported adoption assets.

They should be updated when:

- Public APIs change
- CLI behavior changes
- Evidence schemas change
- GitHub Action inputs change
- Documentation links change

## Summary

Example repositories are a critical adoption layer for AIGov. They should demonstrate practical integrations and make the decision-level governance model immediately understandable to users, contributors, and enterprise evaluators.
