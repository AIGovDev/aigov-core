# Hugging Face viewer static migration

## Scope

Convert the public evidence viewer Space from a Docker-backed application with a hosted read-only MCP route to a free Static Space. No Core authorization or policy engine changed.

## Changes

- Publish the browser viewer, its README, and a synthetic sample export.
- Remove the hosted MCP UI and Docker runtime from the Space package. The repository MCP server and local examples remain available.
- Sync only the static payload, remove known legacy compute files from the managed Space, and verify the final remote file allowlist.
- The viewer validates selected exports in the browser and reads the public sample from the same origin; it does not upload selected files to a server.

## Security and verification scope

This change removes the hosted MCP endpoint from the public Space. It does not claim distributed authorization, cross-organization trust, or a formal refinement proof for Core.

## Validation

On the initial PR head `d8bfbd996b6db17e9af82946edfba58d850aa01d`, the Python suite passed (80 tests), JavaScript hash-chain checks passed, and Ruff lint passed. Ruff format check failed for the two files corrected in this PR. The compliance workflow also failed because a required `docs/reports/*.md` report was missing.

Formatting corrections and this report are included in the current head. CI on the updated head is pending; no green result is claimed here.

## Deployment status

The PR has not been merged and the Space has not been deployed with this change. After merge, the existing workflow will publish the static Space and remove the hosted MCP endpoint.
