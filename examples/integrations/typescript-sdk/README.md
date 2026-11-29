# TypeScript SDK example

Uses **`@aigov/functions-sdk`** (`typescript-sdk/`) against a local or hosted audit service.

## Prerequisites

- Node.js 18+
- Audit service running (`make audit` or Docker Compose)
- `AIGOV_API_KEY` for tenant-scoped routes

## Install (npm)

`@aigov/functions-sdk@0.1.0` is publicly available on npm.

```bash
npm install @aigov/functions-sdk
npm view @aigov/functions-sdk
```

## Build from monorepo

```bash
cd typescript-sdk
npm install
npm run build
```

## Run the example

```bash
export AIGOV_AUDIT_BASE_URL=http://127.0.0.1:8088
export AIGOV_API_KEY=your-key
export AIGOV_RUN_ID=demo-run

node example.mjs
```

Consumers install from npm:

```javascript
import { createAIGovClient } from "@aigov/functions-sdk";
```

This example imports from the monorepo build output for local SDK development:

```javascript
import { createAIGovClient } from "../../../typescript-sdk/dist/index.js";
```

## Validation

```bash
make typescript-client-check
make npm-typescript-publishing-check
make developer-integrations-check
```
