import { createAIGovClient } from "../../../typescript-sdk/dist/index.js";

const baseUrl = process.env.AIGOV_AUDIT_BASE_URL ?? "http://127.0.0.1:8088";
const apiKey = process.env.AIGOV_API_KEY;
const runId = process.env.AIGOV_RUN_ID ?? "demo-run";

const client = createAIGovClient({ baseUrl, apiKey });

console.log("health", await client.health());
console.log("ready", await client.ready());
console.log("summary", await client.getComplianceSummary(runId));
console.log("export", await client.exportAudit(runId));
