# Source notes for writers

## For platform engineers

AIGov Core is a self-hostable runtime that records governance evidence and derives a verdict from the recorded evidence. An approved operation is not necessarily a state change. In one synthetic smolagents ticket example, an external contributor reran the fixture three times: denial produced zero effects, the approved change produced one and an approved no-op produced zero. [Replication and exact revision](https://github.com/huggingface/smolagents/issues/2117#issuecomment-7838179045).

## For researchers

The fixture separates the authorization decision, the adapter's report and the target-state observation. It reads the final temporary SQLite state separately from the adapter verdict. The external repeat used the unmodified fixture; a separate post-exit read was not possible because the store is deleted. This is a result for the specified synthetic setup, not an estimate of production reliability or a general prevention rate. [Sources and limitations](public-evidence-index.md).
