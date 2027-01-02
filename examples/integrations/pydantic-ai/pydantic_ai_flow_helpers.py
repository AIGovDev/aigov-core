"""Local fixture: real SDK, real unreachable HTTP endpoint, no Core responses."""

# UNAVAILABLE under the hybrid authorization contract. This example uses the retired approval, authorization or key path.
# It stops before doing anything. Status and the migration plan: examples/HYBRID_CONTRACT_STATUS.md.
raise ImportError("unavailable under the hybrid authorization contract: see examples/HYBRID_CONTRACT_STATUS.md")

from aigov_py.trusted import Integration, IntegrationConfig, Tool, migrate
from pydantic_ai import DeferredToolRequests, DeferredToolResults
from pydantic_ai_live import TOOL, GovernedTicket, make_agent


class HostFixture:
    def __init__(self, path):
        config = IntegrationConfig(
            tenant="pydantic-ai-smoke",
            policy_id="pydantic-ai-smoke",
            tools=(Tool(TOOL, "ticket:resolve", "write", resource_key="ticket_id"),),
            approvers={"reviewer": "reviewer@example.test"},
            agent_identity="agent:pydantic",
            executor_identity="executor:pydantic",
        )
        self.effects = []
        work = path / "work"
        work.mkdir()
        migrate(work / "executor.sqlite", backup_dir=None)
        state = config.generate(path / "configuration")["state"]

        def performer(tool, args, execution_id):
            self.effects.append(execution_id)
            return {"success": True, "data": {"changed": True}}

        integration = Integration(config, "http://127.0.0.1:9", state, work, performer)
        self.host = GovernedTicket(integration)
        self.agent = make_agent(self.host)

    def pause(self):
        result = self.agent.run_sync("Resolve synthetic ticket T-17.")
        assert isinstance(result.output, DeferredToolRequests)
        assert not self.host.attempts
        return result

    def resume(self, pending, approved):
        result = self.agent.run_sync(
            message_history=pending.all_messages(),
            deferred_tool_results=DeferredToolResults(
                approvals={"fixture-call": approved}
            ),
        )
        assert isinstance(result.output, str)
        return result
