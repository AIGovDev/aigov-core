"""Offline subset of AIONARA COMMONS Task Actions, based on its A2A smoke client."""
import hashlib
import json

EXTENSION = "https://github.com/modarresi1913/AIONARA/blob/main/docs/a2a-commons-task-actions-v1.md"
REFERENCE = "https://github.com/AIGovDev/aigov-integrations/blob/2fd9dc7917159d4d362a059736e1f15156dc5e6a/A2A-REFERENCE.md"


def canonical_digest(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def submit_envelope(task_id, result):
    return {
        "jsonrpc": "2.0", "id": "submit-fixture", "method": "SendMessage",
        "params": {"message": {
            "kind": "message", "messageId": "synthetic-submit-001", "role": "ROLE_USER",
            "parts": [{"kind": "text", "text": "Offline synthetic submit"}],
            "extensions": [EXTENSION],
            "metadata": {EXTENSION: {"action": "submit", "taskId": task_id, "result": result}},
        }},
    }


class OfflineWorker:
    """A local callback; submit alone never accepts a task or issues a receipt."""
    def __init__(self):
        self.calls = []
        self.status = "TASK_STATE_WORKING"
        self.receipt = None

    def __call__(self, tool, arguments, execution_id):
        message = submit_envelope(arguments["task_id"], arguments["operation"])
        self.calls.append(message)
        action = message["params"]["message"]["metadata"][EXTENSION]
        if action["taskId"] != "synthetic-001":
            return {"success": False, "data": {"error": "task_not_found"}}
        self.status = "TASK_STATE_INPUT_REQUIRED"
        return {"success": True, "data": {"task_id": action["taskId"], "status": self.status}}
