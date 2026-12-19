"""Read-only fixture for the example worker; no Camunda network call."""
import json
import sys


def observe(readback):
    if readback == "resolved":
        return {"observation": "OBSERVED_RESOLVED"}
    if readback == "pending":
        return {"observation": "OBSERVED_PENDING"}
    return {"observation": "UNKNOWN"}


if __name__ == "__main__":
    print(json.dumps(observe(json.load(sys.stdin).get("readback"))))
