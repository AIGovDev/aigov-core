"""
AIGov HTTP client for the AIGov Rust audit API: evidence ingest, bundle, compliance summary,
and hash-chain verification (``GET /verify``).

Use ``import aigov`` for the compact HTTP client API, or ``import aigov_py`` for the extended runtime SDK.

No business logic beyond HTTP and response handling.
"""

from importlib.metadata import version

__version__ = version("aigov-py")

from .api import get_compliance_summary
from .bundle import get_bundle, get_bundle_hash
from .client import AIGovAPIError, AIGovClient, AIGovError, AIGovHTTPError
from .compliance import (
    current_state_from_summary,
    decision_signals,
    decision_signals_from_summary,
)
from .evidence import submit_event
from .export import export_run
from .usage import get_usage
from .verify import verify_chain

__all__ = [
    "__version__",
    "AIGovAPIError",
    "AIGovClient",
    "AIGovError",
    "AIGovHTTPError",
    "current_state_from_summary",
    "decision_signals",
    "decision_signals_from_summary",
    "get_bundle",
    "get_bundle_hash",
    "get_compliance_summary",
    "get_usage",
    "export_run",
    "submit_event",
    "verify_chain",
]
