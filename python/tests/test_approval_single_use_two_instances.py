"""Single use of an approval across two Core processes that share one ledger directory.

Two instances receive a consequential call naming the same approval at the same time. Exactly one may be authorized.
The other must be refused, and the ledger must hold exactly one consequential record and verify.
"""

from __future__ import annotations

import json
import tempfile
import threading
import uuid
from pathlib import Path

import pytest

from test_crash_consistency_core import _append_injected, _approval, _consequential, _drop_sidecars, _records, _verify_chain
from test_receipt_provenance_core import AGENT, Node


