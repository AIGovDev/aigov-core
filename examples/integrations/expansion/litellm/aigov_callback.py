"""Emit only gateway call metadata; never pass prompts or responses to the sink."""
import json
import logging
import re
from datetime import datetime, timezone

from litellm.integrations.custom_logger import CustomLogger

_IDENTIFIER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./:-]{0,127}")


class AIGovMetadataCallback(CustomLogger):
    def __init__(self, sink=None):
        super().__init__()
        logger = logging.getLogger("aigov.metadata")
        self.sink = sink or (lambda event: logger.info("%s", json.dumps(event)))

    def _emit(self, kwargs, end_time):
        request_id = kwargs.get("litellm_call_id")
        model = kwargs.get("model")
        if not all(isinstance(v, str) and _IDENTIFIER.fullmatch(v) for v in (request_id, model)):
            return
        # LiteLLM can pass a naive local datetime. Do not silently interpret it as UTC.
        observed_at = (
            end_time.astimezone(timezone.utc)
            if isinstance(end_time, datetime) and end_time.utcoffset() is not None
            else datetime.now(timezone.utc)
        )
        self.sink({
            "request_id": request_id,
            "model": model,
            "time_utc": observed_at.isoformat(),
        })

    def log_success_event(self, kwargs, response_obj, start_time, end_time):
        self._emit(kwargs, end_time)

    async def async_log_success_event(self, kwargs, response_obj, start_time, end_time):
        self._emit(kwargs, end_time)


aigov_metadata_callback = AIGovMetadataCallback()
