"""Redirect policy for the built-in AIGov stdlib HTTP clients."""

from __future__ import annotations

import urllib.request


class _RejectScopedRedirect(urllib.request.HTTPRedirectHandler):
    """Never send a second request for an authenticated or project-scoped call."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if any(
            name.lower() in {"authorization", "x-aigov-project"}
            for name, _ in req.header_items()
        ):
            # Returning None leaves the original response to HTTPDefaultErrorHandler.
            # Even same-origin redirects must not silently change a governed operation.
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def build_aigov_opener() -> urllib.request.OpenerDirector:
    """Build a private opener; do not modify urllib's global redirect policy."""
    return urllib.request.build_opener(_RejectScopedRedirect())
