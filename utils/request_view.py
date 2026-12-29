"""
utils/request_view.py

One neutral definition of "the request as WebSentinel sees it".

Why this module exists
----------------------
Before this module there was exactly one place that assembled the `data`
dict the detectors consume: `inspect_request()` in proxy_app.py, reading
Flask's global `request`. That made the dict impossible to reuse anywhere
else — you could not build one without a live Flask request context, so
any offline consumer (corpus generation, feature extraction, evaluation)
had to hand-roll its own dict and silently drift from the live one. A
model trained on the hand-rolled dict is then scoring a different input
than it sees in production.

This module splits the *definition* of the request view from Flask:

    RequestView.legacy_data()  -> the exact 6-key dict the detectors get
    RequestView.regions()      -> the same request as separated byte regions

`legacy_data()` is a byte-for-byte reproduction of the pre-refactor dict.
tests/fixtures/request_view_golden.json captures the pre-refactor output
for a fixture set of real requests, and
tests/test_request_view_equivalence.py asserts this module still
reproduces it exactly. That fixture is the contract — if a future change
alters any field, that test fails rather than the change passing quietly.

Why regions()
-------------
The legacy dict merges the query string and the body into a single
`payload` string (`f"{query} {body}"`), because that is the shape the
detectors were written against. Feature extraction needs them separated,
and needs the body as *bytes* rather than text: the legacy conversion
decodes UTF-8 with errors="ignore", which silently DROPS invalid bytes,
so any byte-composition ratio measured on that string would describe the
mangled text rather than the body the client actually sent.

Representation honesty
----------------------
`path_text` is NOT the raw request-target. WSGI servers percent-decode
PATH_INFO before the application ever sees it, so the raw path does not
exist at this layer and cannot be reconstructed. Features derived from
the path are therefore DECODED-only, and the path's decode depth is
undercounted by exactly one pass relative to the query string. Both facts
are recorded as constants (PATH_PRE_DECODED_PASSES) and in the feature
spec rather than being left implicit.

This module imports nothing but the standard library and deliberately
imports nothing from `detectors` — it must stay usable by the ML package,
which is forbidden from touching rule code.
"""

import json

# The six keys of the legacy detector-facing dict, in the order the
# pre-refactor code produced them. Exported so tests can assert the shape
# without hard-coding it twice.
LEGACY_KEYS = ("ip", "method", "url", "headers", "payload", "user_agent")

# The WSGI server (Werkzeug's dev server, Gunicorn, uWSGI, ...) has already
# percent-decoded PATH_INFO before the app is invoked. The path therefore
# carries one decode pass that the query string does not. Feature code uses
# this to offset path decode-depth counts; it is a fact about the plumbing,
# not a tunable.
PATH_PRE_DECODED_PASSES = 1


class RequestView:
    """An inspected HTTP request, held as raw regions.

    Constructed from the already-read parts of a request so that it can be
    built identically from a live Flask request, from a stored database row,
    or from a synthetic corpus row.
    """

    __slots__ = (
        "ip",
        "method",
        "path_text",
        "query_bytes",
        "body_bytes",
        "headers",
        "user_agent",
    )

    def __init__(self, ip, method, path_text, query_bytes, body_bytes,
                 headers, user_agent):
        """
        ip         : str  — real client address (never a spoofable header)
        method     : str  — HTTP method
        path_text  : str  — the request path, ALREADY server-decoded
        query_bytes: bytes— the query string exactly as received (raw)
        body_bytes : bytes— the request body after content-encoding
                      decompression, but otherwise exactly as received
        headers    : mapping of request headers (preserves received order)
        user_agent : str  — User-Agent header value
        """
        self.ip = ip
        self.method = method
        self.path_text = path_text
        self.query_bytes = query_bytes
        self.body_bytes = body_bytes
        self.headers = headers
        self.user_agent = user_agent

    # ------------------------------------------------------------------
    # Text views of the byte regions
    # ------------------------------------------------------------------
    def query_text(self) -> str:
        """The raw query string decoded to text.

        Uses errors="ignore" to match the legacy behaviour exactly. Feature
        code must prefer `regions()` and work on bytes; this exists for the
        legacy dict and for human-readable debugging.
        """
        return self.query_bytes.decode("utf-8", errors="ignore")

    def body_text(self) -> str:
        """The body decoded to text, dropping invalid bytes (legacy parity)."""
        return self.body_bytes.decode("utf-8", errors="ignore")

    def path_bytes(self) -> bytes:
        """The decoded path re-encoded to UTF-8.

        Not the raw request-target — see the module docstring. Provided so
        byte-oriented feature code can treat all three regions uniformly,
        with the understanding that the path round-tripped through a decode.
        """
        return self.path_text.encode("utf-8", errors="ignore")

    # ------------------------------------------------------------------
    # The two consumer-facing views
    # ------------------------------------------------------------------
    def legacy_data(self) -> dict:
        """The exact dict the rule detectors consume.

        Byte-for-byte identical to the dict `inspect_request()` built before
        this module existed. Do not "improve" the payload join or the header
        serialization here: tests/test_request_view_equivalence.py compares
        this against a captured pre-refactor fixture and will fail.
        """
        payload = f"{self.query_text()} {self.body_text()}".strip()
        return {
            "ip": self.ip,
            "method": self.method,
            "url": self.path_text,
            "headers": json.dumps(dict(self.headers)),
            "payload": payload,
            "user_agent": self.user_agent,
        }

    def regions(self) -> dict:
        """The request as separated regions, for feature extraction.

        Keys are named for what they actually are:
          path_text  : str   — server-DECODED path; no raw form exists here
          query_bytes: bytes — RAW query string, as received
          body_bytes : bytes — RAW with respect to percent-encoding, but
                              already content-decoded (gunzip) by the caller

        Headers and method are deliberately absent. They are client-declared
        and therefore attacker-switchable, which the feature design forbids.
        """
        return {
            "path_text": self.path_text,
            "query_bytes": self.query_bytes,
            "body_bytes": self.body_bytes,
        }

    def __repr__(self):
        return (
            f"RequestView(method={self.method!r}, path={self.path_text!r}, "
            f"query_len={len(self.query_bytes)}, body_len={len(self.body_bytes)})"
        )
