"""
tests/test_request_view_equivalence.py

Golden-equivalence guard for the utils/request_view.py extraction.

This test was written BEFORE the refactor and its fixture file was
generated from the original `inspect_request()` implementation. It is the
reason the refactor is safe: no other test in this suite asserts the
contents of the detector-facing `data` dict, so without this fixture a
change to that dict would pass CI and silently alter what every rule
detector sees.

The fixture covers the shapes where a naive rewrite goes wrong:

  * empty query + non-empty body   -> the `f"{query} {body}"` join
  * empty query + empty body       -> payload must be "", not " "
  * body only whitespace
  * duplicate query keys           -> payload keeps both, in order
  * non-UTF-8 body bytes           -> errors="ignore" DROPS them; payload
                                      must reflect the dropped form
  * multi-byte / percent-encoded path
  * large body near the scan caps
  * binary body                    -> every byte dropped by the decode
  * header order and casing        -> json.dumps of the received dict

Regenerate the fixture ONLY against the pre-refactor implementation, or
you have simply recorded the current behaviour and proved nothing:

    WEBSENTINEL_UPDATE_REQUEST_VIEW_GOLDEN=1 pytest tests/test_request_view_equivalence.py
"""

import json
import os

import pytest

from database.models import db
from proxy_app import create_app

GOLDEN_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "fixtures",
    "request_view_golden.json",
)

# Each fixture is a real request driven through the app. `path` may include
# a query string. `body` is sent verbatim; bytes are sent as bytes.
FIXTURES = [
    {
        "name": "get_simple_query",
        "method": "GET",
        "path": "/search?q=hello&page=2",
        "body": b"",
        "headers": {"User-Agent": "golden-agent/1.0", "Accept": "text/html"},
    },
    {
        "name": "get_no_query_no_body",
        "method": "GET",
        "path": "/health",
        "body": b"",
        "headers": {"User-Agent": "golden-agent/1.0"},
    },
    {
        "name": "get_trailing_ampersand",
        "method": "GET",
        "path": "/search?q=hi&",
        "body": b"",
        "headers": {"User-Agent": "golden-agent/1.0"},
    },
    {
        "name": "get_duplicate_keys",
        "method": "GET",
        "path": "/item?id=1&id=2&id=3",
        "body": b"",
        "headers": {"User-Agent": "golden-agent/1.0"},
    },
    {
        "name": "get_percent_encoded_path",
        "method": "GET",
        "path": "/files/a%20b/%E2%9C%93/report.pdf",
        "body": b"",
        "headers": {"User-Agent": "golden-agent/1.0"},
    },
    {
        "name": "get_raw_utf8_path",
        "method": "GET",
        "path": "/caf\u00e9/men\u00fc",
        "body": b"",
        "headers": {"User-Agent": "golden-agent/1.0"},
    },
    {
        "name": "post_form_body",
        "method": "POST",
        "path": "/login",
        "body": b"username=admin&password=hunter2",
        "headers": {
            "User-Agent": "golden-agent/1.0",
            "Content-Type": "application/x-www-form-urlencoded",
        },
    },
    {
        "name": "post_json_body",
        "method": "POST",
        "path": "/api/items",
        "body": b'{"name": "widget", "qty": 3}',
        "headers": {
            "User-Agent": "golden-agent/1.0",
            "Content-Type": "application/json",
        },
    },
    {
        "name": "post_query_and_body_both",
        "method": "POST",
        "path": "/api/items?trace=1&verbose=true",
        "body": b'{"name": "gadget"}',
        "headers": {
            "User-Agent": "golden-agent/1.0",
            "Content-Type": "application/json",
        },
    },
    {
        "name": "post_whitespace_only_body",
        "method": "POST",
        "path": "/api/ping",
        "body": b"   \n\t  ",
        "headers": {
            "User-Agent": "golden-agent/1.0",
            "Content-Type": "text/plain",
        },
    },
    {
        "name": "post_invalid_utf8_body",
        "method": "POST",
        "path": "/api/upload",
        "body": b"prefix-\xff\xfe-\x80suffix",
        "headers": {
            "User-Agent": "golden-agent/1.0",
            "Content-Type": "application/octet-stream",
        },
    },
    {
        "name": "post_binary_body",
        "method": "POST",
        "path": "/api/blob",
        "body": bytes(range(256)),
        "headers": {
            "User-Agent": "golden-agent/1.0",
            "Content-Type": "application/octet-stream",
        },
    },
    {
        "name": "post_multipart_body",
        "method": "POST",
        "path": "/api/upload",
        "body": (
            b"--BOUNDARY\r\n"
            b'Content-Disposition: form-data; name="field"\r\n\r\n'
            b"value\r\n"
            b"--BOUNDARY--\r\n"
        ),
        "headers": {
            "User-Agent": "golden-agent/1.0",
            "Content-Type": "multipart/form-data; boundary=BOUNDARY",
        },
    },
    {
        "name": "put_long_body",
        "method": "PUT",
        "path": "/api/blob/1",
        "body": b"A" * 9000,
        "headers": {
            "User-Agent": "golden-agent/1.0",
            "Content-Type": "text/plain",
        },
    },
    {
        "name": "delete_no_body",
        "method": "DELETE",
        "path": "/api/items/7",
        "body": b"",
        "headers": {"User-Agent": "golden-agent/1.0"},
    },
    {
        "name": "get_many_headers",
        "method": "GET",
        "path": "/dashboard",
        "body": b"",
        "headers": {
            "User-Agent": "golden-agent/1.0",
            "Accept": "text/html",
            "Accept-Language": "en-GB,en;q=0.9",
            "X-Forwarded-For": "203.0.113.9",
            "Cookie": "session=abc123",
        },
    },
]


class _FakeUpstreamResponse:
    """Stands in for the upstream response so the test needs no network."""

    status_code = 200
    content = b"ok"
    raw = type("_Raw", (), {"headers": {"Content-Type": "text/plain"}})()


def _make_app():
    app = create_app(
        database_uri="sqlite:///:memory:",
        target_url="http://127.0.0.1:9000",
    )
    with app.app_context():
        db.create_all()
    return app


def _capture_data_dicts(monkeypatch, app):
    """Drive every fixture through the proxy and record the `data` dict the
    detection engine receives, exactly as the pre-refactor code built it.

    The proxy route calls run_pre_forward_detectors(data) with the dict as
    its only positional argument, so recording that argument captures the
    real production value. Fixtures are driven one at a time so each
    recording can be attributed unambiguously.
    """
    import proxy_app

    monkeypatch.setattr(
        proxy_app.upstream_requests, "request", lambda **kw: _FakeUpstreamResponse()
    )

    client = app.test_client()
    captured = {}
    for fixture in FIXTURES:
        seen = []

        def _record(data, seen=seen):
            seen.append(data)
            return []

        monkeypatch.setattr(proxy_app, "run_pre_forward_detectors", _record)
        client.open(
            fixture["path"],
            method=fixture["method"],
            data=fixture["body"],
            headers=fixture["headers"],
        )
        assert len(seen) == 1, (
            f"fixture {fixture['name']} produced {len(seen)} inspections, expected 1"
        )
        captured[fixture["name"]] = seen[0]

    return captured


@pytest.fixture
def golden():
    with open(GOLDEN_PATH, "r", encoding="utf-8") as handle:
        return json.load(handle)


class TestRequestViewGoldenEquivalence:
    def test_legacy_data_matches_pre_refactor_golden(self, monkeypatch, golden):
        app = _make_app()
        captured = _capture_data_dicts(monkeypatch, app)

        expected = {case["name"]: case["data"] for case in golden["cases"]}
        assert set(captured) == set(expected), (
            "fixture set drifted from the golden file — regenerate deliberately, "
            "never silently"
        )

        mismatches = []
        for name in sorted(expected):
            if captured[name] != expected[name]:
                mismatches.append(
                    f"\n  {name}:\n"
                    f"    expected: {json.dumps(expected[name], sort_keys=True)}\n"
                    f"    actual  : {json.dumps(captured[name], sort_keys=True)}"
                )
        assert not mismatches, "legacy_data() drifted from pre-refactor:" + "".join(
            mismatches
        )

    def test_payload_join_edge_cases(self, monkeypatch):
        """The `f"{query} {body}".strip()` join has three edge cases the
        golden file pins, asserted directly so a future refactor cannot
        reintroduce a stray space or a dropped body."""
        from utils.request_view import RequestView

        def _payload(query, body):
            return RequestView(
                ip="1.1.1.1", method="POST", path_text="/x",
                query_bytes=query, body_bytes=body,
                headers={}, user_agent="",
            ).legacy_data()["payload"]

        assert _payload(b"", b"") == ""
        assert _payload(b"", b"body") == "body"
        assert _payload(b"a=1", b"") == "a=1"
        assert _payload(b"a=1", b"b=2") == "a=1 b=2"
        # Invalid UTF-8 is dropped, not replaced, by errors="ignore".
        assert _payload(b"", b"pre-\xff-post") == "pre--post"

    def test_legacy_keys_are_exactly_the_six_original_keys(self):
        from utils.request_view import LEGACY_KEYS

        assert LEGACY_KEYS == ("ip", "method", "url", "headers", "payload", "user_agent")

    def test_regions_exposes_no_declared_fields(self):
        from utils.request_view import RequestView

        view = RequestView(
            ip="1.2.3.4",
            method="POST",
            path_text="/x",
            query_bytes=b"a=1",
            body_bytes=b"b=2",
            headers={"User-Agent": "u"},
            user_agent="u",
        )
        assert set(view.regions()) == {"path_text", "query_bytes", "body_bytes"}
        # Headers and method are client-declared, hence attacker-switchable,
        # hence excluded from the feature surface.
        assert "headers" not in view.regions()
        assert "method" not in view.regions()


@pytest.mark.skipif(
    os.environ.get("WEBSENTINEL_UPDATE_REQUEST_VIEW_GOLDEN") != "1",
    reason="regeneration must be requested explicitly",
)
def test_regenerate_golden(monkeypatch):
    """Regenerate the fixture. ONLY meaningful while run against the
    pre-refactor implementation — afterwards it just records current
    behaviour and stops being a guard. See the module docstring."""
    import importlib.metadata as importlib_metadata

    app = _make_app()
    captured = _capture_data_dicts(monkeypatch, app)
    werkzeug_version = importlib_metadata.version("werkzeug")
    document = {
        "_warning": (
            "Captured from the PRE-refactor inspect_request(). Generated with "
            f"Werkzeug {werkzeug_version}, which requirements.txt pins "
            "exactly. If this test fails after a dependency bump, that is the "
            "point: the observable request view changed."
        ),
        "werkzeug_version": werkzeug_version,
        "cases": [
            {"name": fixture["name"], "data": captured[fixture["name"]]}
            for fixture in FIXTURES
        ],
    }
    os.makedirs(os.path.dirname(GOLDEN_PATH), exist_ok=True)
    with open(GOLDEN_PATH, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, sort_keys=True, ensure_ascii=False)
        handle.write("\n")
