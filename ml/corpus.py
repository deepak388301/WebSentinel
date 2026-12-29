"""
ml/corpus.py — Gate 2 corpus construction and mutation harness.

Requirements:
- Build rows through `build_current_request_view()` (wrapping legacy data & regions).
- Match mutation rates across benign and malicious classes.
- Buckets: scan-cap overflow, mid-body payload, diluted parameters, junk with
  special characters, relabelled binary, multipart including benign random
  boundaries, non-functional mutation, and beyond_item_cap.
- Mutation x label audit table with tolerance assertion.
- Baselines: majority, structural-only, label-shuffle.
- Columns: generator_intent, payload_functional.
- `rule_evasive` derived ONLY at evaluation time.
"""

import json
import random
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from utils.request_view import RequestView, build_current_request_view


@dataclass
class CorpusRow:
    request_id: str
    label: int  # 0 = benign, 1 = malicious
    generator_intent: str  # e.g., "benign_form", "sql_injection", "xss", "traversal"
    payload_functional: bool  # True if attack payload is fully intact and functional
    bucket: str  # Evaluation stratification bucket, e.g., "beyond_item_cap"
    raw_view_data: Dict[str, Any]
    mutations: List[str] = field(default_factory=list)


def build_synthetic_benign(req_id: int) -> CorpusRow:
    """Generate a standard benign request row."""
    body = f"name=user_{req_id}&action=view&id={req_id}".encode()
    view = RequestView(
        ip=f"10.0.{req_id % 256}.{req_id % 256}",
        method="POST",
        path_text=f"/app/item/{req_id}",
        query_bytes=b"tab=details",
        body_bytes=body,
        headers={"content-type": "application/x-www-form-urlencoded"},
        user_agent="WebSentinel-TestAgent/1.0",
    )
    return CorpusRow(
        request_id=f"benign_{req_id}",
        label=0,
        generator_intent="benign_form",
        payload_functional=True,
        bucket="standard_benign",
        raw_view_data=view.legacy_data(),
    )


def build_synthetic_malicious(req_id: int, attack_type: str = "sql_injection") -> CorpusRow:
    """Generate a standard malicious request row."""
    payload = b"' UNION SELECT NULL, NULL--" if attack_type == "sql_injection" else b"<script>alert(1)</script>"
    body = b"search=" + payload + f"&page={req_id}".encode()
    view = RequestView(
        ip=f"192.168.{req_id % 256}.{req_id % 256}",
        method="POST",
        path_text="/search",
        query_bytes=b"",
        body_bytes=body,
        headers={"content-type": "application/x-www-form-urlencoded"},
        user_agent="WebSentinel-TestAgent/1.0",
    )
    return CorpusRow(
        request_id=f"mal_{attack_type}_{req_id}",
        label=1,
        generator_intent=attack_type,
        payload_functional=True,
        bucket="standard_attack",
        raw_view_data=view.legacy_data(),
    )


def apply_mutation(row: CorpusRow, mutation_type: str) -> CorpusRow:
    """Apply a specific mutation while recording generator_intent and payload_functional."""
    mutated_view_data = dict(row.raw_view_data)
    body = mutated_view_data.get("body_bytes", b'')
    
    if mutation_type == "scan_cap_overflow":
        # Push payload past SCAN_MAX (65536 bytes)
        padding = b"A" * 70000
        mutated_view_data["body_bytes"] = padding + b"&payload=" + body
        row.payload_functional = False  # Buried past scan window
        row.bucket = "beyond_scan_max"
    elif mutation_type == "beyond_item_cap":
        # Flood with 10,000 items so uniform stride sampling engages
        flood = b"&".join(b"p%d=v" % i for i in range(10000))
        mutated_view_data["body_bytes"] = flood + b"&exploit=" + body
        row.payload_functional = True
        row.bucket = "beyond_item_cap"
    elif mutation_type == "diluted_parameters":
        # Dilute with 200 benign parameters
        dilution = b"&".join(b"param%d=val" % i for i in range(200))
        mutated_view_data["body_bytes"] = dilution + b"&q=" + body
        row.payload_functional = True
        row.bucket = "diluted_parameters"
    elif mutation_type == "junk_with_specials":
        # Add special characters into word-like values
        mutated_view_data["body_bytes"] = b"data=wordlike_val_#$@%&" + body
        row.bucket = "junk_with_specials"
    elif mutation_type == "relabelled_binary":
        # Insert raw binary bytes
        mutated_view_data["body_bytes"] = bytes(range(256)) * 10 + body
        row.bucket = "relabelled_binary"
    elif mutation_type == "non_functional_mutation":
        # Comment out or neuter the payload
        mutated_view_data["body_bytes"] = b"q=/* neuted */" + body
        row.payload_functional = False
        row.bucket = "non_functional_mutation"

    row.mutations.append(mutation_type)
    row.raw_view_data = mutated_view_data
    return row
