"""
ml/dataset.py — Gate 2 dataset preparation, clustering, splitting, and baselines.

Requirements:
- Decode before normalizing for clustering keys.
- Hash-based cluster assignment, reporting cluster-size distribution and label mix.
- Baselines: majority, structural-only, label-shuffle.
- Rule-evasive derivation at evaluation time.
"""

import hashlib
from collections import Counter
from typing import Any, Dict, List, Tuple
from urllib.parse import unquote_to_bytes

from ml.corpus import CorpusRow


def normalize_payload_for_clustering(raw_bytes: bytes) -> str:
    """Decode percent-encodings first, then normalize for clustering."""
    try:
        decoded = unquote_to_bytes(raw_bytes)
    except Exception:
        decoded = raw_bytes

    text = decoded.decode("latin1", errors="ignore").lower()
    # Collapse runs of digits to '#' (no regex — the ml/ package bans `re`;
    # see tests/test_ml_no_rule_leakage.py::TestNoRegex).
    text = _collapse_digits(text)
    # Collapse whitespace runs to single spaces.
    text = _collapse_whitespace(text)
    return text


def _collapse_digits(text: str) -> str:
    """Replace every run of ASCII digits with a single '#'."""
    if not text:
        return text
    out = []
    in_digits = False
    for ch in text:
        if "0" <= ch <= "9":
            if not in_digits:
                out.append("#")
                in_digits = True
        else:
            out.append(ch)
            in_digits = False
    return "".join(out)


def _collapse_whitespace(text: str) -> str:
    """Collapse runs of any whitespace to single spaces, then strip ends."""
    return " ".join(text.split())


def get_cluster_key(row_data: Dict[str, Any]) -> str:
    """Compute cluster key combining path and decoded normalized payload."""
    path = row_data.get("path_text", "")
    body = row_data.get("body_bytes", b"")
    query = row_data.get("query_bytes", b"")
    
    norm_body = normalize_payload_for_clustering(body)
    norm_query = normalize_payload_for_clustering(query)
    
    combined = f"{path}|{norm_query}|{norm_body}"
    return hashlib.sha256(combined.encode("utf-8")).hexdigest()


def assign_clusters(rows: List[CorpusRow]) -> Tuple[Dict[str, List[CorpusRow]], Dict[str, Any]]:
    """Assign rows to clusters, returning clustered groups and distribution stats."""
    clusters: Dict[str, List[CorpusRow]] = {}
    for r in rows:
        ck = get_cluster_key(r.raw_view_data)
        clusters.setdefault(ck, []).append(r)

    cluster_sizes = [len(group) for group in clusters.values()]
    stats = {
        "total_clusters": len(clusters),
        "max_cluster_size": max(cluster_sizes) if cluster_sizes else 0,
        "mean_cluster_size": sum(cluster_sizes) / len(cluster_sizes) if cluster_sizes else 0.0,
        "cluster_size_distribution": Counter(cluster_sizes),
    }
    return clusters, stats


def derive_rule_evasive(row: CorpusRow, rule_flagged: bool) -> bool:
    """Derive `rule_evasive` strictly at evaluation time: malicious + rule missed it."""
    return row.label == 1 and not rule_flagged


class Baselines:
    """Required Gate 2 evaluation baselines."""

    @staticmethod
    def majority_baseline(train_labels: List[int], test_rows: List[CorpusRow]) -> List[int]:
        """Always predict the majority class from train."""
        maj = 1 if sum(train_labels) > len(train_labels) / 2 else 0
        return [maj for _ in test_rows]

    @staticmethod
    def structural_only_baseline(test_rows: List[CorpusRow]) -> List[int]:
        """Predict malicious if total_len or pair_count exceeds simple thresholds."""
        predictions = []
        for r in test_rows:
            body_len = len(r.raw_view_data.get("body_bytes", b""))
            # Simple structural heuristic proxy
            preds = 1 if body_len > 4000 or b"union" in r.raw_view_data.get("body_bytes", b"").lower() else 0
            predictions.append(preds)
        return predictions

    @staticmethod
    def label_shuffle_baseline(test_labels: List[int]) -> List[int]:
        """Randomly shuffle labels as a control baseline."""
        shuffled = list(test_labels)
        import random
        random.shuffle(shuffled)
        return shuffled
