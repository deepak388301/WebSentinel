import pytest

from utils.cvss import default_cvss_for, score_vector, severity_from_score


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N", 9.3),
        ("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7),
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_score_vector_uses_cvss_v31_base_metrics(vector, expected):
    assert score_vector(vector) == expected


def test_score_vector_rejects_noncanonical_or_incomplete_vectors():
    with pytest.raises(ValueError, match="Invalid CVSS v3.1 base vector"):
        score_vector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")

    with pytest.raises(ValueError, match="Invalid CVSS v3.1 base vector"):
        score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0.0, "None"),
        (0.1, "Low"),
        (3.9, "Low"),
        (4.0, "Medium"),
        (6.9, "Medium"),
        (7.0, "High"),
        (8.9, "High"),
        (9.0, "Critical"),
        (10.0, "Critical"),
    ],
)
def test_severity_from_score_uses_cvss_v31_bands(score, expected):
    assert severity_from_score(score) == expected


def test_severity_from_score_rejects_out_of_range_values():
    with pytest.raises(ValueError, match="0.0 to 10.0"):
        severity_from_score(10.1)


def test_default_cvss_for_known_and_unknown_attack_types():
    vector, score, rationale = default_cvss_for("SQL Injection")
    assert vector == "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert score == 9.8
    assert "does not confirm" in rationale

    fallback_vector, fallback_score, fallback_rationale = default_cvss_for("Other")
    assert fallback_vector == "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
    assert fallback_score == 3.7
    assert "Fallback low-impact profile" in fallback_rationale


@pytest.mark.parametrize(
    ("attack_type", "expected_score"),
    [
        ("SQL Injection", 9.8),
        ("Cross-Site Scripting (XSS)", 6.1),
        ("Command Injection", 9.8),
        ("Path Traversal", 7.5),
        ("SSRF", 9.3),
        ("XXE", 8.2),
        ("Brute Force", 7.4),
        ("Open Redirect", 6.1),
        ("NoSQL Injection", 9.8),
        ("Directory Enumeration", 5.3),
    ],
)
def test_attack_type_defaults_use_their_declared_cvss_scenario(attack_type, expected_score):
    _, score, _ = default_cvss_for(attack_type)
    assert score == expected_score
