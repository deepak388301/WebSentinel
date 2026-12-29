"""CVSS v3.1 base-score helpers and indicative WebSentinel mappings."""

from decimal import Decimal, InvalidOperation, ROUND_CEILING, localcontext
import re


_METRIC_PATTERN = re.compile(
    r"^AV:([NALP])/AC:([LH])/PR:([NLH])/UI:([NR])/S:([UC])/"
    r"C:([HLN])/I:([HLN])/A:([HLN])$"
)

_AV = {"N": Decimal("0.85"), "A": Decimal("0.62"), "L": Decimal("0.55"), "P": Decimal("0.2")}
_AC = {"L": Decimal("0.77"), "H": Decimal("0.44")}
_UI = {"N": Decimal("0.85"), "R": Decimal("0.62")}
_CIA = {"H": Decimal("0.56"), "L": Decimal("0.22"), "N": Decimal("0")}
_PR_UNCHANGED = {"N": Decimal("0.85"), "L": Decimal("0.62"), "H": Decimal("0.27")}
_PR_CHANGED = {"N": Decimal("0.85"), "L": Decimal("0.68"), "H": Decimal("0.5")}

_FALLBACK_VECTOR = "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
_DEFAULTS = {
    "SQL Injection": (
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Assumes unauthenticated remote SQL injection could disclose or modify protected-application data and affect availability. Detection alone does not confirm exploitability or these impacts.",
    ),
    "Cross-Site Scripting (XSS)": (
        "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "Assumes a victim must visit attacker-controlled content and that successful script execution affects a different security authority. Detection alone does not confirm execution or impact.",
    ),
    "Command Injection": (
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Assumes unauthenticated remote command execution on the protected application host with high confidentiality, integrity, and availability impact. Detection alone does not confirm execution.",
    ),
    "Path Traversal": (
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Assumes unauthenticated remote traversal can read sensitive files on the protected application. Detection alone does not confirm file access.",
    ),
    "SSRF": (
        "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
        "Assumes unauthenticated server-side requests can reach a separate security authority and expose sensitive data, with limited integrity impact. Reachability and impact require validation.",
    ),
    "XXE": (
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "Assumes unauthenticated XML external-entity processing can disclose local data and has limited integrity impact. Detection alone does not confirm entity resolution.",
    ),
    "Brute Force": (
        "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "Assumes a remote attacker can overcome authentication protections and gain an account with high confidentiality and integrity impact. Detection alone does not establish a successful login.",
    ),
    "Open Redirect": (
        "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "Assumes a victim follows a crafted redirect that enables limited cross-authority confidentiality or integrity impact. Detection alone does not confirm a vulnerable redirect.",
    ),
    "NoSQL Injection": (
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Assumes unauthenticated remote NoSQL injection could disclose or modify protected-application data and affect availability. Detection alone does not confirm exploitability or these impacts.",
    ),
    "Directory Enumeration": (
        "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Assumes unauthenticated remote enumeration exposes low-sensitivity information. Detection alone does not establish that sensitive resources were accessible.",
    ),
}

_DEFAULT_IMPACTS = {
    "SQL Injection": "Potential unauthorized disclosure or modification of application data.",
    "Cross-Site Scripting (XSS)": "Potential script execution in a victim's browser under the affected site's authority.",
    "Command Injection": "Potential unauthorized command execution on the protected application host.",
    "Path Traversal": "Potential unauthorized access to files outside the intended application directory.",
    "SSRF": "Potential server-side access to internal or otherwise restricted services.",
    "XXE": "Potential disclosure of local or remote resources through XML entity processing.",
    "Brute Force": "Potential account compromise if authentication protections are insufficient.",
    "Open Redirect": "Potential redirection of a user to an attacker-controlled destination.",
    "NoSQL Injection": "Potential unauthorized disclosure or modification of application data.",
    "Directory Enumeration": "Potential disclosure of resource names and application structure.",
}


def _roundup(value):
    """Apply the CVSS Roundup function without binary-float boundary errors."""
    return float(Decimal(str(value)).quantize(Decimal("0.1"), rounding=ROUND_CEILING))


def _parse_vector(vector):
    if not isinstance(vector, str):
        raise ValueError("CVSS v3.1 vector must be a string")
    match = _METRIC_PATTERN.fullmatch(vector)
    if match is None:
        raise ValueError("Invalid CVSS v3.1 base vector")
    return match.groups()


def score_vector(vector):
    """Return the CVSS v3.1 base score for a canonical base metric vector."""
    av, ac, pr, ui, scope, confidentiality, integrity, availability = _parse_vector(vector)

    with localcontext() as context:
        context.prec = 40
        one = Decimal("1")
        iss = one - (
            (one - _CIA[confidentiality])
            * (one - _CIA[integrity])
            * (one - _CIA[availability])
        )
        if scope == "U":
            impact = Decimal("6.42") * iss
            privilege_required = _PR_UNCHANGED[pr]
        else:
            impact = Decimal("7.52") * (iss - Decimal("0.029")) - (
                Decimal("3.25") * (iss - Decimal("0.02")) ** 15
            )
            privilege_required = _PR_CHANGED[pr]

        if impact <= 0:
            return 0.0

        exploitability = (
            Decimal("8.22") * _AV[av] * _AC[ac] * privilege_required * _UI[ui]
        )
        if scope == "U":
            base_score = min(impact + exploitability, Decimal("10"))
        else:
            base_score = min(
                Decimal("1.08") * (impact + exploitability), Decimal("10")
            )
        return _roundup(base_score)


def severity_from_score(score):
    """Map a CVSS base score to its v3.1 severity rating."""
    try:
        value = Decimal(str(score))
    except (InvalidOperation, TypeError, ValueError) as exc:
        raise ValueError("CVSS score must be a number from 0.0 to 10.0") from exc
    if not value.is_finite() or value < 0 or value > 10:
        raise ValueError("CVSS score must be a number from 0.0 to 10.0")
    if value == 0:
        return "None"
    if value < 4:
        return "Low"
    if value < 7:
        return "Medium"
    if value < 9:
        return "High"
    return "Critical"


def default_cvss_for(attack_type):
    """Return (vector, score, rationale) for an indicative attack-type profile."""
    vector, rationale = _DEFAULTS.get(
        attack_type,
        (
            _FALLBACK_VECTOR,
            "Fallback low-impact profile used because this attack type has no specific mapping. The detector alert is not a confirmed vulnerability; validate the affected system and metrics before using this estimate.",
        ),
    )
    return vector, score_vector(vector), rationale


def potential_impact_for(attack_type):
    """Describe a potential impact without treating a detector alert as proof."""
    return _DEFAULT_IMPACTS.get(
        attack_type,
        "Potential impact is unknown; validate the affected system and observed behavior.",
    )
