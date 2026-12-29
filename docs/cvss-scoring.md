# CVSS reporting

WebSentinel stores a CVSS v3.1 base vector, score, and rationale with each newly
created incident. The score is a default scenario selected by attack type; it
does not incorporate the detector confidence, risk score, or proof that an
exploit succeeded. It is not a confirmed vulnerability rating.

The base metrics are calculated by `utils/cvss.py` using the CVSS v3.1 base
scoring equations. Unknown attack types receive a low-impact fallback profile.
If a detector supplies a vector, WebSentinel validates and scores that vector
instead of silently substituting a default.

Use the score as a triage aid only. Before reporting a vulnerability, validate
the affected software and behavior, select metrics for the actual deployment,
and reassess confidentiality, integrity, availability, scope, privileges, and
user interaction. Older incidents created before the CVSS migration remain
without a stored estimate.

The incidents dashboard and CSV/JSON exports include the vector, score,
severity band, and rationale. The VAPT Markdown export also includes potential
impact, evidence, remediation, and MITRE ATT&CK/OWASP references. Its
disclaimer distinguishes detector observations from confirmed findings. It is
available from the Incidents page or at
`/websentinel/api/incidents/export?format=vapt`.
