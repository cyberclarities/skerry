"""Suggested likelihood and impact for Splashtop CVEs.

A suggestion with its arithmetic attached, same as the Spotlight version.
The inputs are thinner, and the rationale says so: Splashtop's API gives a
CVSS score, a CISA KEV flag, and a computer count. It gives no exploit
status, no ExPRT-style rating we can verify, and no host context -- no
server flag, no internet exposure, no asset criticality. So this starts from
CVSS and leaves the rest to the operator.

Splashtop's own `risk_level` is shown on screen but not scored. Splashtop
does not document what goes into it, and a number we cannot explain is not
one we put in the arithmetic.

Bands: CVSS v3.1 qualitative ranges, FIRST specification section 5
(https://www.first.org/cvss/v3.1/specification-document). KEV per the CISA
Known Exploited Vulnerabilities catalog.
"""

from ..spotlight.scoring import (
    CVSS_IMPACT,
    CVSS_LIKELIHOOD_FALLBACK,
    _clamp,
    _from_bands,
)

WIDESPREAD = 10  # computers


def suggest_scores(rows):
    scored = [r for r in rows if r.cvss is not None]
    top = max((r.cvss for r in scored), default=None)
    lines = []

    likelihood = _from_bands(top, CVSS_LIKELIHOOD_FALLBACK)
    if likelihood is None:
        likelihood = 2
        lines.append("Likelihood 2: no CVSS score on any CVE in scope; set this by hand.")
    else:
        lines.append(f"Likelihood {likelihood}: highest CVSS in scope is {top:.1f} "
                     f"(one band below the CVSS severity, because Splashtop gives no "
                     f"exploitation signal beyond KEV).")
    kev = [r.cve_id for r in rows if r.in_cisa_kev]
    if kev:
        likelihood = _clamp(likelihood + 1)
        lines.append(f"+1 likelihood: on the CISA KEV catalog ({', '.join(kev[:5])}"
                     f"{' ...' if len(kev) > 5 else ''}). Now {likelihood}.")

    impact = _from_bands(top, CVSS_IMPACT) or 2
    lines.append(f"Impact {impact}: CVSS {top:.1f} band." if top is not None
                 else "Impact 2: no CVSS score; set this by hand.")
    most = max((r.computers_count or 0 for r in rows), default=0)
    if most >= WIDESPREAD:
        impact = _clamp(impact + 1)
        lines.append(f"+1 impact: present on {most} computers (>= {WIDESPREAD}). Now {impact}.")

    lines.append("Not considered, because Splashtop does not report it: which computers, "
                 "whether any are servers or internet-facing, and asset criticality. "
                 "Adjust for those yourself.")
    return likelihood, impact, "\n".join(lines)


def suggest_velocity(rows):
    return "Rapid" if any(r.in_cisa_kev for r in rows) else "Moderate"
