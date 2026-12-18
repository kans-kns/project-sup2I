"""Moteur de priorisation selon une politique pédagogique locale."""

from math import isfinite
from numbers import Real
from typing import Any, Dict, Optional


PRIORITY_DISPLAY_LABELS = {
    "P1": "CRITIQUE",
    "P2": "ÉLEVÉE",
    "P3": "MODÉRÉE",
    "P4": "FAIBLE",
    "Données insuffisantes": "À ÉVALUER",
}


def display_priority_label(priority: str) -> str:
    """Convertit un identifiant interne en libellé visible en français."""
    try:
        return PRIORITY_DISPLAY_LABELS[priority]
    except KeyError as exc:
        raise ValueError("Priorité inconnue : {}.".format(priority)) from exc


def _validated_score(
    vulnerability: Dict[str, Any], field: str, maximum: float
) -> Optional[Real]:
    """Valide un score facultatif et le retourne sans conversion."""
    score = vulnerability.get(field)
    if score is None:
        return None
    if isinstance(score, bool) or not isinstance(score, Real):
        raise TypeError("{} doit être un nombre ou None.".format(field))
    if not isfinite(score) or not 0 <= score <= maximum:
        raise ValueError(
            "{} doit être compris entre 0 et {}.".format(field, maximum)
        )
    return score


def prioritize_vulnerability(vulnerability: Dict[str, Any]) -> Dict[str, str]:
    """Attribue une priorité et explique les signaux utilisés.

    Les priorités sont évaluées dans l'ordre P1, P2, P3, puis P4. Seul un
    ``cvss_score`` associé à ``cvss_version == "4.0"`` est utilisé. Les scores
    absents ne sont pas assimilés à zéro ; si CVSS 4.0 et EPSS sont tous deux
    absents, le résultat affiché est « À ÉVALUER » (identifiant interne
    « Données insuffisantes »), sauf KEV confirmé.

    L'entrée doit être un dictionnaire. ``in_kev`` doit être booléen ou None,
    la version CVSS une chaîne ou None, et les scores des nombres finis dans
    leurs plages respectives (CVSS de 0 à 10, EPSS de 0 à 1). Un type incorrect
    déclenche TypeError et un score hors plage ou non fini déclenche ValueError.
    Une version CVSS autre que "4.0" est valide, mais son score n'est pas utilisé
    dans les règles CVSS.

    Retourne un dictionnaire contenant ``priority`` et ``justification``.
    Cette politique est pédagogique et locale, pas une formule officielle.
    """
    if not isinstance(vulnerability, dict):
        raise TypeError("vulnerability doit être un dictionnaire.")

    in_kev = vulnerability.get("in_kev")
    if in_kev is not None and not isinstance(in_kev, bool):
        raise TypeError("in_kev doit être un booléen ou None.")

    cvss_version = vulnerability.get("cvss_version")
    if cvss_version is not None and not isinstance(cvss_version, str):
        raise TypeError("cvss_version doit être une chaîne ou None.")

    cvss_score = _validated_score(vulnerability, "cvss_score", 10)
    epss_score = _validated_score(vulnerability, "epss_score", 1)

    # Une présence KEV confirmée est prioritaire même si les scores manquent.
    if in_kev is True:
        return {
            "priority": "P1",
            "justification": "{} — la CVE est présente dans CISA KEV.".format(
                display_priority_label("P1")
            ),
        }

    cvss_4_score = cvss_score if cvss_version == "4.0" else None
    p2_signals = []
    if epss_score is not None and epss_score >= 0.50:
        p2_signals.append("EPSS {:.2f} >= 0,50".format(epss_score))
    if cvss_4_score is not None and cvss_4_score >= 9.0:
        p2_signals.append("CVSS 4.0 {:.1f} >= 9,0".format(cvss_4_score))
    if (
        cvss_4_score is not None
        and cvss_4_score >= 8.0
        and epss_score is not None
        and epss_score >= 0.10
    ):
        p2_signals.append(
            "CVSS 4.0 {:.1f} >= 8,0 avec EPSS {:.2f} >= 0,10".format(
                cvss_4_score, epss_score
            )
        )
    if p2_signals:
        return {
            "priority": "P2",
            "justification": "{} — ".format(display_priority_label("P2"))
            + " ; ".join(p2_signals)
            + ".",
        }

    p3_signals = []
    if cvss_4_score is not None and cvss_4_score >= 7.0:
        p3_signals.append("CVSS 4.0 {:.1f} >= 7,0".format(cvss_4_score))
    if epss_score is not None and epss_score >= 0.10:
        p3_signals.append("EPSS {:.2f} >= 0,10".format(epss_score))
    if p3_signals:
        return {
            "priority": "P3",
            "justification": "{} — ".format(display_priority_label("P3"))
            + " ; ".join(p3_signals)
            + ".",
        }

    if (
        in_kev is False
        and cvss_4_score is not None
        and epss_score is not None
    ):
        return {
            "priority": "P4",
            "justification": (
                "{} — KEV confirme l'absence de la CVE dans le catalogue ; "
                "CVSS 4.0 {:.1f} et EPSS {:.2f} sont disponibles et restent "
                "sous les seuils P2/P3."
            ).format(
                display_priority_label("P4"),
                cvss_4_score,
                epss_score,
            ),
        }

    missing_signals = []
    if cvss_4_score is None:
        if cvss_version not in (None, "4.0") and cvss_score is not None:
            missing_signals.append(
                "CVSS {} n'est pas utilisé comme CVSS 4.0".format(cvss_version)
            )
        else:
            missing_signals.append("CVSS 4.0 est absent")
    if epss_score is None:
        missing_signals.append("EPSS est absent")
    if in_kev is None:
        missing_signals.append("le statut KEV est inconnu")
    elif in_kev is False and (cvss_4_score is None or epss_score is None):
        missing_signals.append(
            "l'absence de la CVE dans KEV est confirmée"
        )

    return {
        "priority": "Données insuffisantes",
        "justification": (
            "{} — ".format(display_priority_label("Données insuffisantes"))
            + " ; ".join(missing_signals)
            + "."
        ),
    }
