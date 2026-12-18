"""Normalisation des données et conservation de leur provenance."""

from datetime import datetime
from math import isfinite
from numbers import Real
from typing import Any, Dict


def _optional_text(raw_data: Dict[str, Any], field: str) -> Any:
    """Retourne un texte optionnel, ou signale un type incorrect."""
    value = raw_data.get(field)
    if value is not None and not isinstance(value, str):
        raise TypeError("{} doit être une chaîne ou None.".format(field))
    return value


def _optional_score(
    raw_data: Dict[str, Any], field: str, maximum: float
) -> Any:
    """Valide un score numérique optionnel sans remplacer une absence par zéro."""
    value = raw_data.get(field)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, Real):
        raise TypeError("{} doit être un nombre ou None.".format(field))
    if not isfinite(value) or not 0 <= value <= maximum:
        raise ValueError(
            "{} doit être compris entre 0 et {}.".format(field, maximum)
        )
    return value


def normalize_vulnerability(raw_data: Dict[str, Any]) -> Dict[str, Any]:
    """Retourne une vulnérabilité dans une structure normalisée.

    Les champs absents (ou explicitement égaux à None) restent None, y compris
    ``in_kev`` : False signifie une absence confirmée du catalogue, tandis que
    None signifie que cette information est inconnue. ``sources`` reste None
    si le champ n'est pas fourni.

    ``cve_id`` et ``cvss_version`` doivent être des chaînes lorsqu'ils sont
    présents. L'identifiant CVE est débarrassé des espaces autour et mis en
    majuscules. La version CVSS est conservée telle quelle ; le score demeure
    séparé et aucune conversion entre versions CVSS n'est effectuée.

    Les scores CVSS et EPSS doivent être des nombres réels finis (les booléens
    sont refusés) compris respectivement entre 0 et 10 et entre 0 et 1. Une
    valeur de type incorrect provoque TypeError ; un score hors limites ou non
    fini provoque ValueError.

    ``in_kev`` doit être booléen ou None. ``collected_at`` accepte une chaîne,
    un objet datetime ou None. ``sources`` accepte une liste, un dictionnaire
    ou None ; ces informations de provenance sont conservées.

    L'entrée doit être un dictionnaire. Les clés supplémentaires sont ignorées.
    Cette fonction ne modifie pas le dictionnaire fourni.
    """
    if not isinstance(raw_data, dict):
        raise TypeError("raw_data doit être un dictionnaire.")

    cve_id = _optional_text(raw_data, "cve_id")
    if cve_id is not None:
        cve_id = cve_id.strip().upper()

    cvss_version = _optional_text(raw_data, "cvss_version")
    cvss_score = _optional_score(raw_data, "cvss_score", 10)
    epss_score = _optional_score(raw_data, "epss_score", 1)

    in_kev = raw_data.get("in_kev")
    if in_kev is not None and not isinstance(in_kev, bool):
        raise TypeError("in_kev doit être un booléen ou None.")

    collected_at = raw_data.get("collected_at")
    if collected_at is not None and not isinstance(collected_at, (str, datetime)):
        raise TypeError("collected_at doit être une chaîne, un datetime ou None.")

    sources = raw_data.get("sources")
    if sources is not None and not isinstance(sources, (list, dict)):
        raise TypeError("sources doit être une liste, un dictionnaire ou None.")
    if isinstance(sources, list):
        # Copier la liste évite que l'appelant modifie la provenance normalisée.
        sources = list(sources)
    elif isinstance(sources, dict):
        sources = dict(sources)

    return {
        "cve_id": cve_id,
        "cvss_version": cvss_version,
        "cvss_score": cvss_score,
        "epss_score": epss_score,
        "in_kev": in_kev,
        "collected_at": collected_at,
        "sources": sources,
    }