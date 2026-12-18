"""Collecte et fusion des informations des sources de vulnérabilités."""

from typing import Any, Callable, Dict, Optional, Tuple

from vuln_prioritizer.collectors.epss import fetch_epss_score
from vuln_prioritizer.collectors.kev import fetch_kev_status
from vuln_prioritizer.collectors.nvd import fetch_nvd_cve
from vuln_prioritizer.input_parser import parse_cve_input


def _collect_source(
    collector: Callable[[str], Dict[str, Any]], cve_id: str, source_name: str
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Collecte une source et refuse les données d'une autre CVE."""
    try:
        result = collector(cve_id)
    except (RuntimeError, LookupError, ValueError) as exc:
        return None, str(exc)

    if not isinstance(result, dict):
        raise TypeError("Un collecteur doit retourner un dictionnaire.")
    returned_cve_id = result.get("cve_id")
    if not isinstance(returned_cve_id, str):
        return None, "{} n'a pas retourné d'identifiant CVE valide.".format(
            source_name
        )

    valid_cves, invalid_entries = parse_cve_input(returned_cve_id)
    if invalid_entries or len(valid_cves) != 1 or valid_cves[0] != cve_id:
        return None, (
            "{} a retourné l'identifiant CVE {!r} au lieu de {}.".format(
                source_name, returned_cve_id, cve_id
            )
        )
    return result, None


def _source_details(
    result: Optional[Dict[str, Any]],
    error: Optional[str],
    url_field: str,
    metadata_fields: Tuple[str, ...],
) -> Dict[str, Any]:
    """Prépare la provenance d'une source, qu'elle ait réussi ou échoué."""
    if result is None:
        return {
            "status": "error",
            "url": None,
            "collected_at": None,
            "error": error,
        }

    metadata = {
        field: result[field]
        for field in metadata_fields
        if field in result
    }
    return {
        "status": "ok",
        "url": result.get(url_field),
        "collected_at": result.get("collected_at"),
        "metadata": metadata,
    }


def collect_and_merge_vulnerability(cve_id: str) -> Dict[str, Any]:
    """Collecte les trois sources et fusionne leurs résultats pour traitement.

    Les erreurs de collecte prévues sont conservées dans ``sources`` avec le
    statut ``error``. En particulier, un échec KEV donne ``in_kev=None`` ;
    seul un catalogue valide peut produire True ou False.

    Le score FIRST EPSS ``epss`` est exposé sous le nom ``epss_score`` attendu
    par la normalisation et la priorisation. Les champs CVSS version et score
    sont repris tels quels depuis NVD. Les informations propres à chaque source,
    dont ses URL, sa date et ses métadonnées, restent dans ``sources`` afin
    d'être conservées par ``normalize_vulnerability``.

    Les erreurs de type ou les retours inattendus des collecteurs sont
    propagés au lieu d'être convertis silencieusement en données absentes.
    """
    if not isinstance(cve_id, str):
        raise TypeError("cve_id doit être une chaîne de caractères.")

    valid_cves, invalid_entries = parse_cve_input(cve_id)
    if invalid_entries or len(valid_cves) != 1:
        raise ValueError("Un seul identifiant CVE valide est attendu.")
    normalized_cve_id = valid_cves[0]

    nvd, nvd_error = _collect_source(
        fetch_nvd_cve, normalized_cve_id, "NVD"
    )
    epss, epss_error = _collect_source(
        fetch_epss_score, normalized_cve_id, "FIRST EPSS"
    )
    kev, kev_error = _collect_source(
        fetch_kev_status, normalized_cve_id, "CISA KEV"
    )

    source_details = {
        "NVD": _source_details(
            nvd,
            nvd_error,
            "nvd_url",
            ("description", "published", "last_modified"),
        ),
        "FIRST EPSS": _source_details(
            epss,
            epss_error,
            "epss_url",
            ("epss_percentile", "epss_date"),
        ),
        "CISA KEV": _source_details(
            kev,
            kev_error,
            "kev_url",
            ("kev_date_added", "kev_vendor", "kev_product"),
        ),
    }
    collected_dates = [
        details["collected_at"]
        for details in source_details.values()
        if details["collected_at"] is not None
    ]

    return {
        "cve_id": normalized_cve_id,
        "cvss_version": nvd.get("cvss_version") if nvd else None,
        "cvss_score": nvd.get("cvss_score") if nvd else None,
        "epss_score": epss.get("epss") if epss else None,
        "in_kev": kev.get("in_kev") if kev else None,
        "collected_at": max(collected_dates) if collected_dates else None,
        "sources": source_details,
        "description": nvd.get("description") if nvd else None,
        "published": nvd.get("published") if nvd else None,
        "last_modified": nvd.get("last_modified") if nvd else None,
        "epss_percentile": epss.get("epss_percentile") if epss else None,
        "epss_date": epss.get("epss_date") if epss else None,
        "kev_date_added": kev.get("kev_date_added") if kev else None,
        "kev_vendor": kev.get("kev_vendor") if kev else None,
        "kev_product": kev.get("kev_product") if kev else None,
        "nvd_url": nvd.get("nvd_url") if nvd else None,
        "epss_url": epss.get("epss_url") if epss else None,
        "kev_url": kev.get("kev_url") if kev else None,
    }
