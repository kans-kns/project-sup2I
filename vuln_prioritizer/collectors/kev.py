
"""Collecteur CISA KEV : vérification des CVE exploitées connues."""

import re
from datetime import datetime, timezone

import requests

KEV_CATALOG_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

CVE_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")


def fetch_kev_status(cve_id: str) -> dict:
    """Vérifie si une CVE figure dans le catalogue officiel CISA KEV."""

    if not isinstance(cve_id, str):
        raise TypeError("cve_id doit être une chaîne de caractères.")

    cve_id = cve_id.strip().upper()

    if not CVE_PATTERN.fullmatch(cve_id):
        raise ValueError(f"Identifiant CVE invalide : {cve_id}")

    try:
        response = requests.get(KEV_CATALOG_URL, timeout=20)
        response.raise_for_status()
        payload = response.json()

    except requests.exceptions.JSONDecodeError as exc:
        raise RuntimeError(
            "La réponse CISA KEV n'est pas un JSON valide."
        ) from exc
    except requests.RequestException as exc:
        raise RuntimeError(
            f"Erreur de communication avec CISA KEV : {exc}"
        ) from exc
    except ValueError as exc:
        raise RuntimeError(
            "La réponse CISA KEV n'est pas un JSON valide."
        ) from exc

    vulnerabilities = payload.get("vulnerabilities")

    if not isinstance(vulnerabilities, list):
        raise RuntimeError(
            "Format inattendu du catalogue CISA KEV."
        )

    match = None
    for item in vulnerabilities:
        if not isinstance(item, dict):
            raise RuntimeError(
                "Format inattendu du catalogue CISA KEV : "
                "une vulnérabilité n'est pas un objet."
            )
        item_cve_id = item.get("cveID", "")
        if not isinstance(item_cve_id, str):
            raise RuntimeError(
                "Format inattendu du catalogue CISA KEV : identifiant invalide."
            )
        if item_cve_id.upper() == cve_id:
            match = item
            break

    return {
        "cve_id": cve_id,
        "in_kev": match is not None,
        "kev_date_added": (
            match.get("dateAdded") if match is not None else None
        ),
        "kev_vendor": (
            match.get("vendorProject") if match is not None else None
        ),
        "kev_product": (
            match.get("product") if match is not None else None
        ),
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "sources": ["CISA KEV"],
        "kev_url": (
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
        ),
    }
