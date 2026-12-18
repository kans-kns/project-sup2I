
"""Collecteur NVD : récupération des informations d'une CVE."""

import re
from datetime import datetime, timezone

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")


def fetch_nvd_cve(cve_id: str) -> dict:
    """Récupère les informations d'une seule CVE depuis l'API NVD."""

    if not isinstance(cve_id, str):
        raise TypeError("cve_id doit être une chaîne de caractères.")

    cve_id = cve_id.strip().upper()

    if not CVE_PATTERN.fullmatch(cve_id):
        raise ValueError(f"Identifiant CVE invalide : {cve_id}")

    try:
        response = requests.get(
            NVD_API_URL,
            params={"cveId": cve_id},
            timeout=15,
        )
        response.raise_for_status()
        data = response.json()

    except requests.exceptions.JSONDecodeError as exc:
        raise RuntimeError(
            "La réponse reçue de NVD n'est pas un JSON valide."
        ) from exc
    except requests.RequestException as exc:
        raise RuntimeError(
            f"Erreur de communication avec NVD : {exc}"
        ) from exc
    except ValueError as exc:
        raise RuntimeError(
            "La réponse reçue de NVD n'est pas un JSON valide."
        ) from exc

    vulnerabilities = data.get("vulnerabilities", [])

    if not vulnerabilities:
        raise LookupError(f"CVE introuvable dans NVD : {cve_id}")

    cve_record = vulnerabilities[0]
    if not isinstance(cve_record, dict):
        raise RuntimeError("Format inattendu de la réponse NVD.")

    cve = cve_record.get("cve", {})
    if not isinstance(cve, dict):
        raise RuntimeError("Format inattendu de la réponse NVD : CVE invalide.")

    metrics = cve.get("metrics", {})

    # On recherche uniquement le score CVSS 4.0.
    cvss_version = None
    cvss_score = None

    for metric in metrics.get("cvssMetricV40", []):
        cvss_data = metric.get("cvssData", {})

        if cvss_data.get("version") == "4.0":
            cvss_version = "4.0"
            cvss_score = cvss_data.get("baseScore")
            break

    descriptions = cve.get("descriptions", [])
    description = next(
        (
            item["value"]
            for item in descriptions
            if item.get("lang") == "en"
        ),
        descriptions[0].get("value", "") if descriptions else "",
    )

    return {
        "cve_id": cve_id,
        "description": description,
        "cvss_version": cvss_version,
        "cvss_score": cvss_score,
        "in_kev": None,
        "epss": None,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "sources": ["NVD"],
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }
