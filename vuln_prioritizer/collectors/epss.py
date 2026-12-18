
"""Collecteur FIRST EPSS : récupération du score de probabilité."""

import re
from datetime import datetime, timezone

import requests

EPSS_API_URL = "https://api.first.org/data/v1/epss"
CVE_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")


def fetch_epss_score(cve_id: str) -> dict:
    """Récupère le score EPSS d'une seule CVE."""

    if not isinstance(cve_id, str):
        raise TypeError("cve_id doit être une chaîne de caractères.")

    cve_id = cve_id.strip().upper()

    if not CVE_PATTERN.fullmatch(cve_id):
        raise ValueError(f"Identifiant CVE invalide : {cve_id}")

    try:
        response = requests.get(
            EPSS_API_URL,
            params={"cve": cve_id},
            timeout=15,
        )
        response.raise_for_status()
        payload = response.json()

    except requests.exceptions.JSONDecodeError as exc:
        raise RuntimeError(
            "La réponse EPSS n'est pas un JSON valide."
        ) from exc
    except requests.RequestException as exc:
        raise RuntimeError(
            f"Erreur de communication avec EPSS : {exc}"
        ) from exc
    except ValueError as exc:
        raise RuntimeError(
            "La réponse EPSS n'est pas un JSON valide."
        ) from exc

    results = payload.get("data", [])

    if not results:
        raise LookupError(f"Aucune donnée EPSS pour {cve_id}")

    record = results[0]

    try:
        score = float(record["epss"])
    except (KeyError, TypeError, ValueError) as exc:
        raise RuntimeError(
            f"Score EPSS absent ou invalide pour {cve_id}"
        ) from exc

    if not 0.0 <= score <= 1.0:
        raise ValueError(f"Score EPSS hors limites pour {cve_id}")

    return {
        "cve_id": cve_id,
        "epss": score,
        "epss_percentile": (
            float(record["percentile"])
            if record.get("percentile") is not None
            else None
        ),
        "epss_date": record.get("date"),
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "sources": ["FIRST EPSS"],
        "epss_url": f"https://api.first.org/epss/?cve={cve_id}",
    }
