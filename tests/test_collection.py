"""Tests de fusion des résultats NVD, FIRST EPSS et CISA KEV."""

from contextlib import contextmanager
from unittest.mock import patch

import pytest

from vuln_prioritizer.collection import collect_and_merge_vulnerability
from vuln_prioritizer.normalization import normalize_vulnerability
from vuln_prioritizer.prioritization import prioritize_vulnerability


def _valid_collector_results(in_kev=False):
    """Construit des réponses déterministes au format réel des collecteurs."""
    return {
        "cve_id": "CVE-2024-3094",
        "description": "Description de test",
        "cvss_version": "4.0",
        "cvss_score": 8.4,
        "in_kev": None,
        "epss": None,
        "published": "2024-03-29T00:00:00.000",
        "last_modified": "2024-03-30T00:00:00.000",
        "collected_at": "2024-04-01T10:00:00+00:00",
        "sources": ["NVD"],
        "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-3094",
    }, {
        "cve_id": "CVE-2024-3094",
        "epss": 0.15,
        "epss_percentile": 0.80,
        "epss_date": "2024-04-01",
        "collected_at": "2024-04-01T10:01:00+00:00",
        "sources": ["FIRST EPSS"],
        "epss_url": "https://api.first.org/epss/?cve=CVE-2024-3094",
    }, {
        "cve_id": "CVE-2024-3094",
        "in_kev": in_kev,
        "kev_date_added": "2024-03-30" if in_kev else None,
        "kev_vendor": "Example vendor" if in_kev else None,
        "kev_product": "Example product" if in_kev else None,
        "collected_at": "2024-04-01T10:02:00+00:00",
        "sources": ["CISA KEV"],
        "kev_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    }


@contextmanager
def _mock_collectors(nvd_result, epss_result, kev_result, failed_source=None):
    """Simule les trois fonctions de collecte sans accès réseau."""
    targets = {
        "nvd": "vuln_prioritizer.collection.fetch_nvd_cve",
        "epss": "vuln_prioritizer.collection.fetch_epss_score",
        "kev": "vuln_prioritizer.collection.fetch_kev_status",
    }
    results = {"nvd": nvd_result, "epss": epss_result, "kev": kev_result}
    patchers = []

    for source, target in targets.items():
        if source == failed_source:
            patchers.append(
                patch(target, side_effect=RuntimeError("source indisponible"))
            )
        else:
            patchers.append(patch(target, return_value=results[source]))

    with patchers[0], patchers[1], patchers[2]:
        yield


def test_collect_and_merge_combines_all_three_sources():
    """Les champs utiles des trois réponses sont réunis sans perdre leur source."""
    nvd, epss, kev = _valid_collector_results(in_kev=False)

    with _mock_collectors(nvd, epss, kev):
        merged = collect_and_merge_vulnerability("CVE-2024-3094")

    assert merged["cve_id"] == "CVE-2024-3094"
    assert merged["description"] == "Description de test"
    assert merged["published"] == "2024-03-29T00:00:00.000"
    assert merged["last_modified"] == "2024-03-30T00:00:00.000"
    assert merged["epss_percentile"] == 0.80
    assert merged["epss_date"] == "2024-04-01"
    assert merged["kev_date_added"] is None
    assert merged["kev_vendor"] is None
    assert merged["kev_product"] is None
    assert merged["sources"]["NVD"]["url"] == nvd["nvd_url"]
    assert merged["sources"]["FIRST EPSS"]["url"] == epss["epss_url"]
    assert merged["sources"]["CISA KEV"]["url"] == kev["kev_url"]
    assert set(merged["sources"]) == {"NVD", "FIRST EPSS", "CISA KEV"}
    assert merged["collected_at"] == "2024-04-01T10:02:00+00:00"


def test_collect_and_merge_maps_epss_to_normalized_key_and_prioritizes():
    """Le score EPSS fusionné est utilisable par la normalisation et la priorité."""
    nvd, epss, kev = _valid_collector_results(in_kev=False)

    with _mock_collectors(nvd, epss, kev):
        merged = collect_and_merge_vulnerability("CVE-2024-3094")

    assert merged["epss_score"] == 0.15
    normalized = normalize_vulnerability(merged)
    assert normalized["epss_score"] == 0.15
    assert normalized["cvss_version"] == "4.0"
    assert normalized["cvss_score"] == 8.4
    assert normalized["in_kev"] is False
    assert set(normalized["sources"]) == {"NVD", "FIRST EPSS", "CISA KEV"}
    assert prioritize_vulnerability(normalized)["priority"] == "P2"


def test_collect_and_merge_preserves_missing_cvss_and_epSS_values():
    """Les données CVSS 4.0 et EPSS absentes restent None."""
    nvd, epss, kev = _valid_collector_results(in_kev=False)
    nvd["cvss_version"] = None
    nvd["cvss_score"] = None
    epss["epss"] = None

    with _mock_collectors(nvd, epss, kev):
        merged = collect_and_merge_vulnerability("CVE-2024-3094")

    normalized = normalize_vulnerability(merged)
    assert normalized["cvss_version"] is None
    assert normalized["cvss_score"] is None
    assert normalized["epss_score"] is None
    assert normalized["in_kev"] is False
    assert prioritize_vulnerability(normalized)["priority"] == "Données insuffisantes"


@pytest.mark.parametrize(
    ("in_kev", "expected_priority"),
    [(True, "P1"), (False, "P2")],
)
def test_collect_and_merge_preserves_confirmed_kev_status(in_kev, expected_priority):
    """Le statut KEV confirmé donne P1 ou conserve False sans le confondre."""
    nvd, epss, kev = _valid_collector_results(in_kev=in_kev)

    with _mock_collectors(nvd, epss, kev):
        merged = collect_and_merge_vulnerability("CVE-2024-3094")

    normalized = normalize_vulnerability(merged)
    assert normalized["in_kev"] is in_kev
    assert prioritize_vulnerability(normalized)["priority"] == expected_priority


@pytest.mark.parametrize(
    ("failed_source", "expected_field"),
    [
        ("nvd", "cvss_score"),
        ("epss", "epss_score"),
        ("kev", "in_kev"),
    ],
)
def test_collect_and_merge_marks_source_error_without_negative_fallback(
    failed_source, expected_field
):
    """Une erreur source est visible et ne devient pas un faux score/statut."""
    nvd, epss, kev = _valid_collector_results(in_kev=False)
    with _mock_collectors(nvd, epss, kev, failed_source=failed_source):
        merged = collect_and_merge_vulnerability("CVE-2024-3094")

    source_name = {
        "nvd": "NVD",
        "epss": "FIRST EPSS",
        "kev": "CISA KEV",
    }[failed_source]
    normalized = normalize_vulnerability(merged)

    assert merged["sources"][source_name]["status"] == "error"
    assert merged["sources"][source_name]["error"] == "source indisponible"
    assert normalized[expected_field] is None
    if failed_source == "kev":
        assert normalized["in_kev"] is None


@pytest.mark.parametrize(
    ("failed_source", "expected_field", "source_name"),
    [
        ("nvd", "cvss_score", "NVD"),
        ("epss", "epss_score", "FIRST EPSS"),
        ("kev", "in_kev", "CISA KEV"),
    ],
)
def test_collect_and_merge_rejects_results_for_another_cve(
    failed_source, expected_field, source_name
):
    """Une réponse associée à une autre CVE est écartée et signalée."""
    nvd, epss, kev = _valid_collector_results(in_kev=False)
    results = {"nvd": nvd, "epss": epss, "kev": kev}
    results[failed_source]["cve_id"] = "CVE-2023-1111"

    with _mock_collectors(nvd, epss, kev):
        merged = collect_and_merge_vulnerability("CVE-2024-3094")

    normalized = normalize_vulnerability(merged)
    source_details = merged["sources"][source_name]

    assert merged["cve_id"] == "CVE-2024-3094"
    assert source_details["status"] == "error"
    assert "CVE-2023-1111" in source_details["error"]
    assert normalized[expected_field] is None
    if failed_source == "kev":
        assert normalized["in_kev"] is None


def test_normalization_preserves_collection_error_details():
    """Les détails d'échec par source restent présents après normalisation."""
    nvd, epss, kev = _valid_collector_results(in_kev=False)

    with _mock_collectors(nvd, epss, kev, failed_source="kev"):
        merged = collect_and_merge_vulnerability("CVE-2024-3094")

    normalized = normalize_vulnerability(merged)

    assert normalized["sources"]["CISA KEV"]["status"] == "error"
    assert (
        normalized["sources"]["CISA KEV"]["error"]
        == "source indisponible"
    )
