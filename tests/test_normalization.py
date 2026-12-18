"""Tests de normalisation et de conservation de la provenance."""

from datetime import datetime

import pytest

from vuln_prioritizer.normalization import normalize_vulnerability


def test_normalize_vulnerability_normalizes_cve_and_preserves_fields():
    """L'identifiant est normalisé et les scores/provenances sont conservés."""
    collected_at = datetime(2026, 12, 15, 12, 0)
    sources = {"nvd": "https://nvd.nist.gov/vuln/detail/CVE-2024-3094"}
    raw_data = {
        "cve_id": "  cve-2024-3094 ",
        "cvss_version": "4.0",
        "cvss_score": 8.5,
        "epss_score": 0.25,
        "in_kev": True,
        "collected_at": collected_at,
        "sources": sources,
    }

    result = normalize_vulnerability(raw_data)

    assert result == {
        "cve_id": "CVE-2024-3094",
        "cvss_version": "4.0",
        "cvss_score": 8.5,
        "epss_score": 0.25,
        "in_kev": True,
        "collected_at": collected_at,
        "sources": sources,
    }
    assert result["sources"] is not sources


def test_normalize_vulnerability_preserves_cvss_31_version():
    """Un score CVSS 3.1 reste étiqueté 3.1 sans conversion implicite."""
    result = normalize_vulnerability(
        {"cvss_version": "3.1", "cvss_score": 9.8}
    )

    assert result["cvss_version"] == "3.1"
    assert result["cvss_score"] == 9.8


def test_normalize_vulnerability_keeps_missing_values_as_none():
    """Les champs absents restent None, sans score par défaut."""
    result = normalize_vulnerability({"cve_id": "CVE-2024-3094"})

    assert result == {
        "cve_id": "CVE-2024-3094",
        "cvss_version": None,
        "cvss_score": None,
        "epss_score": None,
        "in_kev": None,
        "collected_at": None,
        "sources": None,
    }


def test_normalize_vulnerability_distinguishes_false_from_unknown_kev():
    """False confirme l'absence de KEV ; None représente une information inconnue."""
    confirmed_absence = normalize_vulnerability({"in_kev": False})
    unknown = normalize_vulnerability({"in_kev": None})

    assert confirmed_absence["in_kev"] is False
    assert unknown["in_kev"] is None


@pytest.mark.parametrize("value", [-0.01, 1.01, float("nan"), float("inf")])
def test_normalize_vulnerability_rejects_epss_out_of_range_or_non_finite(value):
    """Un score EPSS hors de [0, 1] ou non fini déclenche ValueError."""
    with pytest.raises(ValueError):
        normalize_vulnerability({"epss_score": value})


@pytest.mark.parametrize("value", ["0.5", True, []])
def test_normalize_vulnerability_rejects_non_numeric_epss(value):
    """Un EPSS qui n'est pas un nombre réel déclenche TypeError."""
    with pytest.raises(TypeError):
        normalize_vulnerability({"epss_score": value})


def test_normalize_vulnerability_rejects_non_dictionary_input():
    """Une entrée qui n'est pas un dictionnaire déclenche TypeError."""
    with pytest.raises(TypeError):
        normalize_vulnerability([])
