"""Tests unitaires des collecteurs NVD, FIRST EPSS et CISA KEV."""

from unittest.mock import Mock, patch

import pytest
import requests

from vuln_prioritizer.collectors.epss import fetch_epss_score
from vuln_prioritizer.collectors.kev import fetch_kev_status
from vuln_prioritizer.collectors.nvd import fetch_nvd_cve


def _json_response(payload):
    """Crée une réponse HTTP simulée contenant un payload JSON."""
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = payload
    return response


def _valid_nvd_payload(metrics):
    """Construit la structure NVD minimale utilisée par le collecteur."""
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-3094",
                    "metrics": metrics,
                    "descriptions": [
                        {"lang": "en", "value": "Example description"}
                    ],
                    "published": "2024-03-29T00:00:00.000",
                    "lastModified": "2024-03-30T00:00:00.000",
                }
            }
        ]
    }


def test_fetch_nvd_cve_returns_cvss_40_and_expected_fields():
    """Le collecteur NVD extrait la version 4.0 et retourne ses champs attendus."""
    payload = _valid_nvd_payload(
        {
            "cvssMetricV40": [
                {"cvssData": {"version": "4.0", "baseScore": 8.8}}
            ]
        }
    )

    with patch(
        "vuln_prioritizer.collectors.nvd.requests.get",
        return_value=_json_response(payload),
    ) as mock_get:
        result = fetch_nvd_cve("CVE-2024-3094")

    assert set(result) == {
        "cve_id",
        "description",
        "cvss_version",
        "cvss_score",
        "in_kev",
        "epss",
        "published",
        "last_modified",
        "collected_at",
        "sources",
        "nvd_url",
    }
    assert result["cve_id"] == "CVE-2024-3094"
    assert result["cvss_version"] == "4.0"
    assert result["cvss_score"] == 8.8
    assert result["in_kev"] is None
    assert result["epss"] is None
    assert result["sources"] == ["NVD"]
    assert result["nvd_url"].endswith("/CVE-2024-3094")
    mock_get.assert_called_once()


def test_fetch_nvd_cve_does_not_substitute_cvss_31():
    """Un score 3.1 seul ne doit pas être présenté comme un score 4.0."""
    payload = _valid_nvd_payload(
        {
            "cvssMetricV31": [
                {"cvssData": {"version": "3.1", "baseScore": 9.8}}
            ]
        }
    )

    with patch(
        "vuln_prioritizer.collectors.nvd.requests.get",
        return_value=_json_response(payload),
    ):
        result = fetch_nvd_cve("CVE-2024-3094")

    assert result["cvss_version"] is None
    assert result["cvss_score"] is None


def test_fetch_epss_score_returns_score_percentile_and_expected_fields():
    """Le collecteur EPSS convertit score et percentile en nombres."""
    payload = {
        "data": [
            {
                "cve": "CVE-2024-3094",
                "epss": "0.42",
                "percentile": "0.91",
                "date": "2024-04-01",
            }
        ]
    }

    with patch(
        "vuln_prioritizer.collectors.epss.requests.get",
        return_value=_json_response(payload),
    ) as mock_get:
        result = fetch_epss_score("CVE-2024-3094")

    assert set(result) == {
        "cve_id",
        "epss",
        "epss_percentile",
        "epss_date",
        "collected_at",
        "sources",
        "epss_url",
    }
    assert result["cve_id"] == "CVE-2024-3094"
    assert result["epss"] == 0.42
    assert result["epss_percentile"] == 0.91
    assert result["epss_date"] == "2024-04-01"
    assert result["sources"] == ["FIRST EPSS"]
    assert result["epss_url"].endswith("cve=CVE-2024-3094")
    mock_get.assert_called_once()


@pytest.mark.parametrize("score", ["-0.01", "1.01"])
def test_fetch_epss_score_rejects_scores_outside_zero_to_one(score):
    """Un score EPSS hors de [0, 1] est rejeté."""
    payload = {"data": [{"epss": score, "percentile": "0.5"}]}

    with patch(
        "vuln_prioritizer.collectors.epss.requests.get",
        return_value=_json_response(payload),
    ):
        with pytest.raises(ValueError, match="hors limites"):
            fetch_epss_score("CVE-2024-3094")


def test_fetch_kev_status_returns_true_and_catalogue_metadata():
    """Une entrée correspondante du catalogue confirme le statut KEV."""
    payload = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2024-3094",
                "dateAdded": "2024-04-01",
                "vendorProject": "Example vendor",
                "product": "Example product",
            }
        ]
    }

    with patch(
        "vuln_prioritizer.collectors.kev.requests.get",
        return_value=_json_response(payload),
    ) as mock_get:
        result = fetch_kev_status("CVE-2024-3094")

    assert set(result) == {
        "cve_id",
        "in_kev",
        "kev_date_added",
        "kev_vendor",
        "kev_product",
        "collected_at",
        "sources",
        "kev_url",
    }
    assert result["in_kev"] is True
    assert result["kev_date_added"] == "2024-04-01"
    assert result["kev_vendor"] == "Example vendor"
    assert result["kev_product"] == "Example product"
    assert result["sources"] == ["CISA KEV"]
    mock_get.assert_called_once()


def test_fetch_kev_status_returns_false_for_valid_catalogue_without_cve():
    """Une CVE absente d'un catalogue KEV bien formé retourne False."""
    payload = {
        "vulnerabilities": [
            {"cveID": "CVE-2023-1111", "dateAdded": "2023-01-01"}
        ]
    }

    with patch(
        "vuln_prioritizer.collectors.kev.requests.get",
        return_value=_json_response(payload),
    ):
        result = fetch_kev_status("CVE-2024-3094")

    assert result["in_kev"] is False
    assert result["kev_date_added"] is None
    assert result["kev_vendor"] is None
    assert result["kev_product"] is None


@pytest.mark.parametrize(
    ("target", "collector"),
    [
        ("vuln_prioritizer.collectors.nvd.requests.get", fetch_nvd_cve),
        ("vuln_prioritizer.collectors.epss.requests.get", fetch_epss_score),
        ("vuln_prioritizer.collectors.kev.requests.get", fetch_kev_status),
    ],
)
def test_collectors_report_network_errors(target, collector):
    """Chaque collecteur expose explicitement une erreur réseau."""
    with patch(target, side_effect=requests.ConnectionError("network unavailable")):
        with pytest.raises(RuntimeError, match="Erreur de communication"):
            collector("CVE-2024-3094")


@pytest.mark.parametrize(
    ("target", "collector"),
    [
        ("vuln_prioritizer.collectors.nvd.requests.get", fetch_nvd_cve),
        ("vuln_prioritizer.collectors.epss.requests.get", fetch_epss_score),
        ("vuln_prioritizer.collectors.kev.requests.get", fetch_kev_status),
    ],
)
def test_collectors_report_invalid_json(target, collector):
    """Chaque collecteur signale une réponse dont le JSON ne peut pas être lu."""
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.side_effect = ValueError("invalid JSON")

    with patch(target, return_value=response):
        with pytest.raises(RuntimeError, match="JSON"):
            collector("CVE-2024-3094")


@pytest.mark.parametrize(
    ("target", "collector"),
    [
        ("vuln_prioritizer.collectors.nvd.requests.get", fetch_nvd_cve),
        ("vuln_prioritizer.collectors.epss.requests.get", fetch_epss_score),
        ("vuln_prioritizer.collectors.kev.requests.get", fetch_kev_status),
    ],
)
def test_collectors_report_requests_json_decode_errors(target, collector):
    """L'exception JSON réelle de Requests n'est pas traitée comme erreur réseau."""
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "invalid JSON", "", 0
    )

    with patch(target, return_value=response):
        with pytest.raises(RuntimeError, match="JSON"):
            collector("CVE-2024-3094")


@pytest.mark.parametrize(
    ("target", "collector"),
    [
        ("vuln_prioritizer.collectors.nvd.requests.get", fetch_nvd_cve),
        ("vuln_prioritizer.collectors.epss.requests.get", fetch_epss_score),
        ("vuln_prioritizer.collectors.kev.requests.get", fetch_kev_status),
    ],
)
def test_collectors_reject_invalid_cve_before_request(target, collector):
    """Un identifiant invalide est rejeté sans appeler l'API."""
    with patch(target) as mock_get:
        with pytest.raises(ValueError, match="Identifiant CVE invalide"):
            collector("not-a-cve")

    mock_get.assert_not_called()


@pytest.mark.parametrize(
    ("target", "collector", "malformed_payload"),
    [
        (
            "vuln_prioritizer.collectors.nvd.requests.get",
            fetch_nvd_cve,
            {"vulnerabilities": [{"cve": None}]},
        ),
        (
            "vuln_prioritizer.collectors.epss.requests.get",
            fetch_epss_score,
            {"data": [{}]},
        ),
        (
            "vuln_prioritizer.collectors.kev.requests.get",
            fetch_kev_status,
            {"vulnerabilities": [None]},
        ),
    ],
)
def test_collectors_report_structurally_malformed_json(
    target, collector, malformed_payload
):
    """Une structure JSON incorrecte est signalée comme erreur de réponse."""
    with patch(target, return_value=_json_response(malformed_payload)):
        with pytest.raises(RuntimeError):
            collector("CVE-2024-3094")
