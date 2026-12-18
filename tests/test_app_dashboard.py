"""Tests des fonctions Pure utilisées par le tableau de bord Streamlit."""

from contextlib import nullcontext

import pandas as pd
import pytest

from app import (
    _priority_chart_option,
    _render_result_downloads,
    build_cve_csv,
    build_cve_result_rows,
    build_dashboard_summary,
    build_priority_distribution,
    filter_cve_result_rows,
    present_cve_result_rows,
)


def test_build_cve_result_rows_preserves_normalized_fields():
    """Une ligne de tableau conserve les scores, KEV et métadonnées."""
    normalized = {
        "cve_id": "CVE-2024-3094",
        "cvss_version": "4.0",
        "cvss_score": 8.4,
        "epss_score": 0.15,
        "in_kev": False,
        "collected_at": "2024-04-01T10:00:00+00:00",
        "sources": {
            "FIRST EPSS": {
                "status": "ok",
                "metadata": {"epss_percentile": 0.80},
            }
        },
    }
    decision = {
        "priority": "P3",
        "justification": "MODÉRÉE — EPSS 0.15 >= 0,10.",
    }

    row = build_cve_result_rows(normalized, decision)

    assert row["cve_id"] == "CVE-2024-3094"
    assert row["priority"] == "P3"
    assert row["cvss_version"] == "4.0"
    assert row["cvss_score"] == 8.4
    assert row["epss_score"] == 0.15
    assert row["epss_percentile"] == 0.80
    assert row["in_kev"] is False
    assert row["collected_at"] == "2024-04-01T10:00:00+00:00"
    assert row["source_nvd_status"] == "unknown"
    assert row["source_epss_status"] == "ok"
    assert row["source_kev_status"] == "unknown"
    assert row["justification"] == "MODÉRÉE — EPSS 0.15 >= 0,10."


def test_present_cve_result_rows_displays_labels_without_mutating_internal_data():
    """Le tableau présente le libellé français sans remplacer le code source."""
    rows = pd.DataFrame([{"cve_id": "CVE-2024-3094", "priority": "P1"}])

    presented = present_cve_result_rows(rows)

    assert presented["priority"].tolist() == ["CRITIQUE"]
    assert rows["priority"].tolist() == ["P1"]


@pytest.mark.parametrize(
    ("search_text", "priorities", "expected_ids"),
    [
        ("2024", [], ["CVE-2024-3094"]),
        ("", ["P1"], ["CVE-2021-44228"]),
        ("CVE-2023", ["P4"], ["CVE-2023-12345"]),
        ("introuvable", [], []),
    ],
)
def test_filter_cve_result_rows_combines_search_and_priority(
    search_text, priorities, expected_ids
):
    """La recherche et les priorités filtrent les mêmes lignes."""
    rows = [
        {
            "cve_id": "CVE-2024-3094",
            "priority": "P3",
        },
        {
            "cve_id": "CVE-2021-44228",
            "priority": "P1",
        },
        {
            "cve_id": "CVE-2023-12345",
            "priority": "P4",
        },
    ]

    filtered = filter_cve_result_rows(rows, search_text, priorities)

    assert filtered["cve_id"].tolist() == expected_ids


def test_build_cve_csv_exports_filtered_columns():
    """Le CSV contient les colonnes visibles du tableau de résultats."""
    dataframe = pd.DataFrame(
        [
            {
                "cve_id": "CVE-2024-3094",
                "priority": "P3",
                "epss_score": 0.15,
                "cvss_score": 8.4,
                "in_kev": False,
            }
        ]
    )

    csv_bytes = build_cve_csv(dataframe)
    csv_text = csv_bytes.decode("utf-8")

    assert "cve_id,priority,epss_score,cvss_score,in_kev" in csv_text
    assert "CVE-2024-3094,MODÉRÉE,0.15,8.4,False" in csv_text


def test_build_dashboard_summary_counts_results_sources_and_simulated_assets():
    """Les indicateurs reflètent les lignes collectées et l'inventaire fourni."""
    rows = [
        {
            "priority": "P1",
            "source_nvd_status": "ok",
            "source_epss_status": "error",
            "source_kev_status": "ok",
        },
        {
            "priority": "Données insuffisantes",
            "source_nvd_status": "unknown",
            "source_epss_status": "ok",
            "source_kev_status": "unknown",
        },
    ]
    errors = [("CVE-2024-0001", "RuntimeError")]
    inventory = [
        {"asset_id": "ASSET-001", "statut_applicabilite": "A_VERIFIER"},
        {"asset_id": "ASSET-001", "statut_applicabilite": "A_VERIFIER"},
    ]

    summary = build_dashboard_summary(rows, errors, inventory)

    assert summary["analyzed_count"] == 3
    assert summary["result_count"] == 2
    assert summary["analysis_error_count"] == 1
    assert summary["priority_counts"]["P1"] == 1
    assert summary["priority_counts"]["Données insuffisantes"] == 1
    assert summary["source_counts"]["NVD"] == {
        "ok": 1,
        "error": 0,
        "unknown": 1,
        "total": 2,
    }
    assert summary["source_counts"]["FIRST EPSS"]["error"] == 1
    assert summary["asset_count"] == 1
    assert summary["association_count"] == 2
    assert summary["applicability_counts"]["A_VERIFIER"] == 2
    assert summary["applicability_counts"]["CONFIRME"] == 0


def test_build_dashboard_summary_empty_state_does_not_claim_source_success():
    """Sans résultats, les sources sont affichées comme non collectées."""
    summary = build_dashboard_summary([], [], [])

    assert summary["analyzed_count"] == 0
    assert summary["priority_counts"] == {
        "P1": 0,
        "P2": 0,
        "P3": 0,
        "P4": 0,
        "Données insuffisantes": 0,
    }
    assert all(
        counts["total"] == 0 and counts["ok"] == 0
        for counts in summary["source_counts"].values()
    )


def test_build_priority_distribution_keeps_priority_order_and_counts():
    """Le graphique reçoit uniquement des nombres dérivés des résultats."""
    distribution = build_priority_distribution(
        [{"priority": "P2"}, {"priority": "P2"}, {"priority": "P4"}]
    )

    assert distribution["priority"].tolist() == [
        "P1",
        "P2",
        "P3",
        "P4",
        "Données insuffisantes",
    ]
    assert distribution["count"].tolist() == [0, 2, 0, 1, 0]


def test_priority_chart_uses_display_labels():
    """Le graphique affiche des libellés, pas les identifiants internes."""
    option = _priority_chart_option(
        [{"priority": "P1"}, {"priority": "P3"}]
    )

    assert option["dataset"]["source"]["priority"].tolist() == [
        "CRITIQUE",
        "ÉLEVÉE",
        "MODÉRÉE",
        "FAIBLE",
        "À ÉVALUER",
    ]


def test_csv_download_contains_only_filtered_rows():
    """L'export du tableau contient les mêmes CVE que le filtre actif."""
    rows = [
        {"cve_id": "CVE-2024-0001", "priority": "P1"},
        {"cve_id": "CVE-2024-0002", "priority": "P2"},
    ]

    filtered = filter_cve_result_rows(rows, priorities=["P2"])
    csv_text = build_cve_csv(filtered).decode("utf-8")

    assert "CVE-2024-0002" in csv_text
    assert "CVE-2024-0002,ÉLEVÉE" in csv_text
    assert "CVE-2024-0001" not in csv_text


def test_streamlit_pdf_download_receives_filtered_pdf_bytes(monkeypatch):
    """Le bouton Streamlit reçoit un PDF valide pour les lignes filtrées."""
    downloads = []
    monkeypatch.setattr("app.st.container", lambda **kwargs: nullcontext())
    monkeypatch.setattr("app.st.subheader", lambda *args, **kwargs: None)
    monkeypatch.setattr("app.st.caption", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        "app.st.download_button",
        lambda label, **kwargs: downloads.append((label, kwargs)),
    )
    monkeypatch.setattr("app._read_remediation_plan", lambda: None)

    rows = filter_cve_result_rows(
        [
            {"cve_id": "CVE-2024-0001", "priority": "P1"},
            {"cve_id": "CVE-2024-0002", "priority": "P2"},
        ],
        priorities=["P2"],
    )

    _render_result_downloads(rows)

    pdf_download = next(
        download
        for download in downloads
        if download[0] == "Exporter le rapport PDF"
    )
    assert pdf_download[1]["file_name"] == "rapport_analyse_vulnerabilites.pdf"
    assert pdf_download[1]["mime"] == "application/pdf"
    assert pdf_download[1]["data"].startswith(b"%PDF-")
    assert b"CVE-2024-0002" in pdf_download[1]["data"]
    assert b"CVE-2024-0001" not in pdf_download[1]["data"]
