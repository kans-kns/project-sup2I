"""Tests de génération du rapport PDF d'analyse."""

from vuln_prioritizer.pdf_report import generate_pdf_report


def _complete_result():
    """Fournit un résultat de test explicite, sans données API réelles."""
    return {
        "cve_id": "CVE-2099-0001",
        "priority": "P1",
        "justification": "CRITIQUE — présence confirmée dans CISA KEV.",
        "cvss_version": "4.0",
        "cvss_score": 9.5,
        "epss_score": 0.75,
        "in_kev": True,
        "collected_at": "2026-01-02T03:04:05+00:00",
        "source_nvd_status": "ok",
        "source_epss_status": "error",
        "source_kev_status": "ok",
    }


def test_generate_pdf_report_returns_a_pdf_with_summary_and_remediation():
    """Le rapport produit un PDF et inclut les recommandations pertinentes."""
    report = generate_pdf_report(
        [_complete_result()],
        remediation_plan=(
            "## Procédure CRITIQUE (P1)\n"
            "1. Vérifier l'applicabilité avec une preuve fiable.\n"
            "## Procédure ÉLEVÉE (P2)\n"
            "1. Cette section ne doit pas être choisie.\n"
        ),
    )

    assert report.startswith(b"%PDF-")
    assert b"CRITIQUE" in report
    assert b"Erreur de collecte" in report
    assert b"V\\351rifier" in report


def test_generate_pdf_report_marks_missing_values_and_collection_errors():
    """Les champs absents restent explicites et les erreurs sont visibles."""
    report = generate_pdf_report(
        [{
            "cve_id": "CVE-2099-0002",
            "priority": "Données insuffisantes",
            "justification": None,
            "cvss_version": "3.1",
            "cvss_score": 9.8,
            "epss_score": None,
            "in_kev": None,
            "collected_at": None,
            "source_nvd_status": "error",
            "source_epss_status": "unknown",
            "source_kev_status": "error",
        }]
    )

    assert report.startswith(b"%PDF-")
    assert b"Non disponible" in report
    assert b"Erreur de collecte" in report
    assert b"3.1" in report
    assert b"(9.8) Tj" not in report


def test_generate_pdf_report_handles_empty_results():
    """Un export vide reste un PDF valide avec un état vide explicite."""
    report = generate_pdf_report([], remediation_plan=None)

    assert report.startswith(b"%PDF-")
    assert b"Aucun r" in report
    assert b"Non disponible" in report
