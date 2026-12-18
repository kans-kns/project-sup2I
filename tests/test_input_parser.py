"""Tests de validation et de préparation des identifiants CVE."""

import pytest

from vuln_prioritizer.input_parser import parse_cve_input


def test_parse_cve_input_accepts_valid_cves():
    """Les identifiants CVE conformes sont retournés comme valides."""
    valid, invalid = parse_cve_input(["CVE-2024-3094", "CVE-2023-12345"])

    assert valid == ["CVE-2024-3094", "CVE-2023-12345"]
    assert invalid == []


def test_parse_cve_input_returns_invalid_entries_separately():
    """Les entrées mal formées sont séparées des CVE valides."""
    valid, invalid = parse_cve_input(
        "CVE-2024-3094, pas-une-cve\nCVE-2024-123"
    )

    assert valid == ["CVE-2024-3094"]
    assert invalid == ["pas-une-cve", "CVE-2024-123"]


def test_parse_cve_input_removes_duplicates_and_keeps_first_order():
    """Les doublons sont supprimés sans changer l'ordre de première apparition."""
    valid, invalid = parse_cve_input(
        "CVE-2024-3094, CVE-2023-1234\nCVE-2024-3094, CVE-2022-4567"
    )

    assert valid == ["CVE-2024-3094", "CVE-2023-1234", "CVE-2022-4567"]
    assert invalid == []


def test_parse_cve_input_normalizes_lowercase_and_surrounding_spaces():
    """Les CVE valides sont mises en majuscules et débarrassées des espaces."""
    valid, invalid = parse_cve_input("  cve-2024-3094  ,\tCVE-2023-1234 ")

    assert valid == ["CVE-2024-3094", "CVE-2023-1234"]
    assert invalid == []


def test_parse_cve_input_splits_lines_and_commas():
    """Les retours à la ligne et les virgules séparent les entrées."""
    valid, invalid = parse_cve_input(
        "CVE-2024-3094\nCVE-2023-1234,\nCVE-2022-4567"
    )

    assert valid == ["CVE-2024-3094", "CVE-2023-1234", "CVE-2022-4567"]
    assert invalid == []


@pytest.mark.parametrize("value", ["", "  ", "\n,\r\n", None])
def test_parse_cve_input_empty_value_returns_empty_lists(value):
    """Une entrée vide ne produit ni CVE valide ni entrée invalide."""
    assert parse_cve_input(value) == ([], [])
