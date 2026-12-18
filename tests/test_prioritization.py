"""Tests des règles P1 à P4 et des données insuffisantes."""

import pytest

from vuln_prioritizer.prioritization import (
    display_priority_label,
    prioritize_vulnerability,
)


@pytest.mark.parametrize(
    ("priority", "expected_label"),
    [
        ("P1", "CRITIQUE"),
        ("P2", "ÉLEVÉE"),
        ("P3", "MODÉRÉE"),
        ("P4", "FAIBLE"),
        ("Données insuffisantes", "À ÉVALUER"),
    ],
)
def test_display_priority_label_maps_internal_values(priority, expected_label):
    """Les codes métier restent associés aux libellés visibles demandés."""
    assert display_priority_label(priority) == expected_label


def test_display_priority_label_rejects_unknown_internal_value():
    """Un état non reconnu n'est pas présenté silencieusement."""
    with pytest.raises(ValueError, match="Priorité inconnue"):
        display_priority_label("P5")


@pytest.mark.parametrize(
    ("vulnerability", "expected_priority", "expected_label"),
    [
        ({"in_kev": True}, "P1", "CRITIQUE"),
        ({"epss_score": 0.50}, "P2", "ÉLEVÉE"),
        ({"epss_score": 0.10}, "P3", "MODÉRÉE"),
        (
            {
                "cvss_version": "4.0",
                "cvss_score": 6.0,
                "epss_score": 0.05,
                "in_kev": False,
            },
            "P4",
            "FAIBLE",
        ),
        ({}, "Données insuffisantes", "À ÉVALUER"),
    ],
)
def test_prioritization_justification_uses_display_label(
    vulnerability, expected_priority, expected_label
):
    """La justification est cohérente avec l'identifiant interne retourné."""
    result = prioritize_vulnerability(vulnerability)

    assert result["priority"] == expected_priority
    assert result["justification"].startswith("{} —".format(expected_label))


def test_prioritize_keV_presence_as_p1_even_without_scores():
    """Une présence KEV certaine donne P1 même sans scores."""
    result = prioritize_vulnerability({"in_kev": True})

    assert result["priority"] == "P1"
    assert "CISA KEV" in result["justification"]


@pytest.mark.parametrize(
    "vulnerability",
    [
        {"epss_score": 0.50},
        {"cvss_version": "4.0", "cvss_score": 9.0},
        {"cvss_version": "4.0", "cvss_score": 8.0, "epss_score": 0.10},
    ],
)
def test_prioritize_p2_rules(vulnerability):
    """Chaque condition P2, à sa limite incluse, donne P2."""
    assert prioritize_vulnerability(vulnerability)["priority"] == "P2"


def test_prioritize_p2_when_multiple_signals_apply():
    """Lorsque plusieurs conditions P2 s'appliquent, la justification les cite."""
    result = prioritize_vulnerability(
        {"cvss_version": "4.0", "cvss_score": 9.5, "epss_score": 0.75}
    )

    assert result["priority"] == "P2"
    assert "EPSS" in result["justification"]
    assert "CVSS 4.0" in result["justification"]


@pytest.mark.parametrize(
    "vulnerability",
    [
        {"cvss_version": "4.0", "cvss_score": 7.0},
        {"epss_score": 0.10},
    ],
)
def test_prioritize_p3_rules(vulnerability):
    """CVSS 4.0 >= 7 ou EPSS >= 0,10 donne P3 hors règles supérieures."""
    assert prioritize_vulnerability(vulnerability)["priority"] == "P3"


def test_prioritize_p3_when_both_signals_apply():
    """La justification P3 cite les deux signaux modérés."""
    result = prioritize_vulnerability(
        {"cvss_version": "4.0", "cvss_score": 7.5, "epss_score": 0.20}
    )

    assert result["priority"] == "P3"
    assert "CVSS 4.0" in result["justification"]
    assert "EPSS" in result["justification"]


@pytest.mark.parametrize(
    "vulnerability",
    [
        {"epss_score": 0.09, "in_kev": False},
        {"cvss_version": "4.0", "cvss_score": 6.9, "in_kev": False},
    ],
)
def test_prioritize_p4_requires_complete_confirmed_data(vulnerability):
    """P4 n'est pas attribué si CVSS 4.0, EPSS ou KEV sont incomplets."""
    result = prioritize_vulnerability(vulnerability)

    assert result["priority"] == "Données insuffisantes"


def test_prioritize_p4_with_complete_confirmed_low_scores():
    """CVSS 4.0 et EPSS complets sous les seuils donnent P4 si KEV est absent."""
    result = prioritize_vulnerability(
        {
            "cvss_version": "4.0",
            "cvss_score": 6.9,
            "epss_score": 0.09,
            "in_kev": False,
        }
    )

    assert result["priority"] == "P4"
    assert "KEV confirme l'absence" in result["justification"]
    assert "CVSS 4.0" in result["justification"]
    assert "EPSS" in result["justification"]


@pytest.mark.parametrize(
    "vulnerability",
    [
        {},
        {"cvss_version": "4.0"},
        {"cvss_version": "3.1", "cvss_score": 9.8},
        {"epss_score": None},
    ],
)
def test_prioritize_insufficient_when_both_applicable_scores_are_missing(
    vulnerability,
):
    """Sans CVSS 4.0 ni EPSS, le résultat est explicitement insuffisant."""
    result = prioritize_vulnerability(vulnerability)

    assert result["priority"] == "Données insuffisantes"
    assert "À ÉVALUER" in result["justification"]


def test_prioritize_does_not_use_cvss_31_as_cvss_40():
    """Un CVSS 3.1 élevé ne donne pas P2/P3/P4 comme CVSS 4.0."""
    result = prioritize_vulnerability(
        {
            "cvss_version": "3.1",
            "cvss_score": 9.8,
            "epss_score": 0.05,
            "in_kev": False,
        }
    )

    assert result["priority"] == "Données insuffisantes"
    assert "CVSS 3.1" in result["justification"]
    assert "n'est pas utilisé comme CVSS 4.0" in result["justification"]


def test_prioritize_unknown_kev_is_not_treated_as_confirmed_absence():
    """Un état KEV inconnu ne déclenche pas P1 et reste visible."""
    result = prioritize_vulnerability(
        {"in_kev": None, "cvss_version": "4.0", "cvss_score": 5.0}
    )

    assert result["priority"] == "Données insuffisantes"
    assert "statut KEV est inconnu" in result["justification"]


def test_prioritize_p1_overrides_other_priority_signals():
    """P1 reste prioritaire lorsque des signaux P2 ou P3 sont également présents."""
    result = prioritize_vulnerability(
        {
            "in_kev": True,
            "cvss_version": "4.0",
            "cvss_score": 10.0,
            "epss_score": 0.99,
        }
    )

    assert result["priority"] == "P1"


@pytest.mark.parametrize(
    "vulnerability",
    [
        [],
        {"in_kev": "false"},
        {"cvss_version": 4.0},
        {"cvss_version": "4.0", "cvss_score": "9.0"},
        {"epss_score": 1.1},
    ],
)
def test_prioritize_rejects_invalid_input_explicitly(vulnerability):
    """Les types incorrects et scores hors plage produisent des erreurs explicites."""
    expected_error = ValueError if vulnerability == {"epss_score": 1.1} else TypeError
    with pytest.raises(expected_error):
        prioritize_vulnerability(vulnerability)
