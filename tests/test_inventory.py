"""Tests du chargement de l'inventaire simulé."""

import csv

import pytest

from vuln_prioritizer.inventory import (
    REQUIRED_COLUMNS,
    list_assets,
    load_inventory,
    update_applicability,
)


def _write_inventory(tmp_path, headers, row):
    """Écrit un petit CSV déterministe pour un test."""
    csv_path = tmp_path / "inventory.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=headers)
        writer.writeheader()
        writer.writerow(row)
    return csv_path


def _valid_row(asset_id="ASSET-TEST"):
    """Retourne une ligne d'inventaire valide."""
    return {
        "asset_id": asset_id,
        "nom": "Serveur simulé",
        "type_actif": "Serveur",
        "systeme": "Linux",
        "version": "Test",
        "importance": "Élevée",
        "exposition_internet": "Oui",
        "impact_metier": "Élevé",
        "cve_id": "CVE-2024-3094",
    }


def test_load_project_inventory():
    """Le CSV officiel du projet est chargé avec toutes les colonnes."""
    inventory = load_inventory("data/parc_informatique.csv")

    assert len(inventory) >= 5
    assert len(inventory) == 5
    assert all(
        row["statut_applicabilite"] == "A_VERIFIER"
        for row in inventory
    )
    assert all(
        not row["source_applicabilite"]
        for row in inventory
    )
    assert all(column in inventory[0] for column in REQUIRED_COLUMNS)
    assert any(row["type_actif"] == "Serveur" for row in inventory)
    assert any(row["type_actif"] == "Poste utilisateur" for row in inventory)
    assert any(row["type_actif"] == "Pare-feu" for row in inventory)
    assert any(row["type_actif"] == "Serveur applicatif" for row in inventory)


def test_load_inventory_rejects_missing_required_column(tmp_path):
    """Une colonne obligatoire absente provoque une ValueError explicite."""
    row = _valid_row()
    headers = list(REQUIRED_COLUMNS)
    headers.remove("impact_metier")
    row.pop("impact_metier")
    csv_path = _write_inventory(tmp_path, headers, row)

    with pytest.raises(ValueError, match="Colonnes obligatoires manquantes"):
        load_inventory(str(csv_path))


def test_load_inventory_rejects_empty_required_field(tmp_path):
    """Une valeur obligatoire vide est rejetée."""
    row = _valid_row()
    row["nom"] = ""
    csv_path = _write_inventory(tmp_path, REQUIRED_COLUMNS, row)

    with pytest.raises(ValueError, match="Champ obligatoire vide"):
        load_inventory(str(csv_path))


def test_load_inventory_rejects_invalid_enum_value(tmp_path):
    """Les valeurs métier non autorisées sont rejetées."""
    row = _valid_row()
    row["exposition_internet"] = "Peut-être"
    csv_path = _write_inventory(tmp_path, REQUIRED_COLUMNS, row)

    with pytest.raises(ValueError, match="Exposition Internet invalide"):
        load_inventory(str(csv_path))


def test_load_inventory_rejects_invalid_cve(tmp_path):
    """Une association CVE mal formée est rejetée."""
    row = _valid_row()
    row["cve_id"] = "pas-un-cve"
    csv_path = _write_inventory(tmp_path, REQUIRED_COLUMNS, row)

    with pytest.raises(ValueError, match="CVE invalide"):
        load_inventory(str(csv_path))


def test_load_inventory_accepts_multiple_rows_for_one_asset(tmp_path):
    """Plusieurs lignes peuvent représenter plusieurs CVE du même actif."""
    csv_path = tmp_path / "multi.csv"
    rows = [
        _valid_row("ASSET-MULTI"),
        _valid_row("ASSET-MULTI"),
    ]
    rows[1]["cve_id"] = "CVE-2023-12345"

    with csv_path.open("w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=REQUIRED_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)

    inventory = load_inventory(str(csv_path))
    assets = list_assets(inventory)

    assert len(inventory) == 2
    assert len(assets) == 1
    assert {row["cve_id"] for row in inventory} == {
        "CVE-2024-3094",
        "CVE-2023-12345",
    }


def test_load_inventory_accepts_a_verifier_association(tmp_path):
    """A_VERIFIER est accepté sans être présenté comme une CVE fictive."""
    row = _valid_row()
    row["cve_id"] = "A_VERIFIER"
    csv_path = _write_inventory(tmp_path, REQUIRED_COLUMNS, row)

    inventory = load_inventory(str(csv_path))

    assert inventory[0]["cve_id"] == "A_VERIFIER"


@pytest.mark.parametrize(
    ("status", "proof_source"),
    [
        ("CONFIRME", "https://example.invalid/vendor-advisory"),
        ("NON_APPLICABLE", "https://example.invalid/vendor-advisory"),
    ],
)
def test_update_applicability_accepts_documented_status(status, proof_source):
    """Une confirmation ou un refus exige une source mais conserve la version."""
    row = _valid_row()

    updated = update_applicability(
        row,
        status,
        proof_source,
        ">= 1.0, < 2.0",
    )

    assert updated["statut_applicabilite"] == status
    assert updated["source_applicabilite"] == proof_source
    assert updated["plage_versions_affectees"] == ">= 1.0, < 2.0"
    assert row.get("statut_applicabilite", "A_VERIFIER") == "A_VERIFIER"


@pytest.mark.parametrize("status", ["CONFIRME", "NON_APPLICABLE"])
def test_update_applicability_requires_source(status):
    """CONFIRME et NON_APPLICABLE ne peuvent pas masquer une preuve absente."""
    row = _valid_row()

    with pytest.raises(ValueError, match="source de preuve"):
        update_applicability(row, status)


def test_update_applicability_a_verifier_removes_proof():
    """A_VERIFIER ne garde aucune preuve comme si elle était confirmée."""
    row = _valid_row()
    row["statut_applicabilite"] = "CONFIRME"
    row["source_applicabilite"] = "https://example.invalid/stale"

    updated = update_applicability(row, "A_VERIFIER")

    assert updated["statut_applicabilite"] == "A_VERIFIER"
    assert updated["source_applicabilite"] == ""


@pytest.mark.parametrize(
    ("status", "source"),
    [
        ("CONFIRME", ""),
        ("NON_APPLICABLE", ""),
    ],
)
def test_load_inventory_requires_source_for_confirmed_status(tmp_path, status, source):
    """Le chargement refuse une confirmation ou exclusion sans preuve."""
    row = _valid_row()
    row["statut_applicabilite"] = status
    row["source_applicabilite"] = source
    headers = REQUIRED_COLUMNS + (
        "statut_applicabilite",
        "source_applicabilite",
        "plage_versions_affectees",
    )
    csv_path = _write_inventory(tmp_path, headers, row)

    with pytest.raises(ValueError, match="source de preuve"):
        load_inventory(str(csv_path))


def test_load_inventory_rejects_invalid_applicability_status(tmp_path):
    """Un statut d'applicabilité inconnu est rejeté."""
    row = _valid_row()
    row["statut_applicabilite"] = "INCONNU"
    headers = REQUIRED_COLUMNS + (
        "statut_applicabilite",
        "source_applicabilite",
        "plage_versions_affectees",
    )
    csv_path = _write_inventory(tmp_path, headers, row)

    with pytest.raises(ValueError, match="Statut d'applicabilité invalide"):
        load_inventory(str(csv_path))
