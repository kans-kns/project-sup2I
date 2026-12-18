"""Chargement et validation de l'inventaire simulé du parc informatique."""

import csv
import re
from pathlib import Path
from typing import Dict, Iterable, List


REQUIRED_COLUMNS = (
    "asset_id",
    "nom",
    "type_actif",
    "systeme",
    "version",
    "importance",
    "exposition_internet",
    "impact_metier",
    "cve_id",
)

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
VALID_APPLICATION_STATUSES = {"A_VERIFIER", "CONFIRME", "NON_APPLICABLE"}
VALID_IMPORTANCE = {
    "Faible",
    "Moyenne",
    "Elevée",
    "Élevée",
    "Très élevée",
    "Critique",
}
VALID_EXPOSITION = {"Oui", "Non"}
VALID_IMPACT = {
    "Faible",
    "Moyenne",
    "Elevé",
    "Élevé",
    "Très élevé",
    "Élevée",
    "Critique",
}


def load_inventory(csv_path: str) -> List[Dict[str, str]]:
    """Charge un CSV d'inventaire après avoir vérifié ses colonnes et données."""
    path = Path(csv_path)
    if not path.is_file():
        raise FileNotFoundError("Inventaire introuvable : {}".format(csv_path))

    with path.open("r", encoding="utf-8-sig", newline="") as csv_file:
        reader = csv.DictReader(csv_file)
        fieldnames = tuple(reader.fieldnames or ())

        missing_columns = [
            column for column in REQUIRED_COLUMNS if column not in fieldnames
        ]
        if missing_columns:
            raise ValueError(
                "Colonnes obligatoires manquantes : "
                + ", ".join(missing_columns)
            )

        inventory = []
        seen_asset_ids = set()
        for line_number, row in enumerate(reader, start=2):
            cleaned_row = {
                key: (value.strip() if isinstance(value, str) else "")
                for key, value in row.items()
            }

            for column in REQUIRED_COLUMNS:
                if not cleaned_row.get(column):
                    raise ValueError(
                        "Champ obligatoire vide '{}' à la ligne {}.".format(
                            column, line_number
                        )
                    )

            asset_id = cleaned_row["asset_id"]
            if asset_id in seen_asset_ids:
                pass
            seen_asset_ids.add(asset_id)

            if cleaned_row["importance"] not in VALID_IMPORTANCE:
                raise ValueError(
                    "Importance invalide '{}' à la ligne {}.".format(
                        cleaned_row["importance"], line_number
                    )
                )
            if cleaned_row["exposition_internet"] not in VALID_EXPOSITION:
                raise ValueError(
                    "Exposition Internet invalide '{}' à la ligne {}.".format(
                        cleaned_row["exposition_internet"], line_number
                    )
                )
            if cleaned_row["impact_metier"] not in VALID_IMPACT:
                raise ValueError(
                    "Impact métier invalide '{}' à la ligne {}.".format(
                        cleaned_row["impact_metier"], line_number
                    )
                )

            cve_id = cleaned_row["cve_id"].upper()
            if cve_id != "A_VERIFIER" and not CVE_PATTERN.fullmatch(cve_id):
                raise ValueError(
                    "CVE invalide '{}' à la ligne {}.".format(
                        cleaned_row["cve_id"], line_number
                    )
                )
            cleaned_row["cve_id"] = cve_id

            applicability_status = cleaned_row.get(
                "statut_applicabilite", "A_VERIFIER"
            ).upper()
            if applicability_status not in VALID_APPLICATION_STATUSES:
                raise ValueError(
                    "Statut d'applicabilité invalide '{}' à la ligne {}.".format(
                        cleaned_row.get("statut_applicabilite", ""),
                        line_number,
                    )
                )
            cleaned_row["statut_applicabilite"] = applicability_status

            if applicability_status in {"CONFIRME", "NON_APPLICABLE"}:
                proof_source = cleaned_row.get("source_applicabilite", "").strip()
                if not proof_source:
                    raise ValueError(
                        "Une source de preuve est obligatoire pour le statut "
                        "'{}' à la ligne {}.".format(
                            applicability_status, line_number
                        )
                    )
            inventory.append(cleaned_row)

    if not inventory:
        raise ValueError("L'inventaire simulé ne contient aucun actif.")
    return inventory


def update_applicability(
    row: Dict[str, str],
    status: str,
    proof_source: str = "",
    affected_versions: str = "",
) -> Dict[str, str]:
    """Crée une copie de ligne avec un statut d'applicabilité documenté.

    A_VERIFIER ne constitue aucune preuve. CONFIRME et NON_APPLICABLE exigent
    une source fiable; la plage de versions est conservée lorsqu'elle est connue.
    """
    status = status.strip().upper()
    if status not in VALID_APPLICATION_STATUSES:
        raise ValueError("Statut d'applicabilité invalide : {}".format(status))

    updated = dict(row)
    updated["statut_applicabilite"] = status

    if status == "A_VERIFIER":
        updated["source_applicabilite"] = ""
        updated["plage_versions_affectees"] = affected_versions.strip()
        return updated

    proof_source = proof_source.strip()
    if not proof_source:
        raise ValueError(
            "Une source de preuve est obligatoire pour confirmer ou refuser "
            "l'applicabilité."
        )
    updated["source_applicabilite"] = proof_source
    updated["plage_versions_affectees"] = affected_versions.strip()
    return updated


def list_assets(inventory: Iterable[Dict[str, str]]) -> List[Dict[str, str]]:
    """Regroupe les lignes d'inventaire une fois par actif."""
    assets = {}
    for row in inventory:
        asset_id = row["asset_id"]
        if asset_id not in assets:
            assets[asset_id] = {
                "asset_id": row["asset_id"],
                "nom": row["nom"],
                "type_actif": row["type_actif"],
                "systeme": row["systeme"],
                "version": row["version"],
                "importance": row["importance"],
                "exposition_internet": row["exposition_internet"],
                "impact_metier": row["impact_metier"],
            }
    return list(assets.values())
