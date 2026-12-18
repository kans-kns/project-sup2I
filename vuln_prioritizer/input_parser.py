"""Validation et préparation des identifiants CVE saisis par l'utilisateur."""

import re
from typing import Iterable, List, Optional, Tuple, Union


_CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_SEPARATOR_PATTERN = re.compile(r"[,\r\n]+")


def parse_cve_input(
    value: Optional[Union[str, Iterable[str]]],
) -> Tuple[List[str], List[str]]:
    """Sépare les identifiants CVE valides des entrées invalides.

    Le texte peut contenir des CVE séparées par des virgules ou des retours à
    la ligne. Une liste (ou un autre itérable) de chaînes est également acceptée.
    Les CVE valides sont retournées en majuscules, sans espaces superflus et
    sans doublons, tout en conservant l'ordre de leur première apparition.
    Les entrées invalides sont retournées après suppression des espaces autour.

    Une entrée vide, composée uniquement d'espaces ou égale à None retourne
    deux listes vides.
    """
    if value is None:
        return [], []

    if isinstance(value, str):
        entries = _SEPARATOR_PATTERN.split(value)
    else:
        entries = []
        for item in value:
            if not isinstance(item, str):
                raise TypeError("Chaque élément de la liste doit être une chaîne.")
            entries.extend(_SEPARATOR_PATTERN.split(item))

    valid_cves = []
    invalid_entries = []
    seen_cves = set()

    for entry in entries:
        cleaned_entry = entry.strip()
        if not cleaned_entry:
            continue

        normalized_cve = cleaned_entry.upper()
        if _CVE_PATTERN.fullmatch(normalized_cve):
            # L'ensemble évite les doublons sans modifier l'ordre de la liste.
            if normalized_cve not in seen_cves:
                valid_cves.append(normalized_cve)
                seen_cves.add(normalized_cve)
        else:
            invalid_entries.append(cleaned_entry)

    return valid_cves, invalid_entries
