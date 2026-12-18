# Priorisation pédagogique des vulnérabilités

Ce projet priorise des CVE à partir de CVSS 4.0, d'EPSS et du catalogue CISA
KEV. L'application Streamlit présente les résultats, l'inventaire simulé, la
matrice de priorisation et le plan de remédiation.

## Politique locale de priorisation

Ces règles sont une politique pédagogique locale, et non une formule officielle
de NVD, FIRST ou CISA. Elles s'appliquent dans cet ordre :

1. **P1 — CRITIQUE** : la CVE figure dans le catalogue CISA KEV.
2. **P2 — ÉLEVÉE** : EPSS est supérieur ou égal à 0,50, ou CVSS 4.0 est
   supérieur ou égal à 9,0, ou CVSS 4.0 est supérieur ou égal à 8,0 avec EPSS
   supérieur ou égal à 0,10.
3. **P3 — MODÉRÉE** : CVSS 4.0 est supérieur ou égal à 7,0 ou EPSS est
   supérieur ou égal à 0,10, si aucune règle P1 ou P2 ne s'applique.
4. **P4 — FAIBLE** : KEV confirme l'absence de la CVE, CVSS 4.0 est disponible
   strictement sous `7,0` et EPSS strictement sous `0,10`, après échec des règles
   P1/P2/P3.
5. **À ÉVALUER** : les données nécessaires à une décision fiable
   sont absentes ou KEV est inconnu. Les règles P1/P2/P3 restent prioritaires.

Une erreur de collecte doit rester distincte d'une absence confirmée de donnée.
Une valeur manquante n'est pas assimilée à zéro et un CVSS 3.1 ne remplace pas
un CVSS 4.0 indisponible.

## Structure

- `app.py` : interface Streamlit, saisie des CVE et affichage du dashboard.
- `vuln_prioritizer/` : validation, normalisation et règles de priorisation.
- `vuln_prioritizer/collectors/` : collecteurs des sources officielles NVD,
  FIRST EPSS et CISA KEV.
- `tests/` : tests des entrées, des données normalisées, des priorités,
  des collecteurs et des fonctions d'affichage.

Les données de démonstration sont identifiées comme fictives et séparées de
toute conclusion sur un parc informatique réel.

## Parc informatique simulé

Un inventaire fictif est disponible dans
`data/parc_informatique.csv`. Il contient des serveurs, postes utilisateur,
pare-feu et serveurs applicatifs. Les identifiants CVE sont réels, mais les
associations utilisent `A_VERIFIER` tant que leur applicabilité à chaque actif
fictif n'est pas confirmée.

L'inventaire se charge depuis l'application Streamlit, mais aucune donnée NVD,
FIRST EPSS ou CISA KEV n'est récupérée au chargement de la page. Le bouton
« Analyser les CVE du parc simulé » déclenche la collecte uniquement pour les
associations marquées `CONFIRME`. `A_VERIFIER` indique une preuve manquante ;
`NON_APPLICABLE` indique que la preuve confirme que la CVE ne concerne pas
l'actif. Les statuts confirmés exigent une source fiable et peuvent conserver
une plage de versions affectées.

## Installation sous Windows

Depuis la racine du projet :

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Pour lancer les tests :

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

La matrice détaillée est disponible dans
`docs/matrice_priorisation.md`. Elle indique les seuils exacts utilisés par le
moteur, les justifications attendues et la distinction entre priorité de CVE
et applicabilité à un actif.

Le plan pédagogique de remédiation est disponible dans
`docs/plan_remediation.md`. Il décrit les actions possibles, les champs de suivi
et les critères de clôture sans inventer de correctif ou de preuve pour les
actifs simulés. Les délais proposés sont indicatifs.
