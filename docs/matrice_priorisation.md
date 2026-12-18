# Matrice de priorisation des vulnérabilités

Cette matrice décrit **la politique pédagogique locale** utilisée par le
projet. Elle ne constitue pas une formule officielle de NVD, FIRST EPSS ou
CISA KEV.

## Données prises en compte

- **CVSS 4.0** : seul un score dont la version vaut exactement `4.0` est utilisé.
- **EPSS** : score entre `0` et `1`, représentant une estimation statistique
  de probabilité d'exploitation.
- **CISA KEV** : `True` signifie une présence confirmée, `False` une absence
  confirmée et `None` signifie que le statut est inconnu.
- **Applicabilité de l'actif** : `CONFIRME`, `A_VERIFIER` ou
  `NON_APPLICABLE`, indépendamment des résultats CVSS, EPSS ou KEV.

## Ordre de décision

Les règles sont évaluées dans cet ordre.

| Priorité | Critères exacts du moteur | Justification attendue |
|---|---|---|
| P1 — CRITIQUE | `in_kev is True` | Indiquer que la CVE est présente dans CISA KEV ; ne pas affirmer plus que cela |
| P2 — ÉLEVÉE | EPSS >= `0.50`, ou CVSS 4.0 >= `9.0`, ou CVSS 4.0 >= `8.0` avec EPSS >= `0.10` | Citer les seuils atteints et les scores réellement disponibles |
| P3 — MODÉRÉE | Sans P1/P2 : CVSS 4.0 >= `7.0`, ou EPSS >= `0.10` | Citer les seuils atteints avec les valeurs disponibles |
| P4 — FAIBLE | Sans P1/P2/P3 : KEV vaut `False`, CVSS 4.0 disponible, EPSS disponible, CVSS 4.0 < `7.0` et EPSS < `0.10` | Citer KEV absent confirmé, CVSS 4.0 sous `7.0` et EPSS sous `0.10` |
| À ÉVALUER (données insuffisantes) | Une règle P1/P2/P3 ne s'applique pas et les données nécessaires à P4 ne sont pas toutes disponibles ou fiables | Nommer les données absentes ou inconnues : CVSS 4.0, EPSS ou statut KEV |

P4 exige donc explicitement les quatre conditions suivantes :

1. `in_kev is False`;
2. `cvss_version == "4.0"`;
3. `cvss_score` disponible ;
4. `epss_score` disponible.

Après P1/P2/P3, tous les scores nécessaires doivent être sous les seuils
précédents.

## À ÉVALUER — données insuffisantes

Une donnée insuffisante n'est pas traitée comme un score nul.

- CVSS 4.0 absent, EPSS faible, KEV inconnu ou absent : insuffisant ou P4
  seulement si KEV est confirmé absent.
- CVSS 4.0 absent et EPSS absent : données insuffisantes, sauf P1.
- EPSS seul disponible : peut donner P2/P3 selon le seuil ; sinon insuffisant
  tant que CVSS 4.0 et/ou KEV requis par P4 ne sont pas disponibles.
- CVSS 4.0 seul disponible : peut donner P2/P3 selon le seuil ; sinon insuffisant
  tant que EPSS et KEV requis par P4 ne sont pas disponibles.
- CVSS 3.1 seul : il ne donne ni P2 ni P3 CVSS ni P4 ; il doit être nommé comme
  CVSS 3.1 dans la justification.

Une erreur HTTP, un JSON mal formé ou une réponse de source dont l'identifiant
CVE diffère conserve le statut de collecte comme inconnu. Aucun échec source
ne doit être présenté comme une absence confirmée.

## Applicabilité des actifs

L'applicabilité est une décision différente de la priorité de la CVE.

| Statut | Signification | Affichage attendu |
|---|---|---|
| `A_VERIFIER` | Aucun éditeur, produit, version ou autre preuve fiable n'a confirmé l'association | Ne pas présenter une priorité CVE comme un risque confirmé pour l'actif |
| `CONFIRME` | Une preuve documentée confirme que l'éditeur, le produit et la version concernés sont concernés | Le score de la CVE peut être présenté comme enrichissement du risque confirmé |
| `NON_APPLICABLE` | Une preuve documentée confirme que la CVE ne concerne pas cet actif | Ne pas présenter une priorité CVE comme applicable à l'actif |

Une URL NVD seule ne confirme pas l'applicabilité. Les associations doivent
conserver une source de preuve fiable correspondant au produit et à la version,
ainsi qu'une plage de versions lorsqu'elle est disponible.

## Limites

- EPSS est une estimation statistique, pas une preuve d'exploitation effective.
- KEV indique une présence dans le catalogue CISA selon ses données, pas une
  preuve d'exploitation sur un actif donné.
- Une absence confirmée de KEV ne signifie pas qu'une CVE est sans danger.
- La présence ou l'absence dans le parc reste liée aux preuves d'applicabilité,
  pas seulement aux scores externes.
- Cette politique ne remplace ni la politique officielle des éditeurs, ni une
  analyse opérationnelle de contexte métier.
