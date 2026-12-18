# Plan de remédiation des vulnérabilités

## Objectif et périmètre

Ce plan décrit une démarche pédagogique pour traiter les vulnérabilités
priorisées par l'application. Il ne remplace pas une procédure officielle de
gestion des correctifs, une politique interne de sécurité ou une décision
d'exploitation.

Il s'applique aux associations présentes dans
`data/parc_informatique.csv`. Tant qu'une association est `A_VERIFIER`, elle
n'est pas considérée comme une vulnérabilité confirmée sur l'actif simulé.

## Délais recommandés

Les délais ci-dessous sont des recommandations pédagogiques à adapter à la
politique de l'organisation, au contexte métier, aux contraintes de changement
et aux fenêtres de maintenance. Ils ne sont ni des obligations officielles ni
des engagements de délai.

| Niveau | Traitement recommandé | Délai indicatif pédagogique |
|---|---|---|
| P1 — CRITIQUE | Vérifier l'applicabilité, confirmer l'exposition, appliquer un correctif éditeur ou une mesure compensatoire | à traiter immédiatement puis sous 24 à 72 heures |
| P2 — ÉLEVÉE | Vérifier l'applicabilité, planifier le correctif, appliquer temporairement une protection si nécessaire | sous 7 jours |
| P3 — MODÉRÉE | Vérifier l'applicabilité, préparer la mise à jour et intégrer le correctif au cycle normal | sous 30 jours |
| P4 — FAIBLE | Conserver dans le suivi, vérifier les changements d'éditeur ou d'exposition, appliquer lors du cycle planifié | sous 90 jours |
| À ÉVALUER (données insuffisantes) | Obtenir les informations manquantes avant toute conclusion | délai à définir après vérification |

## Étapes communes

Chaque traitement doit être enregistré dans un registre ou un tableau de suivi
avec les informations suivantes :

- identifiant actif ;
- identifiant CVE ;
- priorité de la CVE ;
- statut d'applicabilité ;
- responsable ;
- échéance proposée ;
- état d'avancement ;
- preuve de résolution ;
- date de vérification ;
- décision de clôture.

Les statuts d'avancement recommandés sont :

`À faire`, `En vérification`, `En cours`, `Mesure compensatoire active`,
`Résolu`, `Accepté avec justification`, `Clos` ou `À ÉVALUER`.

## Procédure CRITIQUE (P1)

1. Vérifier que l'association est `CONFIRME` à partir d'une preuve éditeur
   correspondant au produit et à la plage de versions.
2. Confirmer l'exposition, les dépendances et les conséquences métier.
3. Tester une mise à jour ou un correctif éditeur dans un environnement adapté.
4. Mettre en oeuvre le correctif ou une mesure compensatoire documentée.
5. Vérifier que la vulnérabilité, la configuration ou l'exposition est résolue.
6. Archiver la preuve de changement, les résultats de contrôle et la décision.

Si l'applicabilité reste `A_VERIFIER`, la priorité de la CVE ne doit pas être
présentée comme un risque confirmé pour l'actif.

## Procédure ÉLEVÉE (P2)

1. Confirmer l'applicabilité avec une preuve fiable.
2. Identifier la version corrective publiée par l'éditeur.
3. Planifier les tests et la maintenance.
4. Appliquer le correctif ou une mesure compensatoire proportionnée.
5. Recollecter les données CVSS, EPSS et KEV après changement.
6. Vérifier la version effective et clôturer seulement si la preuve est cohérente.

## Procédure MODÉRÉE (P3)

1. Confirmer l'applicabilité et le périmètre concerné.
2. Rechercher la mise à jour ou la mesure correctrice recommandée.
3. Prévoir le changement dans le cycle de maintenance.
4. Documenter l'action, sa date prévue et son responsable.
5. Vérifier la version effective après déploiement.

## Procédure FAIBLE (P4)

1. Conserver uniquement les cas où KEV confirme l'absence, où CVSS 4.0 et EPSS
   sont disponibles sous les seuils P2/P3, et où l'applicabilité est confirmée.
2. Vérifier qu'une mise à jour ou une surveillance normale reste appropriée.
3. Planifier l'action dans le cycle standard.
4. Recalculer la priorité si les données externes ou l'applicabilité évoluent.

Une priorité FAIBLE (P4) du moteur ne confirme pas à elle seule une
vulnérabilité sur l'actif. Elle reste une priorité de la CVE dans le cadre du
modèle pédagogique.

## Cas À ÉVALUER

Pour ces cas, ne pas inventer un correctif ni attribuer automatiquement P1 à P4.

1. Identifier précisément les données absentes : CVSS 4.0, EPSS, statut KEV,
   preuve d'applicabilité ou source de versions affectées.
2. Vérifier directement la source concernée.
3. Confirmer l'éditeur, le produit et la version de l'actif.
4. Mettre à jour l'applicabilité uniquement à partir d'une preuve fiable.
5. Relancer les collecteurs.
6. Recalculer la priorité de la CVE.
7. Ne clôturer que lorsque les données nécessaires sont disponibles ou qu'une
   décision formelle d'acceptation des risques est documentée.

## Actions possibles

- mise à jour du logiciel ou du système ;
- application d'un correctif éditeur ;
- changement de configuration ;
- mesure compensatoire, par exemple restriction réseau ou désactivation de
  fonction ;
- vérification de la version installée ;
- test de contrôle ou analyse de journal ;
- validation métier ;
- acceptation formelle du risque ;
- surveillance de nouvelles données CVSS, EPSS ou KEV.

Le choix de l'action appartient à l'organisation responsable. Les exemples
ci-dessus ne constituent pas des correctifs vérifiés pour les CVE de l'inventaire.

## Responsable, échéance, statut et preuve

Chaque ligne de remédiation doit contenir au minimum :

| Champ | Contenu attendu |
|---|---|
| Responsable | Rôle ou personne chargée de l'action |
| Échéance | Date pédagogique proposée et validée par l'organisation |
| Statut | État actuel parmi les statuts recommandés |
| Action | Mise à jour, correctif, compensation, vérification ou acceptation |
| Preuve de résolution | Ticket, rapport de test, capture, export ou autre preuve fiable |
| Validation | Nom ou rôle du valideur |
| Date de clôture | Date réelle de clôture |

Le projet ne fournit aucune preuve de remédiation réelle. Aucun champ ne doit
être rempli avec une date ou une preuve inventée.

## Critères de clôture

Une ligne peut être clôturée lorsque :

1. l'applicabilité est confirmée ou une décision d'exclusion est documentée ;
2. l'action prévue est mise en oeuvre ou formellement acceptée ;
3. une vérification post-action existe ;
4. la version concernée ou l'exposition est confirmée résolue ;
5. la preuve est conservée ;
6. la validation est enregistrée ;
7. les données de priorisation sont recalculées si nécessaire.

## Limites

- Le plan ne vérifie pas automatiquement les correctifs des éditeurs.
- Il ne donne aucune garantie qu'une mise à jour est applicable.
- Il ne remplace pas un inventaire réel, un système de gestion des correctifs
  ou une procédure d'analyse de risque.
- Les associations `A_VERIFIER` restent non confirmées.
- Les délais sont indicatifs et doivent être adaptés à l'organisation.
- Une preuve de remédiation doit provenir d'une action réelle et vérifiable.
