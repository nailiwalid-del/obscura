# ADR-005 : la garde — tourniquet, disjoncteurs et canaris par primitive

**Statut :** **PROPOSÉ** le 2026-12-05.
**Décideur :** l'auteur du projet.
**Portée :** tranche le MÉCANISME qui borne les dégâts d'une rupture cryptographique
(qu'elle vienne d'un ordinateur quantique, d'une cryptanalyse assistée par IA ou d'un
bug de soundness). Prototype livré : `crates/ledger/src/garde.rs` (non branché au
consensus). Le branchement dans la validation de bloc et l'inscription de l'état de
garde dans l'état engagé font l'objet d'un plan séparé.

---

## Contexte

**1. Les hypothèses post-quantiques s'érodent, et l'IA accélère l'érosion.** Le
30 novembre 2026, quatre articles ont décrit un algorithme quantique quasi polynomial
contre certains problèmes de réseaux modulaires, la famille de ML-KEM et ML-DSA. Le
panel CIRG le juge impraticable aujourd'hui mais s'attend à ce qu'il soit amélioré,
et recommande des hybrides de familles différentes et des schémas « remplaçables
rapidement ». En juillet 2026, une attaque trouvée principalement par une IA a fait
retirer HAWK du processus NIST. Une rupture n'est donc pas un scénario théorique :
c'est un événement à prévoir dans le protocole.

**2. Une monnaie confidentielle ne voit pas une contrefaçon.** Si la soundness du
circuit (P1–P7) ou la liaison des engagements (Rescue) tombe, des pièces peuvent être
créées dans le pool confidentiel sans qu'aucun observateur ne le voie. C'est le risque
qu'a affronté Zcash en 2018.

**3. Obscura a déjà les prérequis.** Valeurs publiques aux frontières (émission
publique ADR-002, frais publics), finalité sans réorganisation (ADR-001), versions
d'algorithme refusées par leur nom (migration T1).

## Décision

**Introduire une garde à trois mécanismes, dont aucun ne dépend d'une hypothèse
cryptographique.**

1. **Tourniquet.** Le ledger est découpé en **pools**. Chaque pool déclare les
   familles d'hypothèses dont il dépend (`Famille`) et tient un **solde public**
   (entrées publiques − sorties publiques). Une sortie supérieure au solde est la
   signature d'une contrefaçon : elle est refusée et le pool est **gelé**.
2. **Disjoncteur.** Les sorties d'un pool sont plafonnées par époque, en points de
   base du solde de début d'époque, avec un plancher absolu. Le disjoncteur ne gèle
   pas : il limite le débit.
3. **Canaris par famille.** Pour chaque famille, une récompense publique est
   verrouillée sous un défi que SEULE une rupture de cette famille permet de résoudre :
   préimage ou collision Rescue (vérifiées nativement), signature valide sous une clé
   ML-DSA « rien dans les manches », déchiffrement d'un défi ML-KEM ou HQC, preuve
   STARK acceptée pour un énoncé insatisfaisable. Une réclamation valide déclare la
   famille **compromise**, gèle exactement les pools qui en dépendent et interdit
   d'en ouvrir de nouveaux.

Un pool gelé n'accepte plus que la **migration** vers un pool sain : soumise au
tourniquet (jamais plus que le solde public), exemptée du disjoncteur. Depuis un pool
actif, la migration reste soumise au disjoncteur, faute de quoi elle le contournerait.

## Garanties

| Garantie | Nature |
| --- | --- |
| On ne retire jamais d'un pool plus que ce qui y est entré | Inconditionnelle (arithmétique sur valeurs publiques) |
| La perte par époque d'un pool est bornée | Inconditionnelle |
| Une rupture signalée gèle exactement les pools exposés | Conditionnelle à la réclamation du canari |
| La masse monétaire visible ne peut pas être gonflée | Inconditionnelle |

Ce que la garde ne garantit PAS : que les détenteurs honnêtes d'un pool compromis ne
soient pas dilués avant le gel ; qu'un attaquant réclame le canari plutôt que
d'exploiter la faille en silence (la récompense et le disjoncteur rendent l'exploitation
silencieuse moins rentable, pas impossible).

## Options considérées

- **Rien (statu quo).** Une rupture serait invisible et non bornée. Rejeté.
- **Canari unique contre le quantique**, comme la proposition de BitMEX Research
  pour Bitcoin (avril 2026). Ne couvre qu'une famille et déclenche une réponse
  globale. Rejeté au profit d'un canari par famille et d'une réponse ciblée.
- **Gel global sur rupture.** Simple, mais punit des pools sains. Rejeté.
- **Disjoncteur sans plancher.** Bloque les petits pools. Rejeté.

## Conséquences

- Les retraits légitimes massifs doivent être étalés ; les coffres à délai (chantier 8
  du plan de durcissement) servent de file d'attente.
- Les pools deviennent l'unité de migration cryptographique : changer de commitment
  (ADR-006) ou de KEM = ouvrir un nouveau pool et migrer par le tourniquet.
- L'état de garde devra entrer dans la racine d'état et dans `PROTOCOL.md`.
- Quatre domaines de hachage nouveaux (`EngagementAlea`, `EngagementVecteur`,
  `CanariCible`, `Canari`) ; les tags existants sont inchangés.

## Résidus, écrits et non résolus

- Financement des récompenses des canaris (part de l'émission `R(h)` ?).
- Dimensionnement du plafond et de l'époque (pourcentage, durée).
- Vérifieurs natifs pour les familles autres que Rescue.
- Course entre réclamation du canari et exploitation silencieuse : à modéliser.

## Actions

1. **Avant tout push sur le dépôt public** : trancher la stratégie de propriété
   intellectuelle (publication défensive datée ou dépôt de brevet), le dépôt étant
   public sous `MIT OR Apache-2.0`.
2. Plan de branchement dans `apply_proved_tx` et la validation de bloc.
3. Vérifieurs ML-DSA (clé « rien dans les manches ») et soundness (énoncé
   insatisfaisable).
4. Exercice public de rupture sur testnet : canari réclamé, gel, migration, continuité.
