# ADR-006 : la confidentialité éternelle de l'historique

**Statut :** **PROPOSÉ** le 2026-12-05 — programme de recherche, avec un verrou ouvert.
**Décideur :** l'auteur du projet.
**Portée :** fixe l'OBJECTIF (une confidentialité de l'historique valable contre un
adversaire de puissance de calcul illimitée) et les quatre briques qui y mènent.
Prototype livré pour la première brique : `crates/proved-hash/src/engagement_masquant.rs`.

---

## Contexte

`docs/POST_QUANTIQUE.md` le dit déjà : pour une chaîne publique, une rupture
cryptographique est **rétroactive**. Tout ce qui est publié aujourd'hui pourra être
attaqué dans vingt ans. Les monnaies confidentielles existantes protègent leurs
chiffrés par une seule famille post-quantique (réseaux euclidiens pour Neptune, TzEL,
Abelian) ; Monero (FCMP++) protège le passé contre un oracle de logarithme discret,
mais ses engagements restent sur courbes elliptiques. Aucune ne revendique une
confidentialité de l'historique **inconditionnelle**, liens entre dépenses compris.

Loi de départ : un engagement ne peut pas être à la fois parfaitement masquant et
parfaitement liant. On choisit le **masquage** comme garantie éternelle ; la liaison
(l'impossibilité de créer de la monnaie) reste calculatoire, et ses dégâts sont bornés
par la garde (ADR-005).

## Décision

**Viser une confidentialité de l'historique statistique, au moyen de quatre briques
réunies.**

1. **Engagements statistiquement masquants.** `cm = (H(x), m + A·x)` avec un aléa
   `x` de 16 éléments et une matrice publique `A` dérivée « rien dans les manches ».
   Borne prudente du prototype : 90 bits de sécurité statistique. Liaison : collision
   de Rescue. Prototype et démonstration constructive du masquage dans
   `engagement_masquant.rs`.
2. **Nullifiers impossibles à relier, même pour un adversaire illimité.** L'aléa `ρ`
   de la note n'apparaît nulle part en clair ; il n'est contenu que dans l'engagement
   masquant. Chaque nullifier est alors le hachage d'un couple dont une moitié est
   invisible.
3. **Preuves STARK statistiquement à divulgation nulle.** Feuilles de Merkle de la
   trace salées (aléa d'au moins deux fois la sortie du hachage) et polynômes de
   masquage. À intégrer à la phase 3z.
4. **Aucun chiffré sur la chaîne.** La note est remise au destinataire hors chaîne.

## Verrous et hypothèses

- **Verrou 1 (brique 2)** : l'argument d'indépendance entre nullifiers et
  engagements est établi dans le modèle de l'oracle aléatoire ; une preuve dans un
  modèle plus strict est un problème ouvert.
- **Hypothèse (brique 1)** : le lemme du hachage résiduel est appliqué avec une
  matrice fixe dérivée de `H` ; la preuve rigoureuse est à rédiger.
- **Coût (brique 3)** : la taille de preuve augmente ; à mesurer.
- **Limite (brique 4)** : le canal hors chaîne reste calculatoire, sauf clé à usage
  unique échangée en personne. Les métadonnées réseau sont hors périmètre.

## Options considérées

- **Rester calculatoire, avec deux familles post-quantiques** (chantier 2 du plan).
  Nécessaire en tout état de cause, mais insuffisant : la garantie reste datée.
- **Engagements de Pedersen** (parfaitement masquants). Liaison fondée sur le
  logarithme discret, cassée par Shor. Rejeté.
- **Garder les notes chiffrées sur la chaîne avec un triple KEM.** Réduit le risque
  mais le laisse entier pour un adversaire illimité. Conservé seulement comme option
  de transition.

## Conséquences

- Engagement d'environ 104 octets au lieu de 32 ; quelques contraintes linéaires de
  plus dans le circuit.
- Changement de commitment = nouveau pool, migration par le tourniquet (ADR-005).
- La découverte des paiements entrants ne peut plus reposer sur un chiffré publié.

## Actions

1. Note de recherche : définitions, énoncés et esquisses de preuve des briques 1 et 2,
   relue par un cryptographe extérieur ; publication (ePrint) si elle tient. C'est
   aussi la preuve d'antériorité.
2. Version AIR de l'engagement masquant ; mesure de taille et de temps.
3. Mesure du surcoût de la brique 3.
4. Protocole de remise hors chaîne et de récupération de portefeuille.
