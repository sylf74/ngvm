# Écarts DAT VERDICT v0.8 vs NGVM — avis documenté (V2)


## Lisez-moi

| Rubrique | Contenu |
|---|---|
| Objet | Avis documenté sur les écarts entre le DAT VERDICT v0.8 (14/10/2026, brouillon) et l'état du dépôt NGVM examiné le 25/11/2026, question par question, en gardant le texte original du questionnaire. Pensé pour être repris tel quel comme prompt si le sujet est converti en merge request. |
| Portée de l'avis | Avis d'assistant basé sur la lecture des documents HLD/LLD du dépôt ngvm (docs/hld, docs/lld) et des greps ciblés dans le code. Ce n'est ni une recette, ni un audit de sécurité, ni une décision d'architecture : chaque ligne reste à valider par les équipes responsables avant toute inscription ferme à la roadmap. |
| Comment lire les onglets | « Synthese des ecarts » reprend le tableau de synthèse du questionnaire tel quel, avec une colonne d'avis ajoutée. Les onglets 1 à 5 reprennent chaque question (Qxx) avec : le texte intégral de la question, l'état vérifié dans NGVM, mon avis argumenté, et une proposition pour chacun des 5 champs de décision du questionnaire d'origine (statut, choix/justification, responsable/échéance, roadmap, validation). |
| Code couleur (colonne Statut propose) | Vert = retenu ; jaune = à approfondir avant décision ; gris = hors roadmap proposé ; orange = à arbitrer en atelier (désaccord ou choix structurant). |
| Ordre recommande pour l'atelier | Le questionnaire d'origine recommande de traiter d'abord Q01-Q03, Q07-Q08, Q11, Q16, Q19 et Q25 : compatibilité fonctionnelle, contrats de données, historique, architecture et dimensionnement. Ces lignes sont repérées par 'Oui' dans la colonne 'Prioritaire atelier'. |
| Usage ulterieur | Si le sujet est converti en merge request, copier les colonnes 'Avis assistant', 'Statut propose' et 'Choix / justification propose' comme contenu de la description de MR ou comme prompt de départ pour l'agent qui implémentera les points retenus ; ne pas copier les décisions proposées comme des décisions actées sans relecture humaine. |


## Synthese des ecarts

| Sujet | DAT d'origine | NGVM examine | Qualification | Avis assistant |
|---|---|---|---|---|
| Decision | Matrice a 27 regles en phase 1 ; EPSS exclu | Arbre CISA, delais BOD et EPSS utilise par defaut pour certaines escalades | Choix different | Confirme dans le code : `docs/lld/triage-prioritization.md` decrit la table CISA Coordinator (36 lignes) + table BOD 26-04 (16 lignes), pas une matrice a 27 regles ; la politique de livraison (§4.4) remonte explicitement a ATTEND des que EPSS >= 0.1. Les deux modeles sont defendables (SSVC est le standard CISA, publie et outille ; la matrice du DAT est peut-etre plus proche d'un referentiel client). Avis : ne pas migrer vers la matrice sans une comparaison chiffree sur un historique reel (cf. Q01/Q02) ; le cout de maintenir les deux en parallele parait disproportionne tant qu'aucun ecart mesure de resultat n'est documente. |
| Sources et inventaire | Scans, CMDB et recherche dans VI pour les actifs non scannes | CMDB iTop, inventaires declares et renseignement multi-sources ; contrat VI du DAT non identifie | Partiel / different | Confirme : NGVM a une inventaire multi-sources tres riche (SSH, Wazuh, SentinelOne, Cyberwatch, SNMP/CMDB, SBOM, OSV, memoire) documentee en detail dans `docs/lld/vulnerability-detection.md`, mais la source 'via intel-serve' (VI partagee) sert des enregistrements par identifiant CVE (NVD, KEV, EPSS, CERT-FR, GTI), pas une recherche par produit/version avec garanties de fraicheur comme semble l'exiger le DAT. Avis : le contrat VI du DAT (Q07) est la vraie question structurante ici ; l'inventaire en lui-meme est largement couvert, souvent au-dela du DAT (composants, SBOM, in-memory). |
| Identite | Actif x CVE x composant | Actif x CVE, avec observations regroupees | Choix different | Nuance importante : le LLD lui-meme (`docs/lld/triage-prioritization.md` et `docs/hld/40-dispatch-capitalization.md`) definit la 'Stable identity' comme '(asset, CVE, component)', donc au niveau composant comme le DAT. Le tableau de synthese du questionnaire parait donc en avance sur un etat deja documente dans le LLD - a verifier si c'est l'implementation qui n'a pas encore rattrape le LLD, ou si le LLD a change depuis la redaction du questionnaire. Avis : clarifier ce point avant l'atelier, il conditionne la reponse a Q11. |
| Cycle de vie | Etats complets, acceptation de risque et correction verifiee | Historique, fermeture verifiee et reouverture ; acceptation formelle et journal complet non identifies comme realises | Partiel | Partiellement inexact : l'acceptation de risque existe deja et est documentee comme en place (`exceptions.yaml`, CVE, asset, justification, approbateur, date d'expiration, changee par merge request approuvee par l'approbateur du risque, `docs/hld/30-triage-prioritization.md`). Ce qui manque reellement est l'interface/API dediee (le DAT semble en demander une) et la preuve d'un parcours d'approbation outille hors MR. Avis : requalifier en 'retenu, a completer' plutot que 'partiel/non demontre' pour le mecanisme d'acceptation lui-meme ; le vrai sujet ouvert est Q14 (API vs MR). |
| Audit et rejeu | Manifeste signe et journal append-only chaine, ancre hors cellule | Hash de politique notamment ; manifeste complet et journal chaine annonces parmi les ajouts | Non demontre | Plus avance que 'non demontre' : le manifeste de run (hash de chaque entree/sortie, versions code/politique/tables SSVC) est deja documente comme livre en v0.9.x (`docs/lld/triage-prioritization.md` §manifest), et le journal de decision append-only hash-chaine est planifie en P1 (prochaine priorite), pas simplement 'annonce'. Ce qui manque reellement : la signature du manifeste et l'ancrage hors cellule (aucune mention trouvee). Avis : distinguer 'deja livre', 'planifie P1' et 'absent' au lieu d'un seul 'non demontre' qui sous-estime l'existant. |
| Deploiement et securite | Cellule physique par client, Grafana par perimetre, Vault, air-gap | Namespace et base par tenant possibles ; portails eventuellement partages | Different / conformite a demontrer | Confirme et documente explicitement comme un choix assume (`docs/hld/00-product-strategy.md` D13, D15 et `tenants.svg`) : isolation logique par tenant (namespace, RLS, NetworkPolicy) avec option de cluster dedie par client si le client l'exige, jamais d'isolation physique obligatoire par defaut ; pas de Vault en place (secrets en CI/CD ou Kubernetes Secrets, HSM 'plus tard') ; aucune mention d'air-gap trouvee. Avis : c'est le plus grand ecart structurant du lot (Q19-Q22) ; il merite un arbitrage explicite au niveau produit/securite, pas une simple ligne de roadmap, car il touche le modele commercial (cellule dediee vs mutualisee). |
| Performance | Jusqu'a 30 M de findings ; duree d'une heure proposee | Pas de preuve de cette cible identifiee | Non demontre | Confirme : aucun chiffre de dimensionnement ni de benchmark trouve dans les HLD/LLD lus. Avis : ne pas fixer cet engagement sans un test de charge sur un jeu de donnees represent at if ; proposer de le traiter comme un chantier de qualification distinct (Q25), avec le materiel et le jeu de test explicitement definis avant toute promesse contractuelle. |


## 1 Modele de decision

| ID | Sujet | Statut proposé | Choix / justification proposé | Prioritaire atelier |
|---|---|---|---|---|
| Q01 | Matrice ou arbre actuel | A arbitrer (atelier) | Garder l'arbre CISA par defaut ; etudier un mapping de politique par tenant si un client l'exige contractuellement, plutot qu'un second moteur de decision | Oui |
| Q02 | Utilisation de l'EPSS | Retenu | Conserver EPSS comme signal d'escalade entre TRACK et ATTEND, de façon paramétrable (choix du client) ; lancer une etude retrospective du seuil 0.1 sur l'historique disponible avant de le figer dans un contrat client | Oui |
| Q03 | Phase 2 et TRACK* | Hors roadmap | Conserver le mapping track* -> ATTEND par defaut ; reevaluer uniquement si un client demande un SLA specifique pour ce cas | Oui |
| Q04 | CVSS environnemental et contexte de securite | A approfondir | Identifier un cas concret non couvert par le graphe d'exposition (D21) avant d'envisager un CVSS environnemental ; sinon, classer hors roadmap | Non |
| Q05 | Baisses de priorite et oscillations | Retenu | Prioriser la livraison de l'alerte P1 (sortie d'ACT sans remediation verifiee) ; reporter la question de l'hysteresis a une mesure post-production | Non |
| Q06 | Valeurs par defaut et faux negatifs | A approfondir | Construire l'indicateur 'part des ACT fondes sur une hypothese' a partir des review flags existants avant de fixer des seuils de tolerance | Non |

### Détail par question


### Q01 — Matrice ou arbre actuel ? Faut-il reproduire la matrice du DAT ou conserver le modele actuel de NGVM : conformite stricte aux 27 regles, coexistence par client ou adoption de l'arbre CISA actuel ?

- **Epic / Section** : 1. Modele de decision
- **Reference DAT** : DAT §7 et ADR-010
**Etat NGVM verifie / sources**

NGVM applique la table CISA Coordinator (36 combinaisons track/track*/attend/act) + la table BOD 26-04 (16 lignes de delai), construites et testees par `scripts/make_decision_diagrams.py` avec verification en CI de toutes les combinaisons menant a ACT (`docs/lld/triage-prioritization.md`). Pas de matrice a 27 regles en place.

**Avis assistant**

Le modele SSVC/CISA est un standard public, documente, outille et deja teste en CI ; reconstruire une matrice proprietaire a 27 regles ajoute un cout de maintenance (double jeu de regles a faire evoluer avec chaque nouvelle table CISA) sans gain evident de securite. Mon avis : garder l'arbre CISA comme moteur par defaut et ne reconsiderer la matrice que si un client impose contractuellement son propre referentiel ; dans ce cas, la 'coexistence par client' (une politique de mapping par tenant plutot qu'un second moteur) est la voie la moins couteuse techniquement.

- **Statut propose** : A arbitrer (atelier)
- **Choix / justification propose** : Garder l'arbre CISA par defaut ; etudier un mapping de politique par tenant si un client l'exige contractuellement, plutot qu'un second moteur de decision
- **Responsable / echeance propose** : Equipe verdict / avant l'atelier
- **Roadmap propose** : A ajouter (etude de faisabilite du mapping par tenant) si la demande client se confirme
- **Validation proposee** : Comparaison documentee sur un historique de decisions reel entre matrice DAT et arbre CISA, ecarts de priorisation chiffres et discutes avec le client concerne
- **Prioritaire atelier** : Oui
**WS - Avis**

Aucune objection

à adapter



### Q02 — Utilisation de l'EPSS. L'EPSS doit-il etre exclu, comme dans le DAT, ou conserve comme signal d'escalade dans NGVM ? Faut-il comparer les deux sur un historique avant decision ?

- **Epic / Section** : 1. Modele de decision
- **Reference DAT** : DAT §7.10 et ADR-012
**Etat NGVM verifie / sources**

EPSS est deja un signal d'escalade actif par defaut : la politique de livraison (`triage-prioritization.md` §4.4) remonte vers ATTEND au minimum des que EPSS >= 0.1, et EPSS figure dans `triage.csv` et dans le tri des lignes (apres ACT/ATTEND/TRACK, tri par EPSS decroissant).

**Avis assistant**

L'EPSS est un signal probabiliste reconnu (FIRST.org) qui reduit le risque de faux negatifs sur des CVE non encore dans KEV ; l'exclure reviendrait a perdre un signal precoce d'exploitation. Mon avis : garder EPSS mais documenter precisement le seuil (0.1) et le faire varier dans une etude retrospective avant de le figer contractuellement, car un seuil mal calibre genere soit du bruit (trop d'ATTEND) soit des angles morts (seuil trop haut).

- **Statut propose** : Retenu
**Choix / justification propose**

Conserver EPSS comme signal d'escalade entre TRACK et ATTEND, de façon paramétrable (choix du client) ; lancer une etude retrospective du seuil 0.1 sur l'historique disponible avant de le figer dans un contrat client

- **Responsable / echeance propose** : Equipe verdict / 1 sprint pour l'etude retrospective
- **Roadmap propose** : Deja couvert (implementation) ; a ajouter (etude de calibrage du seuil)
- **Validation proposee** : Rapport de calibrage du seuil EPSS avec taux de faux positifs/negatifs sur un historique d'au moins un trimestre
- **Prioritaire atelier** : Oui
**WS - Avis**

Ajouter l'EPSS comme indicateur dans le DAT, voir quelle importance on lui donne dans le système de prio et les impactes que cela engendre **v0.34.1** : la politique ne peut plus que monter une décision (`decision_mapping` qui ferait baisser = refusé), EPSS géré comme une plage avec retrait explicite du relèvement si l'EPSS redescend sous le seuil bas. → peut sortir de la case "à trancher en atelier".

- **PO avis** : VALIDE (en l'absence du PO :))


### Q03 — Phase 2 et TRACK*. La phase 2 du DAT reste-t-elle pertinente ? NGVM utilise deja Automatable et Public Well-being et transforme le resultat interne TRACK* en ATTEND par defaut. Faut-il exposer TRACK* comme niveau distinct, avec SLA et traitement propres ?

- **Epic / Section** : 1. Modele de decision
- **Reference DAT** : DAT §7.9
**Etat NGVM verifie / sources**

Confirme : la table CISA Coordinator produit nativement track/track*/attend/act ; `track*` est mappe par defaut vers ATTEND dans la politique de livraison, et seuls ACT/ATTEND/TRACK sont exposes aux analystes et au reporting (`ssvc_decision` interne vs `delivery_decision` externe).

**Avis assistant**

Le mapping actuel simplifie la lecture cote client (3 niveaux au lieu de 4) ; exposer TRACK* en niveau distinct n'apporte de valeur que si un SLA ou un traitement reellement different lui est associe. Mon avis : ne pas exposer TRACK* tant qu'aucun besoin client concret ne le justifie, car cela complexifie le reporting et les dashboards SLA pour un gain incertain ; documenter neanmoins le mapping actuel comme un choix explicite (ADR) plutot qu'un detail d'implementation.

- **Statut propose** : Hors roadmap
- **Choix / justification propose** : Conserver le mapping track* -> ATTEND par defaut ; reevaluer uniquement si un client demande un SLA specifique pour ce cas
- **Responsable / echeance propose** : Equipe verdict / documentation ADR a bref delai
- **Roadmap propose** : Hors roadmap (sauf demande client documentee)
- **Validation proposee** : ADR publiee documentant le choix et les conditions de reouverture du sujet
- **Prioritaire atelier** : Oui
- **WS - Avis** : Garder les 4 outputs: track, track*, attend, act.


### Q04 — CVSS environnemental et contexte de securite. Faut-il appliquer le CVSS environnemental plafonne au score de base et le proxy exposition x capacite de detection du DAT ? Qui fournit et maintient les sensibilites C/I/A et les capacites de detection ?

- **Epic / Section** : 1. Modele de decision
- **Reference DAT** : DAT §7.3-7.4
**Etat NGVM verifie / sources**

Non trouve dans les LLD lus : NGVM calcule l'exposition via un graphe d'actifs observe (D21, chemins reseau avec preuve) plutot que via un CVSS environnemental declare par le client ; aucune mention de plafonnement du score de base par le vecteur environnemental.

**Avis assistant**

Le modele NGVM (exposition prouvee par un graphe observe) est, sur le papier, plus robuste qu'un CVSS environnemental declaratif, car il reduit la dependance a des sensibilites C/I/A saisies manuellement et rarement tenues a jour. Mon avis : ne pas ajouter un second mecanisme redondant sans montrer un cas ou le graphe d'exposition ne suffit pas ; si le besoin est reel (ex. criticite metier fine par actif), l'integrer comme un attribut de priorite plutot que recreer un calcul CVSS parallele.

- **Statut propose** : A approfondir
- **Choix / justification propose** : Identifier un cas concret non couvert par le graphe d'exposition (D21) avant d'envisager un CVSS environnemental ; sinon, classer hors roadmap
- **Responsable / echeance propose** : Equipe verdict / a cadrer en atelier
- **Roadmap propose** : A determiner
- **Validation proposee** : Cas d'usage documente ou le graphe d'exposition D21 echoue a representer un risque reel
- **Prioritaire atelier** : Non
- **WS - Avis** : Retenir le modele NGVM


### Q05 — Baisses de priorite et oscillations. Une baisse de ACT doit-elle declencher une alerte SOC ? Faut-il une hysteresis et, si oui, apres combien de recalculs ? Ce dernier point reste ouvert dans le DAT.

- **Epic / Section** : 1. Modele de decision
- **Reference DAT** : DAT §7.7, PF-07
**Etat NGVM verifie / sources**

Deja documente comme priorite P1 : 'Une sortie de ACT sans remediation verifiee... leve un evenement de securite ; le journal de decision est append-only et hash-chaine' (`docs/lld/triage-prioritization.md`, Downgrade alert). Aucune hysteresis documentee.

**Avis assistant**

L'alerte sur sortie non verifiee d'ACT est deja la bonne regle de principe (une baisse de priorite sans preuve de remediation est suspecte). Le DAT reste lui-meme sans reponse sur le nombre de recalculs avant hysteresis : ce n'est donc pas un ecart a trancher unilateralement cote NGVM. Mon avis : livrer l'alerte P1 d'abord (deja planifiee), puis mesurer le taux d'oscillation reel en production avant de fixer un seuil d'hysteresis arbitraire qui pourrait masquer de vraies baisses de risque.

- **Statut propose** : Retenu
- **Choix / justification propose** : Prioriser la livraison de l'alerte P1 (sortie d'ACT sans remediation verifiee) ; reporter la question de l'hysteresis a une mesure post-production
- **Responsable / echeance propose** : Equipe verdict / P1 (prochaine iteration)
- **Roadmap propose** : Deja couvert (conception), a ajouter (implementation + mesure hysteresis)
- **Validation proposee** : Journal d'alertes de sortie d'ACT actif en production pendant un mois sans faux positifs majeurs avant d'envisager une hysteresis
- **Prioritaire atelier** : Non
**WS - Avis**

**v0.34.1** : la politique ne peut plus que monter une décision (`decision_mapping` qui ferait baisser = refusé), EPSS géré comme une plage avec retrait explicite du relèvement si l'EPSS redescend sous le seuil bas. → peut sortir de la case "à trancher en atelier".



### Q06 — Valeurs par defaut et faux negatifs. Quelles valeurs par defaut et quelle tolerance aux faux negatifs sont acceptables ? Faut-il mesurer separement les ACT fondes sur des hypotheses et fixer des seuils apres un pilote ?

- **Epic / Section** : 1. Modele de decision
- **Reference DAT** : DAT §7.6, PF-03, PF-08 et PF-09
**Etat NGVM verifie / sources**

Les decisions distinguent deja des 'review flags' et des raisons d'escalade (`reasons`, `needs review` dans `triage.csv`), mais aucune mesure chiffree separant les ACT bases sur des hypotheses de ceux bases sur des preuves n'a ete trouvee dans les LLD.

**Avis assistant**

Mon avis : c'est une bonne pratique a formaliser plutot qu'un ecart a corriger dans le code dans l'immediat ; NGVM a deja la matiere brute (review flags, source de chaque valeur SSVC) pour construire cet indicateur sans nouveau developpement lourd - c'est surtout un sujet de reporting (cf. Q24).

- **Statut propose** : A approfondir
- **Choix / justification propose** : Construire l'indicateur 'part des ACT fondes sur une hypothese' a partir des review flags existants avant de fixer des seuils de tolerance
- **Responsable / echeance propose** : Equipe verdict + reporting / apres un pilote de 4-6 semaines
- **Roadmap propose** : A ajouter (indicateur de reporting)
- **Validation proposee** : Indicateur publie dans le reporting et seuils de tolerance proposes sur la base du pilote
- **Prioritaire atelier** : Non
- **WS - Avis** : Garder les valeurs par défaut et exiger les clients qu'ils fournissent des valeurs réelles


## 2 Sources inventaire identite

| ID | Sujet | Statut proposé | Choix / justification proposé | Prioritaire atelier |
|---|---|---|---|---|
| Q07 | Contrat de la source VI | A arbitrer (atelier) | Documenter formellement le contrat reel de via intel-serve (sources couvertes, cadence, absence de garantie de couverture par produit) et le comparer explicitement aux exigences PS-01/PS-02/PS-13 du DAT | Oui |
| Q08 | Actifs scannes et inventories | Retenu | Conserver la consolidation multi-sources ; documenter explicitement la regle de priorite entre sources en cas de divergence (quelle source fait foi, avec quelle date) | Oui |
| Q09 | Applications de la CMDB | A approfondir | Ne pas etendre le role de la CMDB aux applications/versions par defaut ; ne l'envisager que pour les actifs identifies sans couverture agent/scan (angle mort, Q10) | Non |
| Q10 | Angles morts de l'inventaire | Retenu | Construire un rapport d'angles morts agrege a partir des signaux de couverture deja calcules (D21, export CMDB), destine aux analystes et au RSSI client | Non |
| Q11 | Identite au niveau du composant | A arbitrer (atelier) | Verifier dans le code (pas seulement le LLD) si l'identite de finding est deja (asset, CVE, component) ou encore (asset, CVE) ; trancher la question de migration en fonction du resultat | Oui |
| Q12 | CVE sans enregistrement de renseignement | Retenu | Remplacer l'ignorance silencieuse par une decision conservatrice par defaut (ex. ATTEND, motif explicite) plutot que de bloquer le run entier | Non |
| Q13 | Actifs retires et vulnerabilites sans CVE | A arbitrer (atelier) | Clore (sans supprimer) les findings d'un actif retire pour garder l'historique d'audit ; etendre le modele d'identite aux vulnerabilites sans CVE via un identifiant interne, en coherence avec le traitement deja existant des ids GHSA/PYSEC/MAL- dans OSV | Non |

### Détail par question


### Q07 — Contrat de la source VI. VI est-elle obligatoire ? Si oui, quel est son contrat reel : recherche par produit/version, couverture, authentification, quotas, fraicheur et integrite des reponses ? Le service partage VIA actuel fournit notamment des enregistrements par identifiant CVE ; ce n'est pas, en soi, le contrat VI decrit dans le DAT.

- **Epic / Section** : 2. Sources, inventaire, identite
- **Reference DAT** : DAT §5.3, PS-01, PS-02 et PS-13
**Etat NGVM verifie / sources**

Confirme par les LLD et HLD : `via intel-serve` collecte et sert des enregistrements publics (NVD, KEV, EPSS, CERT-FR) par identifiant CVE, sur un token de lecture par tenant sans identite client (`docs/hld/00-product-strategy.md` D17). Le matching produit/version se fait cote detection (D20, `purl`, CSAF/VEX), pas via une API de recherche VI dediee exposant explicitement fraicheur et quotas par produit.

**Avis assistant**

C'est la question la plus structurante du lot, a juste titre deja signalee comme prioritaire par le questionnaire. Mon avis : NGVM a un modele coherent (collecte publique mutualisee + matching local par purl/CPE), mais si le DAT engage contractuellement un SLA de fraicheur ou une couverture par produit specifique, il faut documenter noir sur blanc ce que le service partage garantit (et ne garantit pas) avant toute signature, plutot que de supposer une equivalence.

- **Statut propose** : A arbitrer (atelier)
**Choix / justification propose**

Documenter formellement le contrat reel de via intel-serve (sources couvertes, cadence, absence de garantie de couverture par produit) et le comparer explicitement aux exigences PS-01/PS-02/PS-13 du DAT

- **Responsable / echeance propose** : Equipe via / avant signature de tout engagement contractuel
- **Roadmap propose** : A ajouter (fiche de contrat de service VI)
- **Validation proposee** : Fiche de contrat VI relue et approuvee conjointement par l'equipe via et les porteurs du DAT
- **Prioritaire atelier** : Oui
**WS - Avis**

VI pas obligatoire, plus comme une option à débloquer en fonction des besoins clients (exple: ils ont un outil de CMDB qui remonte des appli/version, et ils peuvent pas match avec des CVEs)



### Q08 — Actifs scannes et inventories. Que faire lorsqu'un actif est a la fois scanne et inventorie : appliquer la separation du DAT ou conserver la consolidation multi-sources de NGVM ? Comment traiter les divergences et les doublons ?

- **Epic / Section** : 2. Sources, inventaire, identite
- **Reference DAT** : DAT §5.2, PS-08, ADR-013
**Etat NGVM verifie / sources**

NGVM consolide deja plusieurs sources par actif (scans, Wazuh, SentinelOne, Cyberwatch, CMDB, SBOM...) en gardant la source et la date de chaque attribut (`docs/lld/vulnerability-detection.md`), plutot qu'une separation stricte scan/inventaire.

**Avis assistant**

La consolidation multi-sources avec tracabilite de l'origine est, a mon avis, une approche plus robuste que la separation stricte du DAT : elle reduit les doublons grace a une identite d'actif unique, et garde la preuve (quelle source a vu quoi, quand). Le risque reel n'est pas l'absence de separation mais la gestion des divergences entre sources contradictoires (ex. version differente vue par deux scanners).

- **Statut propose** : Retenu
**Choix / justification propose**

Conserver la consolidation multi-sources ; documenter explicitement la regle de priorite entre sources en cas de divergence (quelle source fait foi, avec quelle date)

- **Responsable / echeance propose** : Equipe detect / documentation courte, pas de developpement majeur attendu
- **Roadmap propose** : Deja couvert (modele), a ajouter (regle ecrite de resolution des divergences)
- **Validation proposee** : Regle de priorite entre sources publiee et testee sur au moins un cas reel de divergence
- **Prioritaire atelier** : Oui
- **WS - Avis** : Retenu : Regle de priorite entre sources publiee et doit etre testee sur au moins un cas reel de divergence


### Q09 — Applications de la CMDB. La CMDB doit-elle fournir les applications et versions par actif, en plus de la criticite et du proprietaire actuellement exploites ? Quelles CMDB et quels formats faut-il prendre en charge en premier ?

- **Epic / Section** : 2. Sources, inventaire, identite
- **Reference DAT** : DAT §5.3, PS-04 et PS-07
**Etat NGVM verifie / sources**

A verifier precisement dans le code `cmdb.md` et le connecteur iTop : le questionnaire indique que criticite et proprietaire sont deja exploites depuis la CMDB ; les applications/versions semblent couvertes surtout par les connecteurs d'inventaire (Wazuh, SentinelOne, Cyberwatch), pas par la CMDB elle-meme.

**Avis assistant**

Mon avis : ne pas demander a la CMDB de devenir une source d'inventaire applicatif si des connecteurs dedies (Wazuh, SentinelOne, Cyberwatch) remplissent deja ce role avec une meilleure fraicheur ; la CMDB reste plus fiable pour la criticite metier et le proprietaire, des donnees qu'aucun agent technique ne peut deduire seul. Elargir son usage n'est a envisager que pour des actifs sans aucun agent ni scanner (cf. Q10).

- **Statut propose** : A approfondir
**Choix / justification propose**

Ne pas etendre le role de la CMDB aux applications/versions par defaut ; ne l'envisager que pour les actifs identifies sans couverture agent/scan (angle mort, Q10)

- **Responsable / echeance propose** : Equipe detect / a cadrer avec Q10
- **Roadmap propose** : A determiner
- **Validation proposee** : Liste des actifs sans aucune source applicative, confrontee a la faisabilite d'un import CMDB pour ce sous-ensemble uniquement
- **Prioritaire atelier** : Non
**PO avis**

Garder le scan technique en defaut (deja fiable) + activer en option le mode inventaire CMDB->VI. Pourquoi : couvrir les actifs ou le scan ne passe pas (reseau, acces). But : complementarite, pas de remplacement du scan.



### Q10 — Angles morts de l'inventaire. Faut-il un rapport identifiant les produits non reconnus, les versions inconnues et les actifs sans scan ni inventaire exploitable ? A qui est-il destine et comment sera-t-il actualise ?

- **Epic / Section** : 2. Sources, inventaire, identite
- **Reference DAT** : DAT §5.4 et §5.6, O3
**Etat NGVM verifie / sources**

Des mecanismes de couverture existent deja par brique (ex. le seed CMDB `detect cmdb export triage.json` liste les hotes en etat 'not-in-cmdb' ; le graphe d'exposition D21 documente une 'carte de couverture par source'), mais pas de rapport unifie 'angles morts' transverse identifie.

**Avis assistant**

Mon avis : c'est une bonne demande, peu couteuse a satisfaire car les briques existent deja partiellement (couverture par source du D21, export CMDB) ; il s'agit surtout d'agreger des signaux deja calcules dans un rapport dedie plutot que de construire une nouvelle collecte.

- **Statut propose** : Retenu
- **Choix / justification propose** : Construire un rapport d'angles morts agrege a partir des signaux de couverture deja calcules (D21, export CMDB), destine aux analystes et au RSSI client
- **Responsable / echeance propose** : Equipe verdict + restitution / a chiffrer, candidat court terme
- **Roadmap propose** : A ajouter
- **Validation proposee** : Rapport genere sur au moins un tenant pilote et relu par un analyste
- **Prioritaire atelier** : Non
**PO avis**

Etendre la Coverage existante plutot qu'un rapport O3 separe. Pourquoi : la base (not-in-cmdb, never-scanned...) existe deja. But : ajouter le volet 'non reconnu par VI' (si mode inventaire actif) + export CSV/API pour les proprietaires CMDB.



### Q11 — Identite au niveau du composant. Un meme couple actif/CVE present sur deux paquets ou ports doit-il produire deux findings, deux echeances et deux historiques ? Une migration des identites et des tickets existants serait alors a prevoir.

- **Epic / Section** : 2. Sources, inventaire, identite
- **Reference DAT** : DAT §6.6
**Etat NGVM verifie / sources**

A clarifier en priorite : le tableau de synthese du questionnaire dit que l'identite NGVM est 'actif x CVE', mais le LLD explicite ('Stable identity: asset, CVE, component', `docs/lld/triage-prioritization.md` et `docs/hld/40-dispatch-capitalization.md`) decrit deja une identite au niveau du composant, comme le DAT.

**Avis assistant**

Mon avis : avant de traiter cette question comme un ecart a trancher, il faut verifier si l'implementation actuelle correspond au LLD (identite par composant, donc deja alignee avec le DAT) ou si c'est le LLD qui anticipe un travail pas encore livre. Si le LLD est deja l'etat reel, la migration des identites/tickets evoquee dans la question pourrait ne pas etre necessaire.

- **Statut propose** : A arbitrer (atelier)
**Choix / justification propose**

Verifier dans le code (pas seulement le LLD) si l'identite de finding est deja (asset, CVE, component) ou encore (asset, CVE) ; trancher la question de migration en fonction du resultat

- **Responsable / echeance propose** : Equipe verdict / verification de code avant l'atelier
- **Roadmap propose** : A determiner selon le resultat de la verification
- **Validation proposee** : Extrait de code ou test unitaire montrant la cle d'identite reellement utilisee pour un finding
- **Prioritaire atelier** : Oui
**WS - Avis**

Il faudrait fusionner les tickets correspondant aux memes composants sur des actifs différents, mais il voir dans quelle mesure c'est possible, car il peut avoir des équipes différentes qui s'occupent des actifs (exple: équipe Linux/ équipes Microsoft)



### Q12 — CVE sans enregistrement de renseignement. Que faire si une CVE detectee ne dispose pas d'un enregistrement de renseignement ? NGVM ignore actuellement le finding et signale une erreur ; faut-il plutot publier une decision conservatrice, bloquer le run ou mettre l'element en attente ?

- **Epic / Section** : 2. Sources, inventaire, identite
- **Reference DAT** : DAT §5.3 et §12.6
**Etat NGVM verifie / sources**

Comportement actuel confirme par le questionnaire lui-meme (le finding est ignore, une erreur est signalee) ; non retrouve de mecanisme de decision conservatrice par defaut dans les LLD lus.

**Avis assistant**

Mon avis : ignorer silencieusement une CVE sans enregistrement est le choix le plus risque des trois proposes, car un trou de renseignement (latence NVD, CVE tres recente) peut masquer une vraie urgence. Une decision conservatrice par defaut (ex. ATTEND avec motif 'enregistrement manquant', relance automatique au prochain run) parait preferable a bloquer tout le run, qui penaliserait les autres findings sains.

- **Statut propose** : Retenu
- **Choix / justification propose** : Remplacer l'ignorance silencieuse par une decision conservatrice par defaut (ex. ATTEND, motif explicite) plutot que de bloquer le run entier
- **Responsable / echeance propose** : Equipe via + verdict / a chiffrer
- **Roadmap propose** : A ajouter
- **Validation proposee** : Test demontrant qu'une CVE sans enregistrement produit une decision conservatrice tracee, et non plus un finding ignore
- **Prioritaire atelier** : Non
**PO avis**

Publier le finding en statut conservateur/pending + alerte, sans bloquer le run. Pourquoi : l'ignorer silencieusement (comportement actuel) peut faire disparaitre un vrai risque. But : visibilite garantie sans casser la publication du run.



### Q13 — Actifs retires et vulnerabilites sans CVE. Quel sort donner aux findings d'un actif retire, et a ceux sans identifiant CVE ? Le DAT laisse ces deux sujets ouverts.

- **Epic / Section** : 2. Sources, inventaire, identite
- **Reference DAT** : DAT §3.3, PF-04 et PF-05
- **Etat NGVM verifie / sources** : Non tranche non plus dans les LLD lus pour NGVM ; le DAT lui-meme laisse le sujet ouvert.
**Avis assistant**

Mon avis : comme le DAT ne tranche pas non plus, ce n'est pas un ecart NGVM a corriger en urgence, mais un sujet de conception commun a traiter conjointement en atelier ; proposer par defaut de clore (plutot que supprimer) les findings d'un actif retire, avec conservation de l'historique pour l'audit, et de garder dans le modele d'identite la possibilite d'un identifiant interne pour les vulnerabilites sans CVE (deja le cas pour les enregistrements GHSA/PYSEC/MAL- geres a part dans OSV).

- **Statut propose** : A arbitrer (atelier)
**Choix / justification propose**

Clore (sans supprimer) les findings d'un actif retire pour garder l'historique d'audit ; etendre le modele d'identite aux vulnerabilites sans CVE via un identifiant interne, en coherence avec le traitement deja existant des ids GHSA/PYSEC/MAL- dans OSV

- **Responsable / echeance propose** : Equipe verdict / conjoint avec les porteurs du DAT
- **Roadmap propose** : A determiner
- **Validation proposee** : Regle ecrite et approuvee conjointement, testee sur un cas d'actif retire et un cas de vulnerabilite sans CVE
- **Prioritaire atelier** : Non
**PO avis**

Aligner sur Q12 : statut conservateur + alerte pour les findings sans CVE (plus d'ignore silencieux). Cloturer automatiquement les findings d'un actif retire. Pourquoi : coherence avec Q12, eviter la disparition silencieuse d'un risque. But : rien ne se perd, mais rien ne traine non plus sur un actif disparu.



## 3 Cycle de vie audit

| ID | Sujet | Statut proposé | Choix / justification proposé | Prioritaire atelier |
|---|---|---|---|---|
| Q14 | Acceptation de risque | Retenu | Conserver exceptions.yaml + MR comme mecanisme principal ; n'envisager une interface dediee que pour permettre a des remediateurs sans acces GitLab de demander une exception (workflow de demande, approbation restant par MR) | Non |
| Q15 | Correction verifiee par inventaire | Retenu | Documenter explicitement, source par source, les conditions de preuve d'absence qui autorisent une fermeture, en s'appuyant sur le principe deja en place | Non |
| Q16 | Integrite du journal d'audit | A arbitrer (atelier) | Livrer en priorite le chainage hash du journal de decision (deja P1) ; traiter la signature des acceptations et l'ancrage hors cellule comme un chantier distinct, conditionne a une exigence reglementaire ou contractuelle confirmee | Oui |
| Q17 | Rejeu a l'identique | A approfondir | Confirmer d'abord si le rejeu a l'identique est une exigence contractuelle reelle et pour quels clients, avant d'investir dans la signature et une politique de retention dediee | Non |
| Q18 | Controles bloquants avant publication | A approfondir | Specifier un controle de publication centralise agregeant les signaux existants (rapprochement, variation, perte de source), avec un mecanisme de forcage reserve a un role habilite et trace dans le journal d'audit | Non |

### Détail par question


### Q14 — Acceptation de risque. Quel parcours d'acceptation faut-il ? Qui approuve, quels champs sont obligatoires, comment expire l'acceptation et que voit le remediateur ? Une configuration revue par merge request suffit-elle ou faut-il une interface ou API dediee ?

- **Epic / Section** : 3. Cycle de vie, preuves et audit
- **Reference DAT** : DAT §6.9 et §10.4
**Etat NGVM verifie / sources**

Deja en place et documente comme livre (v0.9.x / P1) : `exceptions.yaml` dans le projet du tenant, avec CVE, actif, justification, approbateur, date d'expiration ; change par merge request approuvee par l'approbateur du risque ; a l'expiration le finding revient (`docs/hld/30-triage-prioritization.md`).

**Avis assistant**

Le mecanisme actuel repond deja a la plupart des exigences listees (qui approuve, champs obligatoires, expiration automatique). Mon avis : le vrai point ouvert est seulement 'MR suffit-elle ou faut-il une interface dediee ?'. Une MR GitLab offre deja une tracabilite native (auteur, date, approbateur, diff) superieure a beaucoup d'interfaces maison ; une interface dediee n'apporte de valeur que si des utilisateurs non techniques (remediateurs) doivent initier une demande sans acces a GitLab.

- **Statut propose** : Retenu
**Choix / justification propose**

Conserver exceptions.yaml + MR comme mecanisme principal ; n'envisager une interface dediee que pour permettre a des remediateurs sans acces GitLab de demander une exception (workflow de demande, approbation restant par MR)

- **Responsable / echeance propose** : Equipe verdict + dispatch / etude courte sur le besoin reel d'interface
- **Roadmap propose** : Deja couvert (mecanisme), a determiner (interface de demande)
- **Validation proposee** : Retour utilisateur d'au moins un remediateur confirmant que la MR est un frein reel avant de developper une interface dediee
- **Prioritaire atelier** : Non
**PO avis**

Garder exceptions.yaml + MR approuvee (justification+expiration deja en place). Ajouter un RBAC avec separation stricte des roles (approbateur de risque != mainteneur matrice). Pourquoi : la mecanique MR suffit, le vrai manque DAT est le controle d'acces separe. But : eviter qu'un meme compte accepte un risque et modifie la matrice.



### Q15 — Correction verifiee par inventaire. La correction par inventaire doit-elle cloturer un finding ? Si oui, quelle observation prouve qu'une application a ete corrigee ou retiree, et comment eviter une cloture lors d'une source indisponible ?

- **Epic / Section** : 3. Cycle de vie, preuves et audit
- **Reference DAT** : DAT §5.2 et §6.9
**Etat NGVM verifie / sources**

Principe deja en place : 'Un finding ferme seulement quand une nouvelle observation confirme l'absence' (lifecycle documente dans plusieurs HLD/LLD) ; le detail de ce qui compte comme 'nouvelle observation' en cas de source indisponible n'est pas explicite dans les extraits lus.

**Avis assistant**

Le principe general ('fermeture seulement sur preuve positive d'absence, jamais par defaut') est deja le bon choix et repond directement au risque souleve par la question (cloture a tort lors d'une source indisponible). Mon avis : le sujet residuel est d'ecrire explicitement, par type de source, ce qui vaut preuve d'absence (ex. agent actif + scan recent sans la vulnerabilite, vs agent injoignable depuis 30 jours qui ne doit jamais cloturer).

- **Statut propose** : Retenu
- **Choix / justification propose** : Documenter explicitement, source par source, les conditions de preuve d'absence qui autorisent une fermeture, en s'appuyant sur le principe deja en place
- **Responsable / echeance propose** : Equipe detect + verdict / documentation, faible effort
- **Roadmap propose** : Deja couvert (principe), a ajouter (matrice de preuve par source)
- **Validation proposee** : Matrice de preuve d'absence par source publiee et relue par l'equipe detect
- **Prioritaire atelier** : Non
**PO avis**

Reutiliser le principe du mode scan : cloture seulement sur preuve positive (CMDB montrant explicitement correction ou retrait de l'application), jamais sur simple disparition. Pourquoi : coherence avec finding_closures existant (deja prudent cote scan). But : eviter une fausse cloture si la CMDB est juste desynchronisee ou muette.



### Q16 — Integrite du journal d'audit. Quel niveau d'audit est obligatoire ? Faut-il un journal metier append-only, chaine et ancre hors de la cellule, avec signature des acceptations et conservation pendant trois ans ?

- **Epic / Section** : 3. Cycle de vie, preuves et audit
- **Reference DAT** : DAT §10.6 et §12.9, ADR-007
**Etat NGVM verifie / sources**

Plus avance que 'non demontre' : un journal d'audit existe deja (`ngvm/audit.py`, table `audit.entries` avec acteur, action, cible, resultat, retention `keep_days`), alimente par chat, pages de revue, dispatch et collecteurs ; un journal de decision append-only et hash-chaine est documente comme priorite P1 (pas encore livre). La signature des acceptations et l'ancrage hors cellule n'ont pas ete retrouves.

**Avis assistant**

Mon avis : distinguer clairement trois niveaux deja differents - (1) journal d'audit general deja livre, (2) chainage hash du journal de decision deja planifie P1, (3) signature cryptographique + ancrage hors cellule, qui semble le seul morceau reellement absent et le plus couteux (necessite une gestion de cles et un tiers d'ancrage). Prioriser d'abord le chainage P1 deja planifie, traiter la signature/ancrage comme un chantier separe dont le besoin reel (reglementaire ? contractuel ?) doit etre confirme.

- **Statut propose** : A arbitrer (atelier)
**Choix / justification propose**

Livrer en priorite le chainage hash du journal de decision (deja P1) ; traiter la signature des acceptations et l'ancrage hors cellule comme un chantier distinct, conditionne a une exigence reglementaire ou contractuelle confirmee

- **Responsable / echeance propose** : Equipe verdict / P1 pour le chainage, a cadrer pour signature+ancrage
- **Roadmap propose** : Deja couvert (audit general), a ajouter (chainage), a determiner (signature/ancrage)
- **Validation proposee** : Test demontrant l'integrite du chainage (detection d'une alteration) ; preuve reglementaire ou contractuelle justifiant la signature/ancrage avant developpement
- **Prioritaire atelier** : Oui
**PO avis**

Prioriser la livraison du journal hash-chaine (actuellement P1/planifie) — Pourquoi : c'est un prerequis de confiance pour les alertes de downgrade (Q05) et les findings publies en statut conservateur (Q12/Q13). But : garantir l'integrite et la non-repudiation du journal d'audit metier avant la GA.



### Q17 — Rejeu a l'identique. Le rejeu a l'identique est-il une exigence contractuelle ? Si oui, quels snapshots, versions de regles, hashes et manifestes signes conserver, et pendant combien de temps ?

- **Epic / Section** : 3. Cycle de vie, preuves et audit
- **Reference DAT** : DAT §8.3 et §12.9
**Etat NGVM verifie / sources**

Base deja en place : chaque run produit un manifeste avec le hash de chaque entree et sortie et les versions de code/politique/tables SSVC (`docs/lld/triage-prioritization.md`, 'Policy version and run manifest', livre en v0.9.x). La signature du manifeste et la duree de conservation ne sont pas precisees dans les extraits lus.

**Avis assistant**

Mon avis : l'essentiel technique du rejeu (versions et hashes captures) existe deja ; ce qui manque est administratif (signature, duree de conservation contractuelle) plutot que technique. Ne pas lancer un nouveau chantier d'ingenierie avant d'avoir la reponse a la premiere question du DAT lui-meme : est-ce une exigence contractuelle reelle, et pour quels clients ?

- **Statut propose** : A approfondir
**Choix / justification propose**

Confirmer d'abord si le rejeu a l'identique est une exigence contractuelle reelle et pour quels clients, avant d'investir dans la signature et une politique de retention dediee

- **Responsable / echeance propose** : Equipe commerciale/produit puis verdict
- **Roadmap propose** : A determiner selon la reponse contractuelle
- **Validation proposee** : Clause contractuelle identifiee citant explicitement le rejeu a l'identique, ou confirmation ecrite qu'aucun client ne l'exige actuellement
- **Prioritaire atelier** : Non
**PO avis**

A approfondir : clarifier si le rejeu a l'identique est une exigence contractuelle avant d'investir — Pourquoi : NGVM a deja un manifeste signe (hash inputs/outputs, versions) mais aucune politique de retention de snapshots documentee. But : ne pas construire un mecanisme de rejeu complet sans besoin contractuel confirme.



### Q18 — Controles bloquants avant publication. Quels controles doivent bloquer une publication : chute du rapprochement, variation des priorites, perte d'une source ou autres ? Qui peut forcer la publication et avec quelle double validation ?

- **Epic / Section** : 3. Cycle de vie, preuves et audit
- **Reference DAT** : DAT §12.5, PE-02
**Etat NGVM verifie / sources**

Des controles de fiabilite existent (ex. 'une base du portail qui refuse chaque run est signalee, pas seulement avertie', v0.23.4 ; coverage par source dans le graphe d'exposition D21), mais aucun mecanisme explicite de blocage de publication avec double validation n'a ete retrouve dans les extraits lus.

**Avis assistant**

Mon avis : NGVM a deja les signaux necessaires (taux de rapprochement, variation de priorites, perte de source) disperses dans plusieurs briques ; il manque un controle de publication centralise qui les agrege et peut bloquer. C'est un gain de surete operationnelle raisonnable a chiffrer, mais la double validation (qui force la publication) est avant tout une question d'organisation/habilitation, pas uniquement technique.

- **Statut propose** : A approfondir
**Choix / justification propose**

Specifier un controle de publication centralise agregeant les signaux existants (rapprochement, variation, perte de source), avec un mecanisme de forcage reserve a un role habilite et trace dans le journal d'audit

- **Responsable / echeance propose** : Equipe verdict / a chiffrer apres specification
- **Roadmap propose** : A ajouter
- **Validation proposee** : Specification relue et un test demontrant qu'une degradation simulee bloque bien la publication par defaut
- **Prioritaire atelier** : Non
**PO avis**

Pas prioritaire, l'alerte actuelle suffit — Pourquoi : NGVM a deja les memes controles de run que le DAT (ecarts de priorites, baisse de volume/actifs), en mode alerte depuis v0.9.x ; le blocage effectif reste P1 mais n'est pas urgent. But : eviter un investissement prematuré avant un cas reel de publication erronee.



## 4 Securite et deploiement

| ID | Sujet | Statut proposé | Choix / justification proposé | Prioritaire atelier |
|---|---|---|---|---|
| Q19 | Isolation entre clients | A arbitrer (atelier) | Confirmer le positionnement produit : isolation logique par defaut avec option physique a la demande (deja le modele NGVM) vs isolation physique obligatoire (modele DAT) ; interdire explicitement la vue operateur detaillee cross-tenant dans tous les cas | Oui |
| Q20 | Cloisonnement par entite | A approfondir | Etudier l'extension du modele RLS existant a un second niveau tenant+entite, si un besoin client concret de filiales/directions cloisonnees est confirme | Non |
| Q21 | Socle de securite avant production | A arbitrer (atelier) | Produire une matrice de responsabilite control par control (NGVM / infrastructure cluster / IdP / client), puis prioriser Vault et la sandbox des parseurs comme lacunes les plus sensibles a combler avant tout engagement production strict | Non |
| Q22 | Fonctionnement air-gap | A arbitrer (atelier) | Ne pas developper de mode air-gap sans client identifie et perimetre fonctionnel explicitement defini au prealable (quelles fonctions restent utiles en mode degrade) | Non |
| Q23 | Donnees sortant du perimetre client | Retenu | Documenter explicitement, flux par flux (VI partage, ITSM, exports chat), les donnees qui sortent du perimetre client et la justification, en s'appuyant sur le modele d'anonymisation deja en place | Non |

### Détail par question


### Q19 — Isolation entre clients. L'isolation physique par client est-elle imperative, ou un cluster partage avec namespace, base et controles reseau par tenant est-il acceptable ? Le portail partage et une vue operateur detaillee doivent-ils etre interdits ?

- **Epic / Section** : 4. Securite et deploiement
- **Reference DAT** : DAT §9.4, §10.7 et §11.9, ADR-004
**Etat NGVM verifie / sources**

Choix assume et documente : isolation logique par defaut (namespace par tenant, secrets et NetworkPolicy par tenant, row-level security dans les bases), avec option de cluster dedie choisie par client (D13, D15, `tenants.svg` : 'Client namespaces never exchange anything'). Portail (Grafana) : organisation separee par tenant, RLS, mais infrastructure potentiellement partagee.

**Avis assistant**

C'est l'ecart le plus structurant du lot a mon avis, car il touche le modele commercial et pas seulement la technique : le DAT semble exiger une isolation physique par defaut, NGVM propose une isolation logique par defaut avec option physique a la demande. Les deux approches sont defendables selon le marche vise (mutualisation economique vs exigence reglementaire stricte de certains clients, ex. secteur public/defense/sante tres sensible). Avis : ne pas trancher ce point comme un simple ecart technique a corriger ; c'est une decision produit/marche qui conditionne le cout de la plateforme.

- **Statut propose** : A arbitrer (atelier)
**Choix / justification propose**

Confirmer le positionnement produit : isolation logique par defaut avec option physique a la demande (deja le modele NGVM) vs isolation physique obligatoire (modele DAT) ; interdire explicitement la vue operateur detaillee cross-tenant dans tous les cas

- **Responsable / echeance propose** : Direction produit + securite / arbitrage prioritaire avant l'atelier technique
- **Roadmap propose** : A determiner (depend de l'arbitrage produit)
- **Validation proposee** : Decision produit actee et documentee en ADR, avec ses consequences commerciales explicitees
- **Prioritaire atelier** : Oui
- **WS - Avis** : Retenu : isolation logique (= on-prem) par defaut avec option physique a la demande (deja le modele NGVM)


### Q20 — Cloisonnement par entite. Faut-il cloisonner les donnees a l'interieur d'un client par entite, independamment des filtres Grafana, avec un role de base et une organisation par perimetre ? NGVM documente aujourd'hui une RLS principalement par tenant.

- **Epic / Section** : 4. Securite et deploiement
- **Reference DAT** : DAT §10.4 et §11.5
**Etat NGVM verifie / sources**

Confirme : la row-level security documentee dans NGVM est structuree par tenant (HLD D13, D15), pas de mention d'un second niveau de cloisonnement par entite/perimetre a l'interieur d'un tenant au niveau base de donnees.

**Avis assistant**

Mon avis : c'est un gain reel si des clients ont des filiales ou directions aux besoins d'acces cloisonnes (ex. holding avec plusieurs filiales sur un seul tenant NGVM). Le risque du filtrage Grafana seul est qu'il reste contournable par un acces direct a la base ou a une API mal filtree. A traiter comme une extension du modele RLS existant (tenant + sous-perimetre) plutot qu'un nouveau mecanisme.

- **Statut propose** : A approfondir
- **Choix / justification propose** : Etudier l'extension du modele RLS existant a un second niveau tenant+entite, si un besoin client concret de filiales/directions cloisonnees est confirme
- **Responsable / echeance propose** : Equipe verdict + portail / a chiffrer apres confirmation du besoin
- **Roadmap propose** : A determiner
- **Validation proposee** : Cas client concret identifie avec plusieurs entites sur un meme tenant necessitant un cloisonnement etanche
- **Prioritaire atelier** : Non
**PO avis**

Pas prioritaire, la RLS par tenant suffit pour l'instant — Pourquoi : aucun cloisonnement infra par entite n'est demande a ce jour, et dupliquer des roles PostgreSQL/organisations Grafana par entite ajoute de la complexite sans besoin confirme. But : ne pas sur-investir avant qu'un client l'exige explicitement.



### Q21 — Socle de securite avant production. Quels controles du DAT sont imperatifs avant production : MFA et reauthentification, mTLS interne, Vault et secrets courts, cles par client, chiffrement, signature des artefacts, journal SIEM et sandbox dediee aux parseurs ? Lesquels peuvent etre assures par l'infrastructure du client ?

- **Epic / Section** : 4. Securite et deploiement
- **Reference DAT** : DAT §10
**Etat NGVM verifie / sources**

Partiellement couvert : OIDC/Keycloak pour l'authentification humaine (pas de mention explicite de MFA obligatoire au niveau NGVM, delegue a l'IdP) ; secrets geres en CI/CD/Kubernetes Secrets, Vault explicitement 'plus tard' (HSM) selon le HLD ; pas de mention de mTLS interne systematique, de sandbox dediee aux parseurs ni de journal SIEM centralise dans les extraits lus.

**Avis assistant**

Mon avis : plusieurs de ces controles sont deja partiellement assures, souvent delegues a l'IdP ou a l'infrastructure du cluster plutot qu'implementes dans NGVM lui-meme - ce qui est une repartition legitime (MFA via Keycloak, chiffrement au niveau du cluster), mais cela doit etre documente explicitement pour ne pas creer un faux sentiment de couverture. Les deux lacunes les plus sensibles sont, a mon avis, le Vault (actuellement repousse) et la sandbox dediee aux parseurs (aucune mention trouvee, alors que le parsing de donnees externes/scanner est une surface d'attaque classique).

- **Statut propose** : A arbitrer (atelier)
**Choix / justification propose**

Produire une matrice de responsabilite control par control (NGVM / infrastructure cluster / IdP / client), puis prioriser Vault et la sandbox des parseurs comme lacunes les plus sensibles a combler avant tout engagement production strict

- **Responsable / echeance propose** : Equipe securite + plateforme / arbitrage prioritaire
- **Roadmap propose** : A ajouter (Vault, sandbox parseurs) ; a determiner pour le reste selon la matrice
- **Validation proposee** : Matrice de responsabilite relue par la securite, et au moins un test de securite sur le parsing de donnees externes
- **Prioritaire atelier** : Non
**WS - Avis**

v0.38.2 ajoute un vrai pipeline sécurité (secrets, SAST, deps, image-scan+SBOM) et v0.34.1 durcit SSH/Grafana/HSTS. Bonne nouvelle, mais les 4 manques identifiés (MFA obligatoire, signature d'artefacts, export SIEM, sandbox des parseurs) ne sont toujours pas traités.

**PO avis**

Lister les manquants (MFA, signature des artefacts, journal SIEM, sandbox parseurs) et les planifier avant prod — Pourquoi : NGVM couvre deja mTLS, secrets en Vault/CI, RLS et TLP, mais ces 4 controles du socle DAT ne sont pas documentes. But : fermer l'ecart de socle de securite avant la mise en production.



### Q22 — Fonctionnement air-gap. L'air-gap est-il requis et avec quel perimetre fonctionnel ? Quelles sources et mises a jour peuvent etre importees hors ligne ? Le mode inventaire doit-il fonctionner sans acces a VI ?

- **Epic / Section** : 4. Securite et deploiement
- **Reference DAT** : DAT §9.5, §10.9 et PS-15
**Etat NGVM verifie / sources**

Aucune mention d'air-gap trouvee dans les HLD/LLD lus ; a l'inverse, l'architecture actuelle suppose des flux reseau (relais de sources, proxy sortant, service VI partage accessible) comme condition de fonctionnement complet.

**Avis assistant**

Mon avis : c'est un ecart reel et non trivial a traiter si des clients air-gap sont vises (defense, OIV tres sensibles). Avant de concevoir un mode degrade, il faut un perimetre fonctionnel explicite (quelles fonctions degradees sont acceptables sans VI ni mises a jour en temps reel), car une bonne partie de la valeur de NGVM (watch quasi temps reel, enrichissement continu) depend justement de la connectivite.

- **Statut propose** : A arbitrer (atelier)
**Choix / justification propose**

Ne pas developper de mode air-gap sans client identifie et perimetre fonctionnel explicitement defini au prealable (quelles fonctions restent utiles en mode degrade)

- **Responsable / echeance propose** : Direction produit / arbitrage avant toute etude technique
- **Roadmap propose** : Hors roadmap (sauf client identifie avec exigence documentee)
- **Validation proposee** : Client identifie avec exigence air-gap ecrite et perimetre fonctionnel degrade valide
- **Prioritaire atelier** : Non
**PO avis**

A approfondir : clarifier le besoin client avant de concevoir un mode air-gap — Pourquoi : aucun mode air-gap n'existe aujourd'hui dans NGVM, et le DAT lui-meme ne le supporte qu'en mode scan (mode inventaire indisponible, PS-15 non tranche). But : eviter de construire un mode couteux sans demande client reelle.



### Q23 — Donnees sortant du perimetre client. Les couples produit/version, la telemetrie MSSP, les exports detailles et les tickets sont-ils autorises, sous quelles conditions ? Le DAT signale des contradictions ou risques residuels sur ces flux.

- **Epic / Section** : 4. Securite et deploiement
- **Reference DAT** : DAT PS-12, PS-14 et PR-08
**Etat NGVM verifie / sources**

Confirme et documente explicitement comme un choix de conception : le service VI partage 'ne garde jamais qui a envoye' les technologies et les 'droppe' apres 48h sans tenant actif ; la radar 'ne sait jamais quel client a quoi' (HLD D17, `watch.svg`). C'est donc deja concu pour minimiser la sortie de donnees identifiantes, mais des couples produit/version transitent bien vers le service partage.

**Avis assistant**

Mon avis : le modele actuel (anonymisation par conception, retention courte de 48h) est deja une bonne reponse partielle au risque souleve par le DAT ; le point residuel est de documenter explicitement, pour chaque flux sortant (VI, tickets ITSM, exports), ce qui sort reellement et sous quelle justification, plutot que de laisser le DAT constater des 'contradictions' sur un sujet deja en grande partie traite par conception.

- **Statut propose** : Retenu
**Choix / justification propose**

Documenter explicitement, flux par flux (VI partage, ITSM, exports chat), les donnees qui sortent du perimetre client et la justification, en s'appuyant sur le modele d'anonymisation deja en place

- **Responsable / echeance propose** : Equipe via + dispatch + chat / documentation, faible effort
- **Roadmap propose** : Deja couvert (conception), a ajouter (documentation consolidee)
- **Validation proposee** : Fiche de flux de donnees sortantes relue par la securite et le RSSI d'au moins un client
- **Prioritaire atelier** : Non
**PO avis**

Pas d'action, le flux actuel est deja minimal (equivalent RG-12/ENF-S05) — Pourquoi : NGVM n'envoie a VI que des couples editeur/produit/version dedupliques, sans identifiant client ni actif, deja conforme a l'esprit du DAT. But : maintenir cette discipline sans ajouter de flux sortant supplementaire.



## 5 Pilotage et exploitation

| ID | Sujet | Statut proposé | Choix / justification proposé | Prioritaire atelier |
|---|---|---|---|---|
| Q24 | Indicateurs et reporting | Retenu | Ajouter en priorite les indicateurs calculables a partir des donnees deja en base (flux ACT, age du stock, ACT par hypothese, applications inconnues) ; traiter les tickets non verifies en lien avec le reporting dispatch existant | Non |
| Q25 | Cibles de service et benchmark | A arbitrer (atelier) | Lancer un chantier de qualification dedie (charge, latence, RPO/RTO) sur un environnement et un jeu de donnees representatifs, avant tout engagement contractuel sur ces chiffres | Oui |
| Q26 | Sauvegarde et restauration | Retenu | Fournir une configuration de sauvegarde standard par defaut (CloudNativePG ScheduledBackup ou equivalent) pour les bases du run et du portail, avec un exercice de restauration teste au moins une fois par trimestre | Non |
| Q27 | Ticketing | Retenu | Poursuivre le chantier ServiceNow deja engage ; ajouter la synchronisation de l'acceptation de risque (exceptions.yaml) vers l'ITSM comme complement, Jira hors perimetre sauf demande client explicite | Non |

### Détail par question


### Q24 — Indicateurs et reporting. Quels indicateurs manquent reellement aux utilisateurs : flux entrant/sortant ACT, age du stock, ACT par defaut, faux negatifs, applications inconnues et tickets non verifies ? Lesquels doivent etre precalcules et lesquels peuvent etre calcules dans le reporting ?

- **Epic / Section** : 5. Pilotage et exploitation
- **Reference DAT** : DAT §11.1-11.4
**Etat NGVM verifie / sources**

Des dashboards et KPI existent deja (remediation, SLA, couverture, tickets suivis jusqu'a verification, `docs/hld/00-product-strategy.md` v0.18.1) mais pas de preuve d'un indicateur dedie 'ACT par defaut' (hypothese) ni 'applications inconnues' au sens ou le demande le DAT.

**Avis assistant**

Mon avis : prioriser les indicateurs qui s'appuient sur des donnees deja calculees (angle mort, Q10 ; ACT par hypothese, Q06) plutot que d'ouvrir un chantier de reporting generaliste ; les flux entrant/sortant ACT et l'age du stock sont probablement calculables directement depuis l'historique de decision deja en base (history database), donc a faible cout d'ajout.

- **Statut propose** : Retenu
**Choix / justification propose**

Ajouter en priorite les indicateurs calculables a partir des donnees deja en base (flux ACT, age du stock, ACT par hypothese, applications inconnues) ; traiter les tickets non verifies en lien avec le reporting dispatch existant

- **Responsable / echeance propose** : Equipe restitution/portail / a chiffrer par indicateur
- **Roadmap propose** : A ajouter
- **Validation proposee** : Dashboard pilote avec ces indicateurs valide par au moins un analyste et un RSSI client
- **Prioritaire atelier** : Non
- **WS - Avis** : v0.38.0 ajoute l'explicabilité par règle (chaque input dit s'il vient d'une estimation ou d'une preuve), mais pas encore l'indicateur agrégé lui-même.
**PO avis**

Ajouter le ratio ACT-par-defaut/ACT-prouves et les faux negatifs constates — Pourquoi : NGVM couvre deja la majorite des indicateurs du DAT (SLA, finding_closures, Coverage), mais ces deux signaux de qualite CMDB et de validation du modele manquent reellement. But : detecter les ACT gonfles par manque de donnees et valider la fiabilite du modele de priorisation.



### Q25 — Cibles de service et benchmark. Les 30 M de findings, l'heure de traitement, la disponibilite, les latences API, le RPO et le RTO du DAT doivent-ils devenir des engagements ? Sur quel materiel et avec quel jeu de donnees les mesurer ?

- **Epic / Section** : 5. Pilotage et exploitation
- **Reference DAT** : DAT §4 et §14
**Etat NGVM verifie / sources**

Confirme : aucune preuve de dimensionnement ou de benchmark a cette echelle trouvee dans les HLD/LLD lus ; le run quotidien et son architecture (CronJob par tenant) sont documentes fonctionnellement mais sans chiffres de charge.

**Avis assistant**

Mon avis : ne jamais transformer un chiffre du DAT en engagement contractuel sans l'avoir mesure sur l'architecture reelle de NGVM ; proposer un chantier de qualification dedie (jeu de donnees synthetique a 30M, materiel de reference explicite) avant toute signature, car un engagement non tenu a un impact contractuel et reputationnel direct.

- **Statut propose** : A arbitrer (atelier)
**Choix / justification propose**

Lancer un chantier de qualification dedie (charge, latence, RPO/RTO) sur un environnement et un jeu de donnees representatifs, avant tout engagement contractuel sur ces chiffres

- **Responsable / echeance propose** : Equipe plateforme + verdict / chantier a planifier en priorite
- **Roadmap propose** : A ajouter (chantier de qualification)
- **Validation proposee** : Rapport de benchmark avec materiel et jeu de donnees explicites, revu par la direction technique avant toute promesse commerciale
- **Prioritaire atelier** : Oui
**WS - Avis**

Lancer un chantier de qualification dedie (charge, latence, RPO/RTO) sur un environnement et un jeu de donnees representatifs, avant tout engagement contractuel sur ces chiffres



### Q26 — Sauvegarde et restauration. Qui est responsable des sauvegardes et de leur restauration testee ? NGVM laisse actuellement leur configuration a l'operateur ; faut-il fournir une configuration standard et demontrer regulierement RPO et RTO ?

- **Epic / Section** : 5. Pilotage et exploitation
- **Reference DAT** : DAT §12.10-12.11, PE-05 et PE-06
**Etat NGVM verifie / sources**

Confirme : 'GitLab backup covers code and configuration; the platform's databases ... have their own backups' (`docs/hld/00-product-strategy.md`), sans configuration standard documentee ni preuve de restauration testee reguliere ; la base du portail est signalee ailleurs comme non repliquee par defaut (stockage `local-path`, note vue dans le runbook).

**Avis assistant**

Mon avis : c'est un risque operationnel concret deja identifie ailleurs dans le projet (le runbook du lab signale lui-meme que la base du portail ne survit pas a la perte de son noeud). Fournir une configuration de sauvegarde standard (ex. CloudNativePG ScheduledBackup) avec un exercice de restauration teste periodiquement est, a mon avis, un prealable raisonnable a tout engagement de production, independamment du DAT.

- **Statut propose** : Retenu
**Choix / justification propose**

Fournir une configuration de sauvegarde standard par defaut (CloudNativePG ScheduledBackup ou equivalent) pour les bases du run et du portail, avec un exercice de restauration teste au moins une fois par trimestre

- **Responsable / echeance propose** : Equipe plateforme / a prioriser avant toute mise en production client
- **Roadmap propose** : A ajouter
- **Validation proposee** : Exercice de restauration reussi et documente, avec RPO/RTO mesures sur un environnement representatif
- **Prioritaire atelier** : Non
**PO avis**

Fournir une configuration standard de sauvegarde et demontrer RPO/RTO regulierement — Pourquoi : NGVM laisse aujourd'hui la sauvegarde entierement a l'operateur, sans RPO/RTO documente ni teste. But : eliminer le risque de perte de donnees non mesuree en cas de sinistre.



### Q27 — Ticketing. Quels outils et quelles regles sont prioritaires ? iTop existe deja ; faut-il ajouter ServiceNow ou Jira, la synchronisation des acceptations de risque ou des regles particulieres de regroupement et de reouverture ?

- **Epic / Section** : 5. Pilotage et exploitation
- **Reference DAT** : DAT §5.7 et §6.10, PR-01 a PR-04
**Etat NGVM verifie / sources**

iTop est en place depuis v0.20.0 ; le connecteur ServiceNow est en cours de developpement dans une session separee a la date de cet avis (authentification basique, table dediee par tenant). Aucune mention de Jira ni de synchronisation des acceptations de risque avec l'ITSM dans les LLD lus.

**Avis assistant**

Mon avis : le travail ServiceNow deja engage repond directement a cette question pour la partie outil ; les regles de regroupement/reouverture existent deja en partie (ticket suivi jusqu'a verification par un nouveau scan, reouverture si ferme trop tot). Le point reellement nouveau ici est la synchronisation des acceptations de risque vers l'ITSM (faire apparaitre dans le ticket qu'un risque est accepte et jusqu'a quand), non retrouvee dans l'existant.

- **Statut propose** : Retenu
**Choix / justification propose**

Poursuivre le chantier ServiceNow deja engage ; ajouter la synchronisation de l'acceptation de risque (exceptions.yaml) vers l'ITSM comme complement, Jira hors perimetre sauf demande client explicite

- **Responsable / echeance propose** : Equipe dispatch / ServiceNow en cours, synchronisation acceptation a chiffrer
- **Roadmap propose** : Deja couvert (iTop), en cours (ServiceNow), a ajouter (sync acceptation), hors roadmap (Jira)
- **Validation proposee** : Ticket ServiceNow de bout en bout teste ; ticket iTop ou ServiceNow montrant l'information d'acceptation de risque synchronisee
- **Prioritaire atelier** : Non
**PO avis**

Documenter que NGVM couvre deja ce point ; ServiceNow/TheHive selon demande client — Pourquoi : NGVM est deja plus avance que le DAT (iTop livre, reopen auto, mapping SLA parametrable), et le DAT qualifie lui-meme cette integration de non prioritaire. But : ne pas reinvestir sur un sujet deja couvert, prioriser selon la demande reelle des clients.



## Priorites atelier

| ID | Sujet | Pourquoi prioritaire | Avis assistant en une ligne |
|---|---|---|---|
| Q01 | Matrice vs arbre CISA | Determine le moteur de decision lui-meme | Garder l'arbre CISA, etudier un mapping par tenant seulement si un client l'exige |
| Q02 | Usage de l'EPSS | Signal deja actif en production, seuil a calibrer | Conserver EPSS, calibrer le seuil 0.1 par une etude retrospective |
| Q03 | TRACK* distinct ou non | Conditionne le reporting et les SLA exposes | Garder track* -> ATTEND sauf demande client documentee |
| Q07 | Contrat de la source VI | Conditionne tout engagement contractuel de fraicheur/couverture | Documenter formellement ce que via intel-serve garantit avant toute signature |
| Q08 | Consolidation vs separation scan/CMDB | Determine le modele d'identite et de doublons | Garder la consolidation multi-sources, ecrire la regle de priorite en cas de divergence |
| Q11 | Identite au niveau composant | Impacte historique, tickets et migration eventuelle | Verifier d'abord l'ecart LLD/code avant de trancher |
| Q16 | Integrite du journal d'audit | Exigence de conformite potentiellement contractuelle | Prioriser le chainage deja planifie P1, cadrer signature/ancrage separement |
| Q19 | Isolation entre clients | Decision produit/marche, pas seulement technique | Arbitrage direction produit/securite avant tout chantier technique |
| Q25 | Cibles de service et benchmark | Risque contractuel direct si chiffre non tenu | Lancer un chantier de qualification dedie avant tout engagement |
