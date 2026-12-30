# DAT VERDICT et NGVM — questionnaire d'arbitrage

> **Document transitoire.** Il sert à converger entre le DAT VERDICT et NGVM, puis disparaît : chaque point
> retenu rejoint la feuille de route (HLD §11) et le LLD de son pilier. Il reste en français, langue de
> l'atelier. L'état de NGVM (« État v0.40.0 ») a été relu le 30 décembre 2026 dans le code et la
> documentation ; les références au DAT n'ont pas été revérifiées. La synthèse des écarts, elle, date du
> 25 novembre 2026.
>
> Les avis de l'atelier et de la Product Owner sont dans
> [VERDICT_vs_NGVM_decisions-V2.md](VERDICT_vs_NGVM_decisions-V2.md).

## Objet et utilisation

Ce document sert à relire les écarts entre le DAT VERDICT d'origine et NGVM,
à décider lesquels retenir et, le cas échéant, à préparer leur inscription
dans la roadmap. Il ne modifie pas la roadmap à lui seul.

Pour chaque question, compléter la ligne **Décision** :

- **Statut** : à arbitrer, retenu, rejeté ou à approfondir.
- **Choix / justification** : décision prise et raison.
- **Responsable / échéance** : personne ou équipe et date cible, si connues.
- **Roadmap** : à ajouter, déjà couvert, hors roadmap ou à déterminer.
- **Validation** : preuve ou critère permettant de considérer le besoin satisfait.

Une décision « retenu » ne signifie pas que le travail est implémenté.
Avant d'ajouter un point à la roadmap ou de changer le code, vérifier l'état
actuel dans le dépôt et faire relire les contrats concernés par les piliers
qui les produisent et les consomment.

## Périmètre et sources

- DAT : version 0.8 du 14 octobre 2026, **brouillon consolidé en attente de revue**,
  conservé hors de ce dépôt.
- NGVM : état du dépôt examiné le 25 novembre 2026, en particulier la
  [stratégie produit](../00-product-strategy.md),
  les LLD [décision](../../lld/triage-prioritization.md),
  [détection](../../lld/vulnerability-detection.md),
  [renseignement](../../lld/vulnerability-intelligence.md)
  et [dispatch](../../lld/dispatch-capitalization.md).
- Comparaison documentaire complétée par des recherches ciblées dans le code ;
  ce n'est ni une recette, ni un audit de sécurité. « Non démontré » ne signifie
  pas nécessairement « absent ».

## Synthèse des écarts

| Sujet | DAT d'origine | NGVM examiné | Qualification |
|---|---|---|---|
| Décision | Matrice à 27 règles en phase 1 ; EPSS exclu | Arbre CISA, délais BOD et EPSS utilisé par défaut pour certaines escalades | Choix différent |
| Sources et inventaire | Scans, CMDB et recherche dans VI pour les actifs non scannés | CMDB iTop, inventaires déclarés et renseignement multi-sources ; contrat VI du DAT non identifié | Partiel / différent |
| Identité | Actif × CVE × composant | Actif × CVE, avec observations regroupées | Choix différent |
| Cycle de vie | États complets, acceptation de risque et correction vérifiée | Historique, fermeture vérifiée et réouverture ; acceptation formelle et journal complet non identifiés comme réalisés | Partiel |
| Audit et rejeu | Manifeste signé et journal append-only chaîné, ancré hors cellule | Hash de politique notamment ; manifeste complet et journal chaîné annoncés parmi les ajouts | Non démontré |
| Déploiement et sécurité | Cellule physique par client, Grafana par périmètre, Vault, air-gap | Namespace et base par tenant possibles ; portails éventuellement partagés | Différent / conformité à démontrer |
| Performance | Jusqu'à 30 M de findings ; durée d'une heure proposée | Pas de preuve de cette cible identifiée | Non démontré |

NGVM couvre déjà notamment la décision quotidienne explicable, le rapprochement
d'actifs, la couverture des scans, les SLA, des tableaux de bord et les tickets
iTop suivis jusqu'à vérification. Il ne faut donc pas traiter chaque différence
comme une fonctionnalité à ajouter automatiquement.

## 1. Modèle de décision

### Q01 — Matrice ou arbre actuel ?

Faut-il reproduire la matrice du DAT ou conserver le modèle actuel de NGVM :
conformité stricte aux 27 règles, coexistence par client ou adoption de l'arbre
CISA actuel ? Référence : DAT §7 et ADR-010.

**État v0.40.0 :** arbre CISA (Coordinator) et délais BOD 26-04 ; pas de matrice à 27 règles.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q02 — Utilisation de l'EPSS

L'EPSS doit-il être exclu, comme dans le DAT, ou conservé comme signal
d'escalade dans NGVM ? Faut-il comparer les deux sur un historique avant décision ?
Référence : DAT §7.10 et ADR-012.

**État v0.40.0 :** EPSS fait passer un `TRACK` en `ATTEND`, avec une plage réglable (10-20 % par
défaut) : au-dessus il monte, en dessous il redescend, entre les deux il garde son niveau. Jamais jusqu'à
`ACT`.

**Décision :** statut : retenu | choix / justification : EPSS conservé comme signal d'escalade, validé en équipe | responsable / échéance : ___ | roadmap : déjà couvert | validation : ___

### Q03 — Phase 2 et TRACK*

La phase 2 du DAT reste-t-elle pertinente ? NGVM utilise déjà Automatable et
Public Well-being et transforme le résultat interne `TRACK*` en `ATTEND` par
défaut. Faut-il exposer `TRACK*` comme niveau distinct, avec SLA et traitement
propres ? Référence : DAT §7.9.

**État v0.40.0 :** trois niveaux livrés (`ACT`, `ATTEND`, `TRACK`) ; `TRACK*` reste interne.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q04 — CVSS environnemental et contexte de sécurité

Faut-il appliquer le CVSS environnemental plafonné au score de base et le
proxy exposition × capacité de détection du DAT ? Qui fournit et maintient les
sensibilités C/I/A et les capacités de détection ? Référence : DAT §7.3–7.4.

**État v0.40.0 :** non réalisé. L'exposition et la mission de l'actif portent le contexte ; la prise en
compte d'un virtual patching est prévue ([scale.md](../../lld/scale.md)).

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q05 — Baisses de priorité et oscillations

Une baisse de `ACT` doit-elle déclencher une alerte SOC ? Faut-il une
hystérésis et, si oui, après combien de recalculs ? Ce dernier point reste
ouvert dans le DAT. Référence : DAT §7.7, PF-07.

**État v0.40.0 :** les baisses d'un `ACT` et d'une exposition sont listées avec leur cause (v0.33.0) ;
pas d'alerte vers le SOC. L'hystérésis n'existe que pour l'EPSS.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q06 — Valeurs par défaut et faux négatifs

Quelles valeurs par défaut et quelle tolérance aux faux négatifs sont
acceptables ? Faut-il mesurer séparément les `ACT` fondés sur des hypothèses et
fixer des seuils après un pilote ? Référence : DAT §7.6, PF-03, PF-08 et PF-09.

**État v0.40.0 :** une valeur supposée est signalée comme telle ; pas de mesure séparée des `ACT` fondés
sur des hypothèses, ni des faux négatifs.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

## 2. Sources, inventaire et identité

### Q07 — Contrat de la source VI

VI est-elle obligatoire ? Si oui, quel est son contrat réel : recherche par
produit/version, couverture, authentification, quotas, fraîcheur et intégrité
des réponses ? Le service partagé VIA actuel fournit notamment des
enregistrements par identifiant CVE ; ce n'est pas, en soi, le contrat VI
décrit dans le DAT. Référence : DAT §5.3, PS-01, PS-02 et PS-13.

**État v0.40.0 :** `via` fournit le renseignement, par identifiant CVE. Contrat avec la VI à écrire.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q08 — Actifs scannés et inventoriés

Que faire lorsqu'un actif est à la fois scanné et inventorié : appliquer la
séparation du DAT ou conserver la consolidation multi-sources de NGVM ? Comment
traiter les divergences et les doublons ? Référence : DAT §5.2, PS-08, ADR-013.

**État v0.40.0 :** consolidation : un finding par actif et CVE, avec les observations de chaque source.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q09 — Applications de la CMDB

La CMDB doit-elle fournir les applications et versions par actif, en plus de
la criticité et du propriétaire actuellement exploités ? Quelles CMDB et quels
formats faut-il prendre en charge en premier ? Référence : DAT §5.3, PS-04 et PS-07.

**État v0.40.0 :** la CMDB (iTop, ServiceNow) donne la criticité et le propriétaire. Les paquets et
applications viennent des outils (Wazuh, SentinelOne, Cyberwatch…).

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q10 — Angles morts de l'inventaire

Faut-il un rapport identifiant les produits non reconnus, les versions
inconnues et les actifs sans scan ni inventaire exploitable ? À qui est-il
destiné et comment sera-t-il actualisé ? Référence : DAT §5.4 et §5.6, O3.

**État v0.40.0 :** actifs jamais scannés, scans périmés et actifs hors CMDB : tableau de bord de
couverture. Rapport des produits non reconnus : à vérifier.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q11 — Identité au niveau du composant

Un même couple actif/CVE présent sur deux paquets ou ports doit-il produire
deux findings, deux échéances et deux historiques ? Une migration des
identités et des tickets existants serait alors à prévoir. Référence : DAT §6.6.

**État v0.40.0 :** un finding = un actif et une CVE ; l'identité au composant est annoncée dans le LLD
triage §11, non réalisée. À trancher avant l'étape 2 de [scale.md](../../lld/scale.md), qui fige cette
clé en base.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q12 — CVE sans enregistrement de renseignement

Que faire si une CVE détectée ne dispose pas d'un enregistrement de
renseignement ? NGVM ignore actuellement le finding et signale une erreur ;
faut-il plutôt publier une décision conservatrice, bloquer le run ou mettre
l'élément en attente ? Référence : DAT §5.3 et §12.6.

**État v0.40.0 :** codé dans la v0.40.0 (non publiée), avant arbitrage : décision `ATTEND` prudente ; un
`ACT` de la veille est gardé ; une CVE rejetée est ignorée. Reste à décider : lors d'une panne de la
veille, un `TRACK` monte-t-il en `ATTEND` ou garde-t-il son niveau ?

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q13 — Actifs retirés et vulnérabilités sans CVE

Quel sort donner aux findings d'un actif retiré, et à ceux sans identifiant
CVE ? Le DAT laisse ces deux sujets ouverts. Référence : DAT §3.3, PF-04 et PF-05.

**État v0.40.0 :** codé dans la v0.40.0 (non publiée), avant arbitrage : un actif retiré dans la CMDB
passe en `TRACK`, sauf si un scan le voit encore. Reste à décider : fermer réellement le finding et son
ticket ? Les vulnérabilités sans CVE sont écartées à la collecte.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

## 3. Cycle de vie, preuves et audit

### Q14 — Acceptation de risque

Quel parcours d'acceptation faut-il ? Qui approuve, quels champs sont
obligatoires, comment expire l'acceptation et que voit le remédiateur ? Une
configuration revue par merge request suffit-elle ou faut-il une interface ou
API dédiée ? Référence : DAT §6.9 et §10.4.

**État v0.40.0 :** réalisé (v0.33.0, [accepted-risks.md](../../accepted-risks.md)) : `exceptions.yaml`,
approbateur, justification, expiration à 365 jours au plus, par merge request. Pas d'interface dédiée.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q15 — Correction vérifiée par inventaire

La correction par inventaire doit-elle clôturer un finding ? Si oui, quelle
observation prouve qu'une application a été corrigée ou retirée, et comment
éviter une clôture lors d'une source indisponible ? Référence : DAT §5.2 et §6.9.

**État v0.40.0 :** seul un nouveau scan ferme un finding ; un ticket clos est une déclaration. Fermeture
par l'inventaire seul : à vérifier.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q16 — Intégrité du journal d'audit

Quel niveau d'audit est obligatoire ? Faut-il un journal métier append-only,
chaîné et ancré hors de la cellule, avec signature des acceptations et
conservation pendant trois ans ? Référence : DAT §10.6 et §12.9, ADR-007.

**État v0.40.0 :** un journal d'audit des actions existe (qui, quoi, quand), avec une durée de
conservation. Le journal des décisions append-only et chaîné est prévu, non réalisé.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q17 — Rejeu à l'identique

Le rejeu à l'identique est-il une exigence contractuelle ? Si oui, quels
snapshots, versions de règles, hashes et manifestes signés conserver, et
pendant combien de temps ? Référence : DAT §8.3 et §12.9.

**État v0.40.0 :** empreinte de la politique dans chaque run ; le manifeste (entrées, sorties, versions)
est annoncé dans le LLD triage §11, non réalisé.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q18 — Contrôles bloquants avant publication

Quels contrôles doivent bloquer une publication : chute du rapprochement,
variation des priorités, perte d'une source ou autres ? Qui peut forcer la
publication et avec quelle double validation ? Référence : DAT §12.5, PE-02.

**État v0.40.0 :** annoncés dans le LLD triage §11 (alerte, puis blocage), non réalisés.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

## 4. Sécurité et déploiement

### Q19 — Isolation entre clients

L'isolation physique par client est-elle impérative, ou un cluster partagé
avec namespace, base et contrôles réseau par tenant est-il acceptable ? Le
portail partagé et une vue opérateur détaillée doivent-ils être interdits ?
Référence : DAT §9.4, §10.7 et §11.9, ADR-004.

**État v0.40.0 :** les deux sont prévus : cluster partagé (namespace, base et règles réseau par tenant)
si le client l'accepte, sinon cluster dédié.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q20 — Cloisonnement par entité

Faut-il cloisonner les données à l'intérieur d'un client par entité,
indépendamment des filtres Grafana, avec un rôle de base et une organisation
par périmètre ? NGVM documente aujourd'hui une RLS principalement par tenant.
Référence : DAT §10.4 et §11.5.

**État v0.40.0 :** cloisonnement par tenant (RLS, une organisation Grafana par tenant) ; pas de
cloisonnement par entité à l'intérieur d'un tenant.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q21 — Socle de sécurité avant production

Quels contrôles du DAT sont impératifs avant production : MFA et
réauthentification, mTLS interne, Vault et secrets courts, clés par client,
chiffrement, signature des artefacts, journal SIEM et sandbox dédiée aux
parseurs ? Lesquels peuvent être assurés par l'infrastructure du client ?
Référence : DAT §10.

**État v0.40.0 :** connexion OIDC par le fournisseur d'identité du client, TLS vers la base, contrôles de
sécurité dans la CI. mTLS interne, Vault et signature des images : non réalisés.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q22 — Fonctionnement air-gap

L'air-gap est-il requis et avec quel périmètre fonctionnel ? Quelles sources
et mises à jour peuvent être importées hors ligne ? Le mode inventaire doit-il
fonctionner sans accès à VI ? Référence : DAT §9.5, §10.9 et PS-15.

**État v0.40.0 :** copie locale d'OSV utilisée par défaut ; pas de mode air-gap complet démontré.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q23 — Données sortant du périmètre client

Les couples produit/version, la télémétrie MSSP, les exports détaillés et les
tickets sont-ils autorisés, sous quelles conditions ? Le DAT signale des
contradictions ou risques résiduels sur ces flux. Référence : DAT PS-12,
PS-14 et PR-08.

**État v0.40.0 :** les bibliothèques ne sont pas envoyées à OSV ; le LLM est choisi par client.
Télémétrie MSSP et exports : à arbitrer.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

## 5. Pilotage et exploitation

### Q24 — Indicateurs et reporting

Quels indicateurs manquent réellement aux utilisateurs : flux entrant/sortant
`ACT`, âge du stock, `ACT` par défaut, faux négatifs, applications inconnues
et tickets non vérifiés ? Lesquels doivent être précalculés et lesquels peuvent
être calculés dans le reporting ? Référence : DAT §11.1–11.4.

**État v0.40.0 :** couverture, SLA et corrections vérifiées sont dans les tableaux de bord ; les autres
indicateurs cités sont à comparer un par un.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q25 — Cibles de service et benchmark

Les 30 M de findings, l'heure de traitement, la disponibilité, les latences
API, le RPO et le RTO du DAT doivent-ils devenir des engagements ? Sur quel
matériel et avec quel jeu de données les mesurer ? Référence : DAT §4 et §14.

**État v0.40.0 :** prototype : 51,8 M de findings décidés en 4 min 44 s, sur des données inventées
([scale.md](../../lld/scale.md) §2). Aucune mesure en conditions réelles à cette échelle.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q26 — Sauvegarde et restauration

Qui est responsable des sauvegardes et de leur restauration testée ? NGVM
laisse actuellement leur configuration à l'opérateur ; faut-il fournir une
configuration standard et démontrer régulièrement RPO et RTO ?
Référence : DAT §12.10–12.11, PE-05 et PE-06.

**État v0.40.0 :** aucune sauvegarde dans le chart ; la configuration est laissée à l'opérateur.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

### Q27 — Ticketing

Quels outils et quelles règles sont prioritaires ? iTop existe déjà ; faut-il
ajouter ServiceNow ou Jira, la synchronisation des acceptations de risque ou
des règles particulières de regroupement et de réouverture ?
Référence : DAT §5.7 et §6.10, PR-01 à PR-04.

**État v0.40.0 :** iTop et ServiceNow (v0.31.0) ; un risque accepté ne crée pas de ticket. Jira non
réalisé.

**Décision :** statut : ___ | choix / justification : ___ | responsable / échéance : ___ | roadmap : ___ | validation : ___

## Ordre recommandé pour l'atelier

Traiter d'abord **Q01–Q03, Q07–Q08, Q11, Q16, Q19 et Q25** : ces questions
déterminent la compatibilité fonctionnelle, les contrats de données,
l'historique, l'architecture et le dimensionnement. Les autres décisions en
découlent en grande partie.
