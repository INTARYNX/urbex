# État du projet

## 1. Où en est le projet

Urbex vise le comportement de Splunk Enterprise 10 : mêmes fichiers, mêmes routes,
langage compatible. Ce qui était propre à urbex a été retiré ou converti.

**423 tests** : 306 dans `urbex-core` et 1 de comparaison à Splunk, 41 unitaires et 41
d'intégration dans `urbex`, 11 pour le forwarder, 23 pour le serveur MCP. La CI
(`.github/workflows/ci.yml`) rejoue tests, `clippy` et `fmt`.

| Domaine | État |
|---|---|
| Langage UPL | 2 200 recherches identiques à Splunk sur 2 217 ([langage.md](langage.md)) |
| Bases de données | `dbxquery` traduit en SQL, `dbxlookup`, `dbxoutput`, entrées planifiées, configuration par l'API sans redémarrage ; PostgreSQL, SQL Server, Oracle, ClickHouse (lecture) ; tables, index OpenSearch ou Elasticsearch, collections MongoDB et index d'un autre Splunk ou urbex lus comme des index ([langage.md](langage.md#index-fédérés)) |
| Fichiers `.conf`, tags, eventtypes, data models | formats de Splunk ; réglage et redémarrage par l'API ([api.md](api.md#fichiers-conf)) |
| API REST, HEC, jobs, alertes | routes et réponses de Splunk, sous-ensemble ([api.md](api.md)) |
| Entrées `inputs.conf` | fichiers, `batch`, TCP, UDP, scripts, HEC ; réglage par l'API sans redémarrage ([configuration.md](configuration.md)) |
| Applications | archives installées, mises à jour, coupées et retirées par l'API, sans redémarrage sauf exception ([api.md](api.md#applications)) |
| Forwarder | mêmes entrées, envoie en HEC vers urbex ou Splunk, visible dans `_internal` des deux ([operations.md](operations.md#voir-les-forwarders)) |
| Serveur de déploiement | `serverclass.conf`, pour les forwarders de Splunk et `urbex-forwarder`, lui-même client des deux ([operations.md](operations.md#distribuer-la-configuration)) |
| Cluster, recherche distribuée | rôles de Splunk, protocole propre à urbex |
| Serveur MCP | en plus de Splunk |
| Interface web | dans un autre dépôt ; elle vise urbex et Splunk sans distinction |

## 2. Reprendre en local

```bash
cargo build --workspace
cargo test --workspace

export SPLUNK_HOME=$PWD/essai
mkdir -p essai && cp -r etc essai/ && mkdir -p essai/etc/system/local
printf '[user_info]\nUSERNAME = admin\nPASSWORD = motdepasse\n' > essai/etc/system/local/user-seed.conf
./target/debug/urbex add oneshot tests/data/access.log -sourcetype access_combined
./target/debug/urbex search 'index=main | stats count by status'
./target/debug/urbex start
```

La comparaison à Splunk demande un Splunk et `compat/reference.json`, absent du
dépôt : voir [langage.md](langage.md). Sans lui, son test passe sans rien comparer.

## 3. Ce qui manque

Par rôle :

- **Entrées** : file d'attente sur disque de la collecte HTTP, archives autres que `.gz`.
- **Forwarder** : `indexerDiscovery`, compression et `s2sAuthMode = strict` de `[tcpout]`.
- **Déploiement** : signature des appels de Splunk 10, `appFile`, `maxConcurrentDownloads`,
  `cronSchedule`, `syncMode`, renommage d'une classe.
- **Indexeur** : copie des buckets hot, SmartStore.
- **Search head** : objets `BaseTransaction`, tags et eventtypes propres à un compte, pièces PDF des
  messages d'alerte, export au fil de l'eau, `rest` sur les indexeurs, commandes listées dans [langage.md](langage.md).
- **Bases de données** : `XMLTYPE`, `VECTOR` et chiffrement réseau propre d'Oracle.
- **Partout** : clé privée chiffrée (`sslPassword`), jetons JWT,
  rechargement sans redémarrage.

Petites différences de forme : pas de colonne vide `tag::<champ>` pour un champ sans
tag, pas de bloc `tags` dans les résultats JSON, et `| datamodel M O` omet les champs
d'aperçu (`objectSearch`, `previewSearch`…).

### Vitesse et volume

Mesure du 2026-12-27, version release, 2 millions d'événements (211 Mo) dans un index,
sur la même machine que Splunk 10.9 (lui dans un container). Les résultats sont
identiques, sauf que `head 50` rend en plus les champs extraits des mêmes événements :

| Opération | urbex | Splunk |
|---|---|---|
| Collecte HEC des 2 millions, jusqu'à les trouver tous (1) | 11 s | 11 s |
| Mot rare, 10 trouvés | 0,08 s | 0,13 s |
| `champ=valeur`, 400 trouvés | 0,10 s | 0,16 s |
| `top` des erreurs, 400 000 événements | 0,11 s | 0,16 s |
| `stats` par champ, 400 000 lus | 1,0 s | 0,8 s |
| `timechart`, 400 000 lus | 0,9 s | 0,8 s |
| `stats` par champ, 2 millions lus | 4,6 s | 3,5 s |
| `head 50` | 0,19 s | 0,10 s |
| `tstats count`, 2 millions (1) | 0,09 s | 0,10 s |

(1) Mesuré le 2026-12-28 pour urbex. Le programme d'envoi fabrique les événements et
limite la mesure : avec des lots prêts d'avance, urbex les prend en 7,4 s, contre 16,8 s
avant la collecte par lots. Splunk n'a pas été mesuré ainsi.

La collecte avance par lots : l'analyse et la conversion pour l'index et le journal se
répartissent entre les cœurs, puis les lots s'écrivent dans leur ordre d'arrivée. Seul un
fichier surveillé s'analyse dans un seul fil, car chaque morceau dépend du précédent.

Une recherche ne calcule que les champs qu'elle lit (`langage/utiles.rs`) : extractions,
champs calculés, correspondances, eventtypes et tags inutiles ne coûtent rien. Mesuré avec
39 apps installées (88 eventtypes, 544 champs calculés), sur les mêmes 2 millions
d'événements, démarrage de la commande compris :

| Recherche | Avant | Après |
|---|---|---|
| `stats count` | 26,2 s | 0,2 s |
| `timechart` par sourcetype | 25,4 s | 0,4 s |
| `stats` par champ extrait | 26,4 s | 4,4 s |
| `champ=valeur`, puis `stats` | 3,7 s | 1,0 s |
| `stats` par eventtype | 25,2 s | 6,0 s |

Les deux premières ne lisent aucun événement : juste après une recherche qui ne porte que
sur `index`, `host`, `source`, `sourcetype` et la période, un compte se lit dans l'index
(`langage/comptes.rs`).

Une recherche qui rend les événements entiers, sans `fields` ni `table`, calcule tout ;
les eventtypes y sont triés une fois par origine (index, sourcetype, source, hôte).

Les calculs n'ont pas de limite de volume. Les commandes qui veulent toutes les lignes
à la fois (`eventstats`, `transaction`, `join`, `sort 0`…) et les data models n'en
gardent que les 500 000 plus récentes, avec un avertissement dans le job.

## 4. Pièges

- `cargo test -p urbex-core` ne reconstruit pas le binaire `urbex`.
- Sous Windows, un `urbex.exe` en marche bloque sa recompilation.
- Les tests d'intégration démarrent de vrais serveurs sur des ports libres et laissent
  leurs répertoires sous `target/`.

## 5. Règles de travail

- **La langue de travail est le français.** Les commentaires de code sont en ASCII
  non accentué.
- **La référence est un vrai Splunk** : un comportement se relève, il ne se devine pas.
- **Commiter petit et souvent**, avec les tests et la documentation du changement.
- **Pas de génération d'images.**
