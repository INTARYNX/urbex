# Urbex

[![CI](https://github.com/INTARYNX/urbex/actions/workflows/ci.yml/badge.svg)](https://github.com/INTARYNX/urbex/actions/workflows/ci.yml)

Clone de Splunk Enterprise ecrit en Rust, avec **Tantivy** comme moteur d'index.

Objectif : reproduire les comportements observables de Splunk — ingestion
pipelinee avec contre-pression, index inverse par tokens, schema determine a la
recherche, langage SPL en tubes, execution distribuee, controle d'acces par
roles, journal d'audit — sans reutiliser ni le code ni les formats binaires de
l'original.

## Etat du projet

Le socle fonctionnel est en place et teste (261 tests) :

| Domaine | Etat |
|---|---|
| Ingestion pipelinee, contre-pression, segmentation | fait |
| Index Tantivy par bucket, cycle hot / warm / cold | fait |
| Moteur SPL (recherche, filtres, transformations, aggregations, forme SQL SPL2) | fait |
| API REST /services/... , jobs de recherche, collecte HEC | fait |
| RBAC (utilisateurs, roles, capacites), journal d'audit | fait |
| Cluster d'indexeurs (repartition RF, reprise apres redemarrage, recherche distribuee) | fait |
| Transport TLS (serveur, forwarder, webhook, client interne) | fait |
| Data models, tags, tstats, KV Store, lookups | fait |
| Recherches sauvegardees, cron, alertes, actions (log, webhook, script) | fait |
| Forwarder leger avec spool sur disque | fait |
| Serveur MCP | fait |
| Interface web | hors perimetre |

## Architecture

```
crates/urbex-core/           bibliotheque, sans etat
  src/event.rs               modele d'evenement (metadonnees + champs extraits)
  src/segment.rs             segmentation a la Splunk (breakers mineurs/majeurs)
  src/time.rs                reconnaissance d'horodatage
  src/config.rs              lecture des .conf et precedence
  src/ingest.rs              pipeline d'ingestion a files bornees
  src/index.rs               index Tantivy par bucket, cycle hot/warm/cold
  src/http.rs                client HTTP minimal (HTTP/HTTPS)
  src/tls.rs                 utilitaires TLS partages (ring, racines webpki)
  src/cluster.rs             replication, repartition RF, rebalancement, archive UPAK1
  src/auth.rs                utilisateurs, roles, capacites, PBKDF2
  src/audit.rs               journal d'audit JSON
  src/datamodel.rs           data models, tags, durees
  src/kvstore.rs             tables de correspondance sur disque
  src/saved.rs               recherches sauvegardees, cron, alertes
  src/context.rs             ressources annexes du moteur SPL
  src/summary.rs             resumes tstats memorises
  src/spl/                   moteur SPL : lexer, AST, parser, executeur

crates/urbex/                binaire : serveur et CLI
  src/main.rs                sous-commandes serve / ingest / query / spl / list / roll / config / hash-password
  src/api.rs                 API REST /services/... + points de collecte HEC
  src/jobs.rs                jobs de recherche asynchrones

crates/urbex-forwarder/      forwarder leger
  src/spool.rs               file d'attente sur disque (source de verite)
  src/sender.rs              envoi par lots et tentatives
  src/inputs.rs              surveillance de fichiers et collecte HTTP

crates/urbex-mcp/            serveur MCP (JSON-RPC 2.0 sur stdio)
```

### Chaine de traitement

Comme dans Splunk, l'ingestion est une serie de pipelines relies par des
files bornees ; le pipeline le plus lent impose son rythme (contre-pression).

```
source ──▶ [Input]   ─ parsingQueue ─▶ [Parsing]  ─ aggQueue ─▶ [Merging]
                                                              │
                                                          typingQueue
                                                              ▼
                                                        [Typing] ─▶ [Indexing]
```

### Modele d'index

Un index Splunk = un repertoire de buckets. Chaque bucket est un index Tantivy
complet (donc un repertoire autonome), ce qui permet de le router, le
compresser ou le deplacer independamment.

| Etat | Repertoire | Interrogeable |
|---|---|---|
| hot | `db/hot_v1_N` | oui (ecriture active) |
| warm | `db/<debut>_<fin>_<guid>` | oui |
| cold | `colddb/…` | oui |
| frozen | supprime (pas d'archive) | non |

Schema tantivy :

| Champ | Type | Role |
|---|---|---|
| `_time` | i64 (fast + stored) | horodatage, filtre temporel |
| `host`, `source`, `sourcetype` | texte, tokenizer "raw" | metadonnees indexees exactement |
| `_all` | texte | tokens pretokenises par nos soins (segmentation Splunk) |
| `_raw` | texte stored | evenement brut, relecture au post-filtrage |
| `_fields` | texte stored (JSON) | champs extraits |

La recherche construit un predicat « lispy » : AND des tokens de la requete,
puis relecture des evenements et filtrage fin sur l'evenement brut.

## Langage SPL

Commandes implementees : `search`, `where`, `eval`, `fields`,
`rename`, `regex`, `rex`, `dedup`, `sort`, `head`, `tail`, `stats`
(count, sum, avg, min, max, values, distinct, dc), `table`, `fillnull`,
`lookup`, `inputlookup`, `outputlookup`, `tstats`, `datamodel`, `tags`,
`top`, `rare`, `chart`, `bin`, `timechart`, `gentimes`, `makeresults`, `eventstats`,
`streamstats`, `spath`, `transaction`, `convert`, `append`, `union`, `multisearch`,
`join`, `selfjoin`, `map`, `mvexpand`, `format`, `xyseries`, `crosstab`, `collect`.

Fonctions d'eval : `len`, `lower`, `upper`, `trim`, `substr`,
`coalesce`, `if`, `case`, `isnull`, `isnotnull`, `abs`, `round`,
`floor`, `ceil`, `sqrt`, `pow`, `like`, `tonumber`, `tostring`,
`contains`, `startswith`, `endswith`, `match`, `replace`, `split`,
`strftime`, `strptime`, `relative_time`, `sha256`, `printf`, `now`,
`nullif`, `exact`, `tointeger`, `pi`.

Le moteur accepte aussi la **forme SQL de SPL2** (sous-ensemble) :
`SELECT [DISTINCT] ... FROM ... [WHERE ...] [GROUP BY ... [SPAN(...)]] [HAVING ...]
[ORDER BY ...] [LIMIT/OFFSET]`, les predicats `LIKE` / `NOT LIKE` / `IN` /
`NOT IN` / `BETWEEN` / `IS NULL` / `CASE WHEN`, l'operateur `XOR`, les
expressions d'agregats dans `SELECT` et les positions dans `ORDER BY`.

Le detail, avec les limites connues, est dans [docs/spl.md](docs/spl.md).

## API REST

| Endpoint | Role |
|---|---|
| `POST /services/auth/login` | renvoie une `sessionKey` |
| `POST /services/auth/logout` | invalide la session |
| `GET /services/auth/users` | comptes declares |
| `GET /services/auth/roles` | roles et capacites |
| `GET /services/server/info` | version et identifiants |
| `GET /services/server/status` | etat du serveur |
| `GET /services/data/indexes` | index et buckets |
| `POST /services/data/indexes` | cree un index |
| `DELETE /services/data/indexes/{nom}` | supprime un index |
| `GET /services/data/indexes/{nom}/fields` | champs observes |
| `GET /services/data/indexes/{nom}/buckets` | etat des buckets |
| `POST /services/search/jobs` | soumet une recherche, renvoie un sid |
| `GET /services/search/jobs` | liste des jobs |
| `GET /services/search/jobs/{sid}` | etat d'un job |
| `GET /services/search/jobs/{sid}/results` | resultats (json ou csv) |
| `GET /services/search/jobs/{sid}/events` | evenements pagines |
| `GET /services/search/jobs/export` | export direct des resultats, sans job |
| `POST /services/collector/event` | HEC JSON |
| `POST /services/collector/batch` | HEC lot |
| `POST /services/collector/raw` | HEC brut |
| `GET /services/collector/health` | sonde de sante |
| `GET /services/audit/events` | journal d'audit |
| `GET /services/datamodels` | data models declares |
| `GET /services/kvstore/tables` | tables de correspondance |
| `POST /services/kvstore/tables/{nom}` | ecrit dans une table |
| `DELETE /services/kvstore/tables/{nom}` | supprime une table |
| `GET /services/tags` | tags declares |
| `GET /services/server/metrics` | metriques du serveur |
| `GET /services/saved/searches` | recherches sauvegardees |
| `GET /services/alerts` | alertes declenchees |

Les routes `/services/…` sont volontairement compatibles avec Splunk, pour
qu'un client existant pilote Urbex sans adaptation.

Authentification : en-tete `Authorization: Urbex <sessionKey>`.
Le prefixe historique `Splunk` reste accepte. Une session sans la capacite
requise donne 403 ; une session absente ou invalide donne 401.

Le detail est dans [docs/api.md](docs/api.md).

## Configuration .conf

Le lecteur de .conf applique la precedence de Splunk :
`system/local` > `apps/*/local` > `apps/*/default` > `system/default`.

| Fichier | Contenu |
|---|---|
| `server.conf` | `[splunkd] listen`, `[clustering]`, `[hec] token`, `[ssl] cert/key` |
| `indexes.conf` | `homePath`, `coldPath`, `maxBucketSize`, `maxBuckets`, `maxAge` |
| `props.conf` | `DELIMITERS`, `EXTRACT-<n>`, `TIMESTAMP` |
| `users.conf` | comptes, roles, empreintes PBKDF2 |
| `authorization.conf` | roles et capacites |
| `datamodels.conf` | data models |
| `tags.conf` | tags d'evenement et de sourcetype |
| `forwarder.conf`, `inputs.conf` | configuration du forwarder |

Un mot de passe se prepare avec `urbex hash-password <mot de passe>`.
Le guide complet est dans [docs/configuration.md](docs/configuration.md).

## Commandes

```bash
export CARGO_HOME=/workspace/.cargo RUSTUP_HOME=/workspace/.rustup PATH=/workspace/.cargo/bin:$PATH
cargo build

# serveur
./target/debug/urbex --data ./data --etc ./etc serve --bind 127.0.0.1:8089

# ingestion
./target/debug/urbex --data ./data --etc ./etc ingest --file tests/data/access.log --index main --host web01 --sourcetype access_combined

# recherche
./target/debug/urbex --data ./data --etc ./etc query "search index=main | stats count by status"

# meme recherche, en CSV
./target/debug/urbex --data ./data --etc ./etc query "search index=main" --output csv

# verifier une requete sans l'executer
./target/debug/urbex --data ./data --etc ./etc spl "search index=main | stats count by status"
# -> requete valide : search | stats

# lister les index, les data models ou les tags
./target/debug/urbex --data ./data --etc ./etc list indexes
./target/debug/urbex --data ./data --etc ./etc list datamodels
./target/debug/urbex --data ./data --etc ./etc list tags

# roulement force
./target/debug/urbex --data ./data --etc ./etc roll --index main

# configuration effective
./target/debug/urbex --data ./data --etc ./etc config
```

## Forwarder

Le forwarder est separe et leger : il surveille des fichiers ou recoit de la
collecte HTTP, ecrit dans un spool sur disque, puis envoie par lots vers
l'indexeur.

```bash
./target/debug/urbex-forwarder --etc ./etc --indexer http://127.0.0.1:8089 \
  --listen 127.0.0.1:8088 --spool ./spool --monitor ./monitored/app.log
```

Le spool est la source de verite : l'evenement est ecrit avant l'envoi et
retire seulement apres confirmation de l'indexeur. Un indexeur indisponible
ne perd donc rien.

## Serveur MCP

Le serveur MCP expose la recherche a un client MCP ou a un assistant :

```bash
./target/debug/urbex-mcp --data ./data --etc ./etc --transport stdio
```

Outils : `urbex_search`, `urbex_list_indexes`, `urbex_server_info`,
`urbex_fields`, `urbex_datamodels`, `urbex_tags`, `urbex_saved_searches`. Le
detail est dans
[crates/urbex-mcp/README.md](crates/urbex-mcp/README.md).

## Divergences assumees

- Le tokenizer par defaut de tantivy met en minuscules : la recherche de
  mots-cles est insensible a la casse, alors que Splunk distingue la casse.
- La fenetre glissante de `streamstats` inclut toujours l evenement courant ;
  Splunk l exclut par defaut et attend `current=1` pour l inclure.
- Les jokers (`*`, `?`) portent sur un mot, pas sur une phrase, et ne sont
  pas pousses tels quels dans l index : le moteur applique un motif large
  pour reduire les candidats, la correspondance exacte est verifiee sur
  l evenement.
- L'acceleration des data models est approchee : `tstats` memorise le resultat
  d une requete sur un data model pendant cinq minutes, la ou Splunk maintient
  un index de resume par le processus d'acceleration.
- Le cluster repartit les buckets par placement stable (FNV-1a, RF copies
  sur les pairs) et rattrape les pairs apres un redemarrage par
  rebalancement ; il n'y a pas de manager dedie ni de consensus, et un pair
  absent est remplace par un repli jusqu'a son retour.
- TLS : le serveur ne demande pas de certificat client et les clients
  verifient les certificats avec les racines webpki embarquees ; aucun
  magasin de CA systeme n'est configurable par fichier.
- SPL2 : seule la forme SQL `SELECT ... FROM ...` est reconnue, avec un
  sous-ensemble de clauses (WHERE, GROUP BY, HAVING, ORDER BY, LIMIT/OFFSET,
  predicats IN/BETWEEN/LIKE/IS NULL/CASE WHEN, expressions d'agregats) ;
  pas de JOIN, de sous-requete, de `let`, `import`, `function` ni de types
  explicites.
- Les routes `/services/cluster/*` s'authentifient par capacite ou par le
  secret partage `pass4SymmKey` ; la collecte HEC n'est authentifiee que si
  `[hec] token` est configure : sur un reseau non sur, proteger le port HEC.

## Documentation

- [docs/architecture.md](docs/architecture.md) — architecture, index, cluster
- [docs/spl.md](docs/spl.md) — reference du dialecte SPL et ses limites
- [docs/api.md](docs/api.md) — reference de l'API REST
- [docs/configuration.md](docs/configuration.md) — guide de configuration
- [docs/operations.md](docs/operations.md) — exploitation, deploiement, alertes
- [docs/dossier-splunk.md](docs/dossier-splunk.md) — dossier de reference sur Splunk, source des choix de conception
- [docs/etat-du-projet.md](docs/etat-du-projet.md) — etat du projet, reprise en local, pieges connus, feuille de route

## Licences et propriete intellectuelle

Le code de ce depot est distribue sous **licence MIT** (voir [LICENSE](LICENSE)).

Le code de ce depot est propre : il n'utilise ni le code ni les formats
binaires de Splunk. Le dossier [docs/dossier-splunk.md](docs/dossier-splunk.md)
documente le fonctionnement observe de Splunk et les sources primairees sur
lesquelles s appuient les choix de conception. Les brevets de Splunk (plus de 1000 revendiques) couvrent
notamment la generation d'index inverse pilotee par la requete ; l'index
inverse employe ici est une implementation generique, a verifier avec un
conseil PI avant toute exploitation. « Splunk » et « SPL » restent des
marques : le langage de requete de ce projet est un dialecte compatible, pas
une reproduction.
