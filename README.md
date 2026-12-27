# Urbex

Clone de Splunk Enterprise écrit en Rust, avec **Tantivy** comme moteur d'index.

Objectif : reproduire les comportements observables de Splunk — ingestion
pipelinee avec contre-pression, index inverse par tokens, schema determine a la
recherche, langage SPL en tubes, execution distribuee — sans reutiliser ni le
code ni les formats binaires de l'original.

## Etat du projet

Jalon 1 en cours : ingestion, index, moteur SPL minimal, API REST.

## Architecture

```
crates/urbex-core/           bibliotheque, sans etat
  src/event.rs               modele d'evenement (metadonnees + champs extraits)
  src/segment.rs             segmentation a la Splunk (breakers mineurs/majeurs)
  src/time.rs                reconnaissance d'horodatage
  src/config.rs              lecture des .conf et precedence
  src/ingest.rs              pipeline d'ingestion a files bornees
  src/index.rs               index Tantivy par bucket, cycle hot/warm/cold
  src/spl/                   moteur SPL : lexer, AST, parser, executeur

crates/urbex/                binaire : serveur et CLI
  src/main.rs                sous-commandes serve / ingest / query / roll
  src/api.rs                 API REST /services/... + points de collecte HEC
  src/jobs.rs                jobs de recherche asynchrones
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
| hot | <code>db/hot_v1_N</code> | oui (ecriture active) |
| warm | <code>db/&lt;debut&gt;_&lt;fin&gt;_&lt;guid&gt;</code> | oui |
| cold | <code>colddb/…</code> | oui |
| frozen | supprime ou archive | non |
| thawed | <code>thaweddb/…</code> | oui |

Schema tantivy :

| Champ | Type | Role |
|---|---|---|
| <code>_time</code> | i64 (fast + stored) | horodatage, filtre temporel |
| <code>host</code>, <code>source</code>, <code>sourcetype</code> | texte, tokenizer "raw" | metadonnees indexees exactement |
| <code>_all</code> | texte | tokens pretokenises par nos soins (segmentation Splunk) |
| <code>_raw</code> | texte stored | evenement brut, relecture au post-filtrage |
| <code>_fields</code> | texte stored (JSON) | champs extraits |

La recherche construit un predicat « lispy » : AND des tokens de la requete,
puis relecture des evenements et filtrage fin sur l'evenement brut.

## Langage SPL

Commandes implementees : <code>search</code>, <code>where</code>,
<code>eval</code>, <code>fields</code>, <code>rename</code>, <code>regex</code>,
<code>dedup</code>, <code>sort</code>, <code>head</code>, <code>tail</code>,
<code>stats</code> (count, sum, avg, min, max, values, distinct, dc),
<code>table</code>. Fonctions : <code>len</code>, <code>lower</code>,
<code>upper</code>, <code>trim</code>, <code>substr</code>, <code>coalesce</code>,
<code>if</code>, <code>isnull</code>, <code>isnotnull</code>, <code>abs</code>,
<code>round</code>, <code>tonumber</code>, <code>tostring</code>,
<code>contains</code>, <code>startswith</code>, <code>endswith</code>,
<code>match</code>, <code>replace</code>, <code>split</code>, <code>now</code>.

## API REST

| Endpoint | Role |
|---|---|
| <code>POST /services/auth/login</code> | renvoie une <code>sessionKey</code> |
| <code>POST /services/auth/logout</code> | invalide la session |
| <code>GET /services/server/info</code> | version et identifiants |
| <code>GET /services/server/status</code> | etat du serveur |
| <code>GET /services/data/indexes</code> | index et buckets |
| <code>GET /services/data/indexes/{nom}/fields</code> | champs observes |
| <code>GET /services/data/indexes/{nom}/buckets</code> | etat des buckets |
| <code>POST /services/search/jobs</code> | soumet une recherche, renvoie un sid |
| <code>GET /services/search/jobs</code> | liste des jobs |
| <code>GET /services/search/jobs/{sid}</code> | etat d'un job |
| <code>GET /services/search/jobs/{sid}/results</code> | resultats (json ou csv) |
| <code>GET /services/search/jobs/{sid}/events</code> | evenements pagines |
| <code>POST /services/collector/event</code> | HEC JSON |
| <code>POST /services/collector/raw</code> | HEC brut |
| <code>GET /services/collector/health</code> | sonde de sante |

Les routes <code>/services/…</code> sont volontairement compatibles avec
Splunk, pour qu'un client existant pilote Urbex sans adaptation.

Authentification : en-tete <code>Authorization: Urbex &lt;sessionKey&gt;</code>.
Le prefixe historique <code>Splunk</code> reste accepte.

## Configuration .conf

Le lecteur de .conf applique la precedence de Splunk :
<code>system/local</code> > <code>apps/*/local</code> > <code>apps/*/default</code> >
<code>system/default</code>. Les regles d'extraction lues dans props.conf sont
KV_MODE (avec FIELD_DELIMITERS) et EXTRACT-<n> (groupes nommes).

## Commandes

```bash
cargo build
./target/debug/urbex --data ./data serve --bind 127.0.0.1:8089
./target/debug/urbex --data ./data ingest --file tests/data/access.log --index main
./target/debug/urbex --data ./data query "search index=main | stats count by host"
./target/debug/urbex --data ./data roll --index main
```

## Divergences assumees (jalon 1)

- Le tokenizer par defaut de tantivy met en minuscules : la recherche de
  mots-cles est insensible a la casse, alors que Splunk distingue la casse.
- Le filtre temporel est applique cote moteur, pas via les fast fields.
- Pas encore de cluster : un seul noeud, pas de replication RF/SF.
- Pas encore de recherche distribuee ni de share head clustering.

## Feuille de route

1. Jalon 1 (en cours) : ingestion, index a buckets, SPL, API REST.
2. Jalon 2 : cluster d'indexers (replication par bucket, copie primaire),
   rolling upgrade, recherche distribuee.
3. Jalon 3 : data models et acceleration (resumes + tstats), lookups KV Store,
   RBAC complet, audit.
4. Jalon 4 : interface web, rapports, alertes, MCP server.

## Licences et propriete intellectuelle

Le code de ce depot est propre : il n'utilise ni le code ni les formats
binaires de Splunk. Les brevets de Splunk (plus de 1000 revendiques) couvrent
notamment la generation d'index inverse pilotee par la requete ; l'index
inverse employe ici est une implementation generique, a verifier avec un
conseil PI avant toute exploitation. « Splunk » et « SPL » restent des
marques : le langage de requete de ce projet est un dialecte compatible, pas
une reproduction.
