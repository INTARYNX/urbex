# Architecture technique

Urbex est un moteur d'indexation et de recherche écrit en Rust, avec Tantivy
comme moteur d'index. Ce document décrit les crates, le modèle d'index, la
chaîne d'ingestion, la chaîne de recherche et la réplication de cluster.

## 1. Les quatre crates

| Crate | Nature | Rôle |
|---|---|---|
| `urbex-core` | bibliothèque, sans état global | Modèle d'événement, segmentation, indexation Tantivy, moteur SPL, configuration `.conf`, RBAC, audit, data models, KV store, cluster |
| `urbex` | binaire | Serveur HTTP (`/services/...`), points de collecte HEC, jobs de recherche, CLI |
| `urbex-forwarder` | binaire | Collecte locale (fichiers, HTTP), spool sur disque, envoi par lots vers un indexeur |
| `urbex-mcp` | binaire | Serveur MCP (JSON-RPC 2.0 sur stdio) exposant les index à un client MCP |

`urbex-core` ne dépend d'aucun autre crate : c'est lui qui définit le trait
`urbex_core::spl::Backend`, implémenté par `IndexStore` et utilisé par le
serveur, la CLI et le serveur MCP.

```
   urbex            serve / ingest / query / roll / config / hash-password
   urbex-forwarder  collecte locale, spool sur disque, envoi par lots
   urbex-mcp        serveur MCP (JSON-RPC 2.0 sur stdio)
        |              |                |
        +--------------+----------------+
                       |
                       v
                   urbex-core
        modele d'evenement, index Tantivy, moteur SPL, configuration
        .conf, RBAC, audit, data models, KV store, cluster
```

## 2. Le modèle d'index

Un index Urbex est un répertoire de *buckets*. Chaque bucket est un index
Tantivy complet, donc un répertoire autonome : il peut être déplacé,
compressé ou répliqué sans toucher aux autres.

```
$SPLUNK_DB/
└── main/                      ← un index
    ├── db/                    ← buckets chauds et chauds archivés
    │   ├── hot_v1_1/          ← index Tantivy complet (écriture active)
    │   └── 1798361916_1798361916_hot_v1_1/   ← bucket warm
    ├── colddb/                ← buckets froids
    │   └── 1798299516_1798299516_hot_v1_0/
    └── thaweddb/              ← buckets restaurés depuis une archive
```

Le nom d'un bucket archivé porte ses bornes temporelles en **secondes**
(`<début>_<fin>_<identifiant>`), comme chez Splunk ; en interne, en millisecondes.

### 2.1 Le cycle de vie

| État | Répertoire | Interrogeable | Origine |
|---|---|---|---|
| `hot` | `db/hot_v1_N` | oui | `ensure_hot()`, créé à la demande |
| `warm` | `db/<début>_<fin>_<guid>` | oui | `roll()` : le bucket chaud est renommé |
| `cold` | `colddb/<début>_<fin>_<guid>` | oui | `age_buckets()` : bascule après `maxAge` |
| `frozen` | — | non | rétention cold dépassée : le répertoire est **supprimé** |
| `thawed` | `thaweddb/<...>` | oui | répertoire reconnu au rechargement |

Deux précisions honnêtes sur ce cycle :

- Il n'existe pas de type `Frozen` dans le code. Quand la rétention cold est
  dépassée, `age_buckets()` appelle `remove_dir_all()` : le bucket est
  **détruit**, pas archivé. L'archivage vers une archive compressée n'est pas
  implémenté.
- L'état `thawed` est reconnu au rechargement (`reload()` parcourt
  `thaweddb/`), mais aucune commande ne restaure un bucket gelé.

### 2.2 Les paramètres de gestion

| Paramètre | Source | Effet |
|---|---|---|
| `maxBucketSize` | `indexes.conf`, en Mo | Taille max d'un bucket chaud ; au-delà, `roll()` est déclenché |
| nombre de documents | `BucketConfig`, 50 000 | Nombre max de documents par bucket ; au-delà, `roll()` |
| `maxBuckets` | `indexes.conf` | Nombre max de buckets archivés ; au-delà, le bucket chaud est roulé |
| `maxAge` | `indexes.conf`, en jours | Durée de vie d'un bucket warm avant bascule en cold |
| `maxTotalAge` | `indexes.conf`, en jours | Durée de vie d'un bucket cold avant suppression |
| `homePath` | `indexes.conf` | Répertoire des buckets chauds |
| `coldPath` | `indexes.conf` | Répertoire des buckets froids |

La taille d'un bucket est une approximation : `bucket.bytes` cumule
`longueur_du_texte_brut + 64` octets par événement.

**Limitation connue sur `maxBuckets`.** La valeur est lue dans `indexes.conf`
et stockée dans `IndexConfig::max_buckets`, mais `IndexStore::config_for()` ne
la recopie pas dans la configuration effective des buckets : le seuil
`maxBuckets` n'est donc pas appliqué. Même appliqué, il ne ferait que
provoquer un roulement ; il ne supprimerait pas les buckets les plus anciens,
contrairement à Splunk.

### 2.3 Le roulement

```
     écriture
            │
            ▼
   ┌──────────────────┐  seuils atteints     ┌────────────────────┐
   │  db/hot_v1_1     │────────────────────▶ │  db/<deb>_<fin>_ │
   │  (écriture act.)│                       │  <guid> (warm)    │
   └──────────────────┘                      └────────────────────┘
            │                                          │
            │ nouveau hot créé                         │ maxAge dépassé
            ▼                                          ▼
   ┌──────────────────┐                      │────────────────────│
   │  db/hot_v1_2     │                      │  colddb/<...>    │
   └──────────────────┘                      │────────────────────│
                                                       │
                                                       │ maxTotalAge dépassé
                                                       ▼
                                               ┌──────────────┐
                                               │  suppression  │
                                               └──────────────┘
```

`roll()` procède en cinq temps : commit et libération du writer, renommage du
répertoire en `<début>_<fin>_<guid>`, réouverture de l'index à cet
emplacement, **réplication vers les pairs** (le bucket vient d'être rendu
immuable, c'est donc le moment de le dupliquer), enfin création d'un nouveau
bucket chaud. Un bucket warm reste interrogeable : `search()` parcourt tous
les répertoires de l'index, `db/` comme `colddb/`.

## 3. La chaîne d'ingestion

L'ingestion est une suite de quatre tâches Tokio reliées par des canaux bornés.
Chaque étape a **sa propre file** (1 024 événements par défaut,
`queue_capacity`) ; quand une file est pleine, l'étape en amont se bloque. C'est
le mécanisme de contre-pression : le débit d'entrée s'aligne automatiquement
sur l'étape la plus lente, et rien n'est perdu.

```
  source         file 1         file 2         file 3
     │              │              │              │
     ▼              ▼              ▼              ▼
┌──────────┐──▶┌──────────┐──▶┌──────────┐──▶┌──────────┐
│  Input   │──▶│ Parsing  │──▶│ Merging  │──▶│  Typing  │
│          │──▶│          │──▶│          │──▶│          │
│ découpe  │──▶│ tronque  │──▶│ recolle  │──▶│ horodate │
│ le texte │──▶│ à 10 000 │──▶│ les      │──▶│ extrait  │
│ en       │──▶│ octets   │──▶│ lignes   │──▶│ indexe   │
│ lignes   │──▶│          │──▶│          │──▶│          │
└──────────┘──▶└──────────┘──▶└──────────┘──▶└──────────┘
                                                   │
                                                   ▼
                                             ┌──────────┐
                                             │ Indexing │
                                             │(Tantivy) │
                                             └──────────┘
```

1. **Input** (`ingest.rs`) : le texte reçu est découpé sur `\n` ; les lignes
   vides sont ignorées.
2. **Parsing** : chaque ligne est tronquée à `max_line_bytes` (10 000 octets
   par défaut) pour borner la taille d'un événement.
3. **Merging** : une ligne **commençant par un espace** est une continuation
   de la précédente ; elle est concaténée à celle-ci avec un saut de ligne.
   L'attente de la ligne suivante est bornée par `merge_wait_ms` (50 ms) :
   sur un flux permanent, le dernier événement ne resterait jamais bloqué.
4. **Typing** : construction de l'événement — horodatage, métadonnées,
   champs extraits — puis écriture dans la destination (un bucket Tantivy).

La contre-pression est exercée par `submit()` : la future d'envoi attend que
le canal d'entrée ait de la place. Un test du projet mesure qu'un sink lent
ralentit l'émetteur au lieu de perdre des événements.

### 3.1 La segmentation

`segment.rs` reproduit la segmentation de Splunk : Splunk découpe une ligne sur
des caractères *breakers*, et le lexique obtenu alimente l'index inversé.

- **Breakers mineurs** : `/ : = @ . - $ # % \ _ +`
- **Breakers majeurs** : retour chariot, retour ligne, tabulation, espace,
  `[ ] < > ( ) { } | ! ; , ' "`

`tokenize()` découpe un texte sur ces caractères et conserve l'ordre et les
doublons. Dans l'implémentation actuelle, les deux listes sont traitées de la
même façon : la nuance mineur/majeur de Splunk (qui distingue un terme composé
d'un mot) n'est pas encore exploitée, notamment pour le scoring.

La recherche rejoue ensuite un filtrage sur l'**événement brut** : un token
d'index peut n'apparaître qu'en sous-chaîne, et seul le texte brut permet de
trancher.

`parse_kv()` extrait les paires `clé=valeur` d'une ligne à partir des
séparateurs déclarés par `FIELD_DELIMITERS` dans `props.conf` : c'est le
mode `KV_MODE = delimited`. Le signe `=` reste dans le segment, les autres
séparateurs découpent les paires.

La reconstitution des événements multi-lignes ne vit pas dans `segment.rs`
mais dans l'étape *Merging* : une ligne qui commence par un espace est la
suite de la précédente. Exemple vérifié :

```
ligne A debut
  suite de A
  encore A
ligne B
```

produit **deux** événements : `"ligne A debut\n  suite de A\n  encore A"` et
`"ligne B"`.

`segment.rs` met aussi à disposition `compound_term()`, qui construit un
terme de forme `champ::valeur` ; ce helper n'est pas utilisé par le chemin
de recherche actuel.

## 4. Le schéma Tantivy

Un seul schéma est appliqué à tous les buckets :

| Champ | Type Tantivy | Rôle |
|---|---|---|
| `_time` | `i64`, `stored` + `fast` | Horodatage en millisecondes, borne du filtre temporel |
| `host`, `source`, `sourcetype` | texte, tokenizer `raw`, `stored` + indexé | Métadonnées indexées, recherche exacte |
| `_all` | texte indexé | Texte prétokenisé par `segment::tokenize()` |
| `_raw` | texte `stored` | Événement brut, relu au post-filtrage |
| `_fields` | texte `stored` (JSON) | Champs extraits, au format JSON |

**`build_document()`** sérialise un événement : les métadonnées vont dans
leurs champs, `_all` reçoit les tokens du texte brut en minuscules, `_raw`
reçoit le texte brut, `_fields` reçoit les champs extraits sérialisés en JSON
objet.

**`event_from_document()` fait l'opération inverse** : il relit `_time`,
`host`, `source`, `sourcetype` et `_raw`, désérialise `_fields` en une
carte de champs typés, et reconstruit un `Event`.

Le **fast field `_time`** permet d'appliquer les bornes temporelles au niveau
de l'index : `FastFieldRangeQuery` parcourt les tranches de temps sans lire
les documents. L'implémentation complète double ce filtre côté moteur
(`retain()`), car la version 0 ne s'appuie pas encore complètement sur les
fast fields.

## 5. La recherche

### 5.1 De la requête SPL à la requête Tantivy

`build_request()` (dans `spl/exec.rs`) répartit les termes de tête de
pipeline en deux catégories :

- **contraintes indexables** : `index=` (sélection des index à interroger),
  `host=`, `source=`, `sourcetype=` (filtres sur les métadonnées indexées),
  `earliest=`, `latest=` (bornes temporelles), et les termes plein texte.
- **prédicats résiduels** : tout le reste, notamment `champ=valeur` sur un
  champ extrait (`status=200`). Ils sont évalués après coup sur l'événement.

`build_query()` (dans `index.rs`) construit la requête Tantivy :

- un `TermQuery` par filtre de métadonnée, en `Must` ou en `MustNot` pour
  `!=` ;
- un `FastFieldRangeQuery` sur `_time` pour les bornes ;
- les termes plein texte sont groupés : **les termes d'un même groupe sont
  cumulés (ET)**, **les groupes sont cumulés entre eux (OU)**.

Un `TopDocs` limite le nombre de documents retournés, puis
`event_from_document()` reconstruit les événements.

### 5.2 Le post-filtrage

Après l'interrogation de l'index, `execute()` applique les prédicats
résiduels sur l'événement brut : `eval_term()` compare la valeur du champ
(`event.field()`, métadonnées résolues en premier) à la valeur cherchée, et
pour un terme plein texte compare les tokens du texte brut.

C'est ce second passage qui rend la recherche exacte sur les sous-chaînes et
les valeurs extraites, que l'index seul ne peut pas garantir.

## 6. La réplication de cluster

Un indexeur peut être **master** (il réplique ses buckets vers ses pairs) ou
**peer** (il reçoit les buckets du master). La configuration vit dans
`server.conf`, section `[clustering]`.

### 6.1 Le format d'archive UPAK1

Un bucket est envoyé sous forme d'archive compacte, dont l'en-tête est la
signature `UPAK1` :

```
  offset  taille  contenu
  ──────  ─────  ───────────────────────────────────────────
      0      5   "UPAK1"                 signature
      5      4   u32 big-endian          nombre de fichiers
      9      2   u16 big-endian          taille du nom
     11      n   nom du fichier (UTF-8)  relatif à la racine
    11+n    8   u64 big-endian          taille du contenu
    19+n    m   contenu du fichier
```

`pack_dir()` produit cette archive, `unpack_dir()` la restitue. La
décompression refuse tout chemin qui sort du répertoire cible
(`path.starts_with(dest)`), ce qui protège le pair d'une archive malveillante.

### 6.2 Facteurs de réplication et de recherche

- `replication_factor` (RF) : nombre de copies conservées **sur les pairs**,
  plafonné au nombre de pairs (`0` désactive la réplication distante) ; le
  master conserve toujours sa copie locale. Le placement est automatique et
  déterministe : un hachage FNV-1a 64 bits de `<bucket>\0<URL du pair>` classe
  les pairs et les RF premiers reçoivent la copie. Un pair absent est remplacé
  par un pair joignable suivant (repli).
- `search_factor` (SF) : nombre de copies lues par une recherche. Si SF > 1
  et que le nœud est master, il interroge en plus jusqu'à `SF - 1` pairs
  joignables (un pair indisponible est sauté), fusionne les résultats, puis
  **déduplique** sur le couple `(time, raw)` : les copies d'un même événement
  sont identiques, un seul exemplaire est conservé.
- `pass4SymmKey` : secret partagé entre nœuds, présenté dans
  `Authorization: Urbex <secret>` et accepté par les routes
  `/services/cluster/*` en plus des capacités habituelles.

### 6.3 Quand la réplication a lieu, et le rebalancement

Au moment du `roll()`, c'est-à-dire quand le bucket devient immuable. Un
bucket chaud n'est jamais répliqué. Si l'envoi échoue, l'erreur est journalisée
(`tracing::warn!`) et le bucket reste local : il n'y a pas de file de
réplication persistante.

Le rebalancement (`cluster::rebalance`) rétablit la répartition voulue :
pour chaque bucket immuable du master, il compare l'inventaire de chaque pair
(`GET /services/cluster/buckets`) au placement, envoie les copies manquantes,
complète avec un repli joignable si un pair désigné est absent, puis supprime
les copies en trop (`DELETE /services/cluster/replicate/{index}/{bucket}`).
Il est déclenché au démarrage du master, par un pair à son démarrage (qui
appelle `POST /services/cluster/rebalance` sur `master_uri`), ou
manuellement. C'est ce qui permet l'arrêt/redémarrage d'un pair (rolling
upgrade) sans perte de copie.

## 7. Le parcours d'une requête

```
Client HTTP (curl, script, client Splunk)
        │
        │  POST /services/search/jobs
        │  {"search": "search index=main | stats count by status"}
        ▼
  ┌──────────────────────────────────────┐
  │ api.rs :: submit_job                 │  capacité « search »
  │   jobs.create(query) -> sid          │
  └──────────────────────────────────────┘
                     │  tokio::spawn
                     ▼
  ┌──────────────────────────────────────┐
  │ spl::parse(query)                    │  lexer → parser → AST
  │   erreur ⇒ job « FAILED »            │
  └──────────────────────────────────────┘
                     ▼
  ┌──────────────────────────────────────┐
  │ spl::execute(backend, pipeline)      │
  │   build_request()                    │  termes → contraintes
  └──────────────────────────────────────┘
                     ▼
  ┌──────────────────────────────────────┐
  │ index.rs :: search()                 │  commit des writers
  │   build_query() → BooleanQuery       │
  └──────────────────────────────────────┘
                     ▼
  ┌──────────────────────────────────────┐
  │ Tantivy : TopDocs                    │  un hit par document
  └──────────────────────────────────────┘
                     ▼
  ┌──────────────────────────────────────┐
  │ event_from_document()                │  _raw + _fields → Event
  └──────────────────────────────────────┘
                     ▼
  ┌──────────────────────────────────────┐
  │ post-filtre                          │  eval_term sur l'événement brut
  │   (where implicite de la recherche)  │
  └──────────────────────────────────────┘
                     ▼
  ┌──────────────────────────────────────┐
  │ commandes suivantes du pipeline      │  where, eval, stats, sort…
  └──────────────────────────────────────┘
                     ▼
  ┌──────────────────────────────────────┐
  │ jobs.finish(sid, events)             │  état FINISHED
  │   GET /services/search/jobs/{sid}    │
  │  GET …/{sid}/results?output_mode=csv │
  └──────────────────────────────────────┘
```

## 8. Ce qui n'est pas implémenté

Voir [spl.md](spl.md) et [operations.md](operations.md) pour le détail. En
résumé :

- **SPL** : `join` n'effectue qu'une jointure interne (`type=` est accepté
  puis ignoré, comme l'alias), sans jointure externe ; `transaction` se
  limite à des conditions `champ=valeur` et à `maxspan=` ; `chart`,
  `timechart` produisent des
  lignes (comme `stats`) sans rendu graphique ; `streamstats` gère la
  fenêtre glissante (`window=`, `time_window=`) mais ni `current=` ni
  `reset_on_change=`, et `stats` n'agrège pas sur une fenêtre temporelle.
  Les définitions `let`, `import`, `function` et les jointures de SPL2
  restent hors périmètre.
- **Data models** : pas de processus d'accélération ; `tstats` calcule à la
  volée, avec un résumé mémorisé dont la durée de vie est `summaryTTL`
  (`server.conf`, 300 s par défaut).
- **Cluster** : pas de manager dédié ni de consensus ; le placement est
  calculé par le master et le rebalancement est déclenché au démarrage ou
  par API, sans boucle de fond ni file de réplication persistante.
- **Rétention** : pas d'archivage des buckets ; une fois la rétention cold
  dépassée, le répertoire est supprimé (voir section 2.1).
