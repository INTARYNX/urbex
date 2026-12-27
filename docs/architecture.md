# Architecture technique

Urbex est un moteur d'indexation et de recherche écrit en Rust, avec Tantivy
comme moteur d'index. Ce document décrit les crates, les buckets, l'indexation, la
recherche et le cluster.

## 1. Les quatre crates

| Crate | Nature | Rôle |
|---|---|---|
| `urbex-core` | bibliothèque | événements, index Tantivy, indexation, langage UPL, `.conf`, comptes et rôles, audit, cluster |
| `urbex` | binaire | indexeur, search head ou manager : API REST, collecte HEC, alertes, ligne de commande |
| `urbex-forwarder` | binaire | lit des fichiers et les envoie bruts aux indexeurs |
| `urbex-mcp` | binaire | serveur MCP (JSON-RPC 2.0 sur stdio) en lecture |

`urbex-core` définit le trait `urbex_core::backend::Backend`, ce que le moteur UPL
attend d'un magasin d'événements. `IndexStore` l'implémente pour un nœud,
`noeud::Grappe` pour un nœud et ses indexeurs, droits du compte compris.

Le partage du travail suit celui de Splunk :

| Étape | Rôle | Code |
|---|---|---|
| lire et envoyer du texte brut | forwarder | `urbex-forwarder` |
| découper, horodater, router | indexeur | `ingest.rs` |
| stocker, faire vieillir, copier | indexeur | `index.rs`, `cluster.rs` |
| extraire champs, tags, eventtypes ; calculer | search head | `connaissances.rs`, `splunk/` |
| suivre les pairs, décider des copies | manager | `cluster.rs` (`Registre`), `noeud.rs` |

## 2. Le modèle d'index

Un index est un ensemble de *buckets*. Chaque bucket est un index Tantivy complet,
donc un répertoire autonome.

```
$SPLUNK_DB/
└── main/                      ← un index
    ├── db/                    ← buckets hot et warm
    │   ├── hot_v1_1/          ← écriture active
    │   └── 1798361916_1798361916_hot_v1_1/
    ├── colddb/                ← buckets cold
    └── thaweddb/              ← buckets restaurés
```

Le nom d'un bucket fermé porte ses bornes en **secondes**. Sur un pair de cluster, il
porte aussi l'identifiant du pair d'origine.

### 2.1 Le cycle de vie

| État | Passage à la suite |
|---|---|
| `hot` | `maxDataSize` ou `maxHotSpanSecs` atteint, ou `roll-hot-buckets` |
| `warm` | plus de `maxWarmDBCount` buckets : le plus ancien passe en `cold` |
| `cold` | `frozenTimePeriodInSecs` ou `maxTotalDataSizeMB` dépassé : gelé |
| `frozen` | copié dans `coldToFrozenDir`, **supprimé** sans cette clé |
| `thawed` | reconnu dans `thaweddb` à l'ouverture ; ne vieillit pas |

Les quatre premiers états sauf `frozen`, et `thawed`, sont cherchables. La taille d'un
bucket hot est estimée : texte brut plus 64 octets par événement.

## 3. La chaîne d'indexation

L'indexation est une suite de tâches Tokio reliées par des files bornées : une étape
lente ralentit l'émetteur au lieu de perdre des événements.

1. **Découpage** : `LINE_BREAKER`, puis `TRUNCATE`.
2. **Fusion** : avec `SHOULD_LINEMERGE`, une ligne sans date rejoint la précédente.
3. **Horodatage** : `TIME_PREFIX`, `TIME_FORMAT`, sinon les formes courantes (epoch,
   ISO 8601, Apache, syslog), sinon l'heure de réception.
4. **Routage** : `SEDCMD-` et `TRANSFORMS-`, puis écriture.

Un événement reçu par `/services/collector/event` est déjà entier : il saute le
découpage et la fusion. Aucun champ n'est extrait ici, hors champs indexés de
`WRITE_META` et de HEC.

### 3.1 La segmentation

`segment.rs` découpe le texte sur les séparateurs de Splunk pour alimenter l'index
inversé :

- **mineurs** : `/ : = @ . - $ # % \ _ +`
- **majeurs** : blancs, `[ ] < > ( ) { } | ! ; , ' "`

L'index ne sert qu'à écarter vite : la recherche rejoue toujours ses conditions sur
l'événement lu.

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

1. `recherche.rs` vérifie la capacité `search` et la syntaxe, puis crée un job.
2. `langage::executer` développe les macros et découpe le pipeline. La recherche de tête reçoit les index par
   défaut du rôle dans ses branches sans `index=`, et `tag=x` y est remplacé par les
   valeurs étiquetées.
3. `Moteur::lire()` en tire ce que l'index sait faire : index, période, `host`,
   `source`, `sourcetype` et mots simples.
4. `Grappe` interroge le nœud et, en parallèle, chaque indexeur
   (`/services/streams/search`), dans la limite des index permis au compte et de ses
   filtres (`srchFilter`).
5. `enrichir.rs` ajoute les connaissances, dans l'ordre de Splunk : `EXTRACT`, `REPORT`,
   `KV_MODE`, `FIELDALIAS`, `EVAL`, `LOOKUP`, eventtypes, tags.
6. La recherche de tête filtre ces événements, puis les commandes suivantes
   s'enchaînent sur le search head.

Splunk calcule une partie des statistiques sur les indexeurs. Urbex y transporte les
événements : le résultat est le même, le coût réseau plus élevé.

`modeles.rs` lit les data models. `tstats … from datamodel=` parcourt tous les objets
descendants de la racine, comme les résumés de Splunk.

## 6. Le cluster

Un pair annonce au manager, à chaque battement, la liste de ses buckets fermés. Le
manager répond par deux consignes :

- **copies** : les buckets dont il manque des exemplaires, et les pairs qui doivent les
  recevoir. Le choix est stable, par hachage FNV-1a du bucket et du pair ;
- **secondaires** : les buckets que ce pair détient mais ne doit pas chercher, un
  autre exemplaire étant primaire. Chaque événement ne compte ainsi qu'une fois.

Le manager ne garde rien sur disque : son état se reconstruit avec les annonces.

Un bucket voyage dans une archive `UPAK1` : la signature, le nombre de fichiers (u32),
puis pour chacun la taille du nom (u16), le nom, la taille (u64) et le contenu, en
gros-boutiste. `unpack_dir()` refuse tout chemin qui sort du répertoire cible.

Les nœuds s'identifient par `pass4SymmKey`, comparé en temps constant.

## 7. Ce qui n'est pas implémenté

La liste est dans [etat-du-projet.md](etat-du-projet.md).
