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
| extraire champs, tags, eventtypes ; calculer | search head | `connaissances.rs`, `langage/` |
| suivre les pairs, décider des copies | manager | `cluster.rs` (`Registre`), `noeud.rs` |

## 2. Le modèle d'index

Un index est un ensemble de *buckets*. Chaque bucket est un index Tantivy complet,
donc un répertoire autonome.

```
$SPLUNK_DB/
└── main/                      ← un index
    ├── db/                    ← buckets hot et warm
    │   ├── hot_v1_1/          ← écriture active
    │   └── db_1798361916_1798361916_2/
    ├── colddb/                ← buckets cold
    └── thaweddb/              ← buckets restaurés
```

Le nom d'un bucket fermé porte ses bornes en **secondes**. Sur un pair de cluster, il
porte aussi l'identifiant du pair d'origine.

### 2.1 Le cycle de vie

| État | Passage à la suite |
|---|---|
| `hot` | `maxDataSize` ou `maxHotIdleSecs` atteint, place à faire, événements tous périmés, ou `roll-hot-buckets` |
| `warm` | plus de `maxWarmDBCount` buckets, ou volume plein : le plus ancien passe en `cold` |
| `cold` | `frozenTimePeriodInSecs` ou `maxTotalDataSizeMB` dépassé, ou volume plein : gelé |
| `frozen` | copié dans `coldToFrozenDir`, **supprimé** sans cette clé |
| `thawed` | reconnu dans `thaweddb` à l'ouverture ; ne vieillit pas |

Les quatre premiers états sauf `frozen`, et `thawed`, sont cherchables. La taille d'un
bucket hot est estimée : texte brut plus 64 octets par événement.

**Plusieurs buckets hot.** Un événement va dans celui que sa date étend le moins, dans
la limite de `maxHotSpanSecs`. Si aucun ne convient, un autre s'ouvre, jusqu'à
`maxHotBuckets`. Ensuite, le plus délaissé roule s'il a 10 Mo, si 10 000 événements sont
allés ailleurs ou s'il n'a rien reçu depuis un jour. Sinon l'événement va dans
`hot_quar_v1_<n>`, sans limite d'étendue, comme les dates aberrantes. Des dates mélangées
ne font donc pas une foule de petits buckets.

**La rétention** suit le dernier événement, ou la dernière écriture si elle le précède :
une date future ne retient pas un bucket. Un bucket hot dont tous les événements sont
périmés roule après un jour sans écriture, puis il est gelé. Un bucket restauré ne
compte pas dans la taille de l'index.

**Les déplacements** résistent à un arrêt brutal. Vers un autre disque, la copie porte un
nom en `tmp_` jusqu'à ce qu'elle soit entière et sur le disque ; la recherche lit
l'original jusque-là. Un gel ou un passage manqué laisse le bucket en service, et
l'entretien recommence une minute plus tard. Lui seul efface les restes, et un double
seulement après avoir vérifié l'autre exemplaire.

**Un bucket illisible** reste sur le disque. Le serveur démarre sans lui, le journalise,
et les recherches de son index affichent un avertissement. Il revient dès qu'il se relit.
Un indexeur distant ne transmet pas encore cet avertissement à la tête de recherche.

## 3. La chaîne d'indexation

Les entrées (`entrees/`) lisent les fichiers, les ports et les scripts, dans leurs
propres fils. Le serveur et le forwarder les partagent : l'un les branche sur son
pipeline, l'autre sur la collecte HTTP des indexeurs. Elles coupent leurs envois entre
deux événements, et une position n'avance qu'une fois l'envoi accepté.

L'indexation (`ingest`) analyse chaque envoi, puis l'écrit. Les files sont bornées : une
écriture lente ralentit l'émetteur au lieu de perdre des événements.

1. **Découpage** : `LINE_BREAKER`, puis `TRUNCATE` ; ou les enregistrements
   d'`INDEXED_EXTRACTIONS`.
2. **Fusion** : avec `SHOULD_LINEMERGE`, une ligne sans date rejoint la précédente.
3. **Horodatage** : `TIME_PREFIX`, `TIME_FORMAT`, sinon les formes courantes (epoch,
   ISO 8601, Apache, syslog), sinon l'événement précédent, le fichier ou la réception.
4. **Transformation** : `SEDCMD-`, puis `TRANSFORMS-`.

Un événement reçu par `/services/collector/event` est déjà entier : il saute le
découpage et la fusion. Aucun champ n'est extrait ici, hors champs indexés de
`WRITE_META`, d'`INGEST_EVAL`, d'`INDEXED_EXTRACTIONS` et de HEC.

### 3.1 La segmentation

Chaque suite de lettres et de chiffres devient un mot, en minuscules ; tout autre
caractère sépare. Un mot de 40 octets ou plus n'est pas indexé, et la recherche ne
compte pas dessus.

L'index ne sert qu'à écarter vite : la recherche rejoue toujours ses conditions sur
l'événement lu.

### 3.2 L'écriture et le journal

Un événement va à la fois à Tantivy et dans le journal de son bucket hot, `journal.<n>`,
fait de blocs : taille (u32), contrôle (u32), puis un ou plusieurs événements en JSON. Un
bloc de plusieurs événements est compressé en LZ4, et marqué par le bit de poids fort de
sa taille ; il se relit en entier ou pas du tout. Tantivy ne garde
que ce qui est commité ; le journal rend le reste.

- Un commit a lieu avant chaque recherche, toutes les 60 secondes, et tous les 500 000
  événements. Il note dans l'index le numéro du journal suivant, puis efface l'ancien.
- À l'ouverture, un journal que l'index n'a pas encore pris est rejoué. Le numéro et le
  commit s'écrivent ensemble : rien n'est perdu ni pris deux fois.
- Le journal passe au système par blocs de 256 Ko, et sur le disque tous les
  25 000 événements, dans un fil à part.

Ce qui peut se perdre, une fois la réponse `200` rendue :

| Arrêt | Perdu au plus |
|---|---|
| du processus | le dernier bloc de 256 Ko, et ce que la chaîne n'a pas encore écrit |
| de la machine | 50 000 événements ou 60 secondes, et ce que la chaîne n'a pas encore écrit |

Tantivy indexe avec un fil. Au-delà de 50 000 événements sans commit, il passe à la moitié
des cœurs, quatre au plus, jusqu'à la prochaine pause.

## 4. Le schéma Tantivy

| Champ | Type Tantivy | Rôle |
|---|---|---|
| `_time` | `i64`, `stored` + `fast` | horodatage en millisecondes : bornes et ordre |
| `host`, `source`, `sourcetype` | texte entier, `stored` + `fast` + indexé | métadonnées |
| `_all` | texte indexé | les mots du texte brut |
| `_raw` | texte `stored` | l'événement |
| `_fields` | texte `stored` (JSON) | champs indexés (HEC, `WRITE_META`) |
| `_valeurs` | texte entier, indexé | les valeurs que le texte n'écrit pas ainsi |
| `_ordre` | `u64`, `fast` | rang d'arrivée dans le bucket : départage les dates égales |

`_valeurs` rend `champ=valeur` cherchable par l'index sans rien manquer : mots des champs
indexés, valeurs d'un JSON échappé (`caf\u00e9`), forme courte des nombres. Comme chez
Splunk, `a=200` trouve `200.0` et `2e2`.

Un bucket garde le schéma de sa création. Ceux d'avant `_valeurs` se lisent toujours,
plus lentement ; ceux d'avant `_ordre` gardent l'ordre de leurs segments.

## 5. La recherche

1. `recherche.rs` vérifie la capacité `search` et la syntaxe, puis crée un job.
2. `langage::executer` développe les macros et découpe le pipeline. La recherche de tête reçoit les index par
   défaut du rôle dans ses branches sans `index=`, et `tag=x` y est remplacé par les
   valeurs étiquetées.
3. `flux.rs` en tire ce que l'index sait vérifier : index, période, `host`, `source`,
   `sourcetype`, mots et valeurs de champ. Une valeur que `props.conf` calcule ou
   extrait n'y est pas cherchée.
4. Il lit les événements par pages, du plus récent au plus ancien. `Grappe` interroge le nœud et, en parallèle, chaque indexeur
   (`/services/streams/search`), dans la limite des index permis au compte et de ses
   filtres (`srchFilter`).
5. `enrichir.rs` ajoute les connaissances, dans l'ordre de Splunk : `EXTRACT`, `REPORT`,
   `KV_MODE`, `FIELDALIAS`, `EVAL`, `LOOKUP`, eventtypes, tags.
6. Chaque page est répartie entre les cœurs. Les commandes qui traitent une ligne à la
   fois (`eval`, `where`, `rex`…) s'y appliquent aussitôt.
7. `stats`, `chart`, `timechart`, `geostats`, `top` et `rare` calculent un résultat partiel par lot,
   puis les fusionnent (`Plan`, `Reduit`) : seuls les groupes restent en mémoire.
   `head`, `tail`, `dedup` et `sort` ne gardent que les lignes utiles, et `head`
   arrête la lecture. Devant toute autre commande, au plus 500 000 lignes sont gardées,
   les plus récentes, avec un avertissement.

Un calcul qui dépend de l'étendue des données (`timechart` sans période, `bins`) ou de
leurs champs (`avg(*)`) lit les données deux fois. Un calcul qui ne porte que sur
`_time`, `index`, `host`, `source` et `sourcetype` ne lit pas le texte des événements.

`tstats`, `metadata` et `eventcount` demandent à l'index des comptes tout faits, par
index, `host`, `source`, `sourcetype` et tranche de temps (`index/comptes.rs`,
`langage/comptes.rs`). Un indexeur rend les siens par `/services/streams/count`. La
lecture des événements reprend la main au moindre doute : autre fonction ou champ, règle
de `props.conf` qui change une métadonnée à la recherche, indexeur muet.

Splunk calcule une partie des statistiques sur les indexeurs. Urbex y transporte les
événements : le résultat est le même, le coût réseau plus élevé.

`modeles.rs` lit les data models. `tstats … from datamodel=` parcourt tous les objets
descendants de la racine, comme les résumés de Splunk.

**Les résumés de data models** (`langage/resumes.rs`) sont des fichiers du répertoire de
chaque bucket, `resume.<empreinte>.<de>-<a>` : ils couvrent les événements de rang
d'arrivée `de` à `a`, 500 000 au plus, et disparaissent avec le bucket. Ils ne comptent
pas dans sa taille et ne sont pas répliqués. Chaque champ y est un dictionnaire de
valeurs et un numéro par événement, compressés et contrôlés : une recherche ne lit que
les colonnes utiles, réunit les événements que rien d'utile ne distingue et les pèse.

La recherche lit en direct les rangs que rien ne couvre, et fusionne les deux. L'empreinte
résume la contrainte, les objets et les connaissances (`props`, tags, eventtypes) : au
moindre changement le résumé n'est plus lu, puis `crates/urbex/src/resumes.rs`
l'efface et le refait. Un fichier abîmé se lit en direct.

Un search head confie ses modèles aux indexeurs : `paquet.rs` réunit la configuration
fusionnée, les tables de lookup utiles et le fuseau, et l'indexeur range ce paquet dans
`searchpeers/<guid>.<empreinte>`. Les deux calculent la même empreinte de résumé, faute de
quoi rien n'est lu. L'indexeur juge le filtre, groupe et compte (`resumes/distants.rs`),
puis dit quels rangs de quels buckets il a couverts ; la lecture en direct qui suit les
saute. Ces clés de bucket ne valent que pour un magasin ouvert : un indexeur relancé entre
les deux refuse la lecture, et la recherche signale un résultat incomplet.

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
