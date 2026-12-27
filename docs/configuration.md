# Guide de configuration

Urbex lit les fichiers `.conf` de Splunk : mêmes noms, mêmes stanzas, mêmes clés.
Ce guide liste ce qu'urbex applique ; une clé absente d'ici est ignorée.

## 1. Répertoires

| Chemin | Contenu |
|---|---|
| `$SPLUNK_HOME/etc` | configuration ; `--etc` le remplace, `./etc` sans `SPLUNK_HOME` |
| `$SPLUNK_DB` | index ; `--data` le remplace ; à défaut `$SPLUNK_HOME/var/lib/splunk`, sinon `./data` |
| `etc/system/default` | valeurs livrées, à ne pas modifier |
| `etc/system/local` | réglages du nœud |
| `etc/apps/<app>/{default,local}` | réglages d'une application |
| `etc/apps/<app>/lookups/*.csv` | tables de correspondance |
| `etc/apps/<app>/{default,local}/data/models/*.json` | data models |
| `etc/users/<compte>/<app>/local` | recherches et tableaux de bord privés |
| `etc/passwd` | comptes |
| `etc/instance.cfg` | identifiant du nœud, créé au premier démarrage |

Précédence, clé par clé : `system/local`, puis `apps/*/local`, puis
`apps/*/default`, puis `system/default`. Entre deux applications, la première
par ordre alphabétique gagne. `[default]` complète les autres stanzas, et `\` en
fin de ligne continue la valeur.

La configuration est lue au démarrage. `urbex btool <fichier> list [stanza]`
affiche le résultat de la fusion.

## 2. Qui lit quoi

Chaque réglage appartient à un rôle. Un nœud seul les cumule.

| Rôle | Fichiers |
|---|---|
| Forwarder | `inputs.conf` (`[monitor://]`), `outputs.conf` |
| Indexeur | `indexes.conf`, `inputs.conf` (`[http]`), `props.conf` et `transforms.conf` (découpage, horodatage, routage) |
| Search head | `props.conf` et `transforms.conf` (extractions), `eventtypes.conf`, `tags.conf`, data models, `savedsearches.conf`, `distsearch.conf`, `authorize.conf` |
| Tous | `server.conf`, `web.conf` |

Les extractions se font à la recherche : les corriger ne demande pas de réindexer.
Le découpage et l'horodatage, eux, ne valent que pour les données à venir.

## 3. Comptes et rôles

Aucun compte n'est livré. Avant le premier démarrage, créer
`etc/system/local/user-seed.conf` :

```
[user_info]
USERNAME = admin
PASSWORD = <8 caractères au moins>
```

`HASHED_PASSWORD`, produit par `urbex hash-passwd`, peut remplacer `PASSWORD`.
Urbex écrit `etc/passwd` (empreintes SHA512-crypt), puis `user-seed.conf` peut
être supprimé. Les comptes suivants se créent par l'API.

`authorize.conf` déclare les rôles :

```
[role_auditeur]
importRoles = user
srchIndexesAllowed = web;_audit
srchIndexesDefault = web
list_indexer_cluster = enabled
```

- `*` ne couvre pas les index internes, qui se désignent par `_*`.
- `srchIndexesDefault` s'applique aux recherches sans `index=`.
- `srchFilter` et `srchIndexesDisallowed` ne sont pas pris en charge. Urbex refuse
  de démarrer s'ils sont présents : les ignorer ouvrirait des données interdites.

Capacités vérifiées : `search`, `schedule_search`, `edit_user`, `indexes_edit`,
`upload_lookup_files`, `list_indexer_cluster`, `edit_search_server`.

## 4. `web.conf` et `server.conf`

```
# web.conf
[settings]
mgmtHostPort = 127.0.0.1:8089

# server.conf
[general]
serverName = idx1
sessionTimeout = 1h

[sslConfig]
serverCert = $SPLUNK_HOME/etc/auth/server.pem
sslRootCAPath = $SPLUNK_HOME/etc/auth/ca.pem
```

`serverCert` réunit le certificat, sa clé non chiffrée et les intermédiaires.
**Sans lui, l'API et la collecte restent en clair** : Splunk crée un certificat au
premier démarrage, urbex non. `sslRootCAPath` est l'autorité qui valide les autres
nœuds ; sans elle, les racines publiques embarquées servent.

`[clustering]` est décrit dans [operations.md](operations.md).

## 5. `indexes.conf`

| Clé | Défaut | Effet |
|---|---|---|
| `homePath`, `coldPath`, `thawedPath` | `$SPLUNK_DB/<nom>/{db,colddb,thaweddb}` | emplacements |
| `maxDataSize` | `auto` (750 Mo) | taille d'un bucket hot ; `auto_high_volume` vaut 10 Go |
| `maxHotSpanSecs` | 7776000 | étendue de temps d'un bucket hot |
| `maxWarmDBCount` | 300 | au-delà, le plus ancien bucket warm passe en cold |
| `maxTotalDataSizeMB` | 500000 | au-delà, les plus anciens buckets sont gelés |
| `frozenTimePeriodInSecs` | 188697600 | âge auquel un bucket est gelé |
| `coldToFrozenDir` | — | destination des buckets gelés ; **sans elle, ils sont supprimés** |
| `disabled` | 0 | ignore l'index |

Un événement destiné à un index non déclaré est refusé par la collecte.

## 6. Collecte HTTP : `inputs.conf`

La collecte a son propre port. Elle est fermée tant que `disabled = 0` n'est pas
écrit, et exige toujours un jeton.

```
[http]
disabled = 0
port = 8088
enableSSL = 1

[http://mon-appli]
token = 11111111-2222-3333-4444-555555555555
index = web
indexes = web,main
sourcetype = app
```

`indexes` limite les index permis. `source` et `host` sont aussi acceptés, ainsi
que `disabled` par jeton.

## 7. `props.conf` et `transforms.conf`

Les stanzas sont `[<sourcetype>]`, `[host::<motif>]` et `[source::<motif>]` ; en
cas de conflit, `source::` l'emporte sur `host::`, qui l'emporte sur le sourcetype.

**À l'indexation** :

| `props.conf` | Effet |
|---|---|
| `LINE_BREAKER`, `TRUNCATE` | découpage en lignes |
| `SHOULD_LINEMERGE`, `BREAK_ONLY_BEFORE`, `BREAK_ONLY_BEFORE_DATE`, `MUST_BREAK_AFTER`, `MAX_EVENTS` | fusion des lignes en événements |
| `TIME_PREFIX`, `TIME_FORMAT`, `MAX_TIMESTAMP_LOOKAHEAD`, `DATETIME_CONFIG` (`CURRENT`, `NONE`) | horodatage |
| `SEDCMD-<n>` | réécriture du texte |
| `TRANSFORMS-<n>` | routage par `transforms.conf` : `REGEX`, `FORMAT`, `DEST_KEY`, `SOURCE_KEY`, `WRITE_META` ; `queue` avec `nullQueue` écarte l'événement |

**À la recherche**, dans cet ordre :

| `props.conf` | Effet |
|---|---|
| `EXTRACT-<n>` | expression à groupes nommés, `… in <champ>` accepté |
| `REPORT-<n>` | renvoi à `transforms.conf` : `REGEX`, `FORMAT`, `DELIMS`, `FIELDS`, `MV_ADD`, `SOURCE_KEY` |
| `KV_MODE` | `none` coupe l'extraction automatique (JSON ou `clé=valeur`) |
| `FIELDALIAS-<n>` | `a AS b`, `a ASNEW b` |
| `EVAL-<champ>` | champ calculé ; ces calculs ne se voient pas entre eux |
| `LOOKUP-<n>` | correspondance automatique |

`transforms.conf` nomme une table par `[<nom>] filename = <fichier>.csv`.

## 8. `eventtypes.conf` et `tags.conf`

```
# eventtypes.conf
[erreur_web]
search = sourcetype=access_combined status>=500
priority = 1

# tags.conf
[eventtype=erreur_web]
grave = enabled
[host=web-01]
prod = enabled
[sourcetype=compat%3Akv]
kv = enabled
```

La recherche ajoute `eventtype`, `tag` et `tag::<champ>`. En tête de recherche,
`tag=x` vaut pour les valeurs étiquetées, `*` et casse compris (`[host=db-*]`
trouve `db-01`) ; plus loin dans le pipeline, seul compte le champ `tag`.

Les fichiers de ce type placés dans `etc/users` ne sont pas lus.

## 9. Data models

Un modèle est un fichier JSON de Splunk, `data/models/<Nom>.json` : objets
`BaseEvent` et `BaseSearch`, héritage, contraintes, champs, calculs `Eval`, `Rex`
et `Lookup`. Les objets `BaseTransaction` sont refusés. Rien n'est
accéléré : `summariesonly=t` ne rend rien, sauf si `datamodels.conf` porte
`acceleration = 1`, auquel cas les événements sont relus.

## 10. Recherches et tableaux de bord

`savedsearches.conf` porte les recherches et les alertes : `search`,
`dispatch.earliest_time`, `dispatch.latest_time`, `enableSched`, `cron_schedule`,
`counttype`, `relation`, `quantity`, `alert.track`, `action.webhook`,
`action.webhook.param.url`, `disabled`. Les tableaux de bord sont les fichiers
`data/ui/views/*.xml`. L'API écrit dans `etc/users/<compte>/<app>/local`.

## 11. Forwarder : `inputs.conf` et `outputs.conf`

```
# inputs.conf
[monitor:///var/log/nginx/*.log]
index = web
sourcetype = access_combined

# outputs.conf
[httpout]
httpEventCollectorToken = 11111111-2222-3333-4444-555555555555
uri = https://idx1:8088, https://idx2:8088
sslRootCAPath = $SPLUNK_HOME/etc/auth/ca.pem
```

| Clé | Effet |
|---|---|
| `[monitor://<chemin>]` | fichier, répertoire, ou motif avec `*` et `...` |
| `index`, `sourcetype`, `source`, `host`, `disabled` | métadonnées de l'entrée |
| `whitelist`, `blacklist` | expressions appliquées au chemin |
| `uri` | indexeurs ; le suivant prend le relais si l'un ne répond pas |
| `batchSize` | octets par envoi, 65536 par défaut |
| `batchTimeout` | attente d'un lot incomplet, 30 s par défaut |

`[tcpout]` (protocole privé S2S) est refusé avec un message clair. `[tcp://]`,
`[udp://]` et `[script://]` sont ignorés avec un avertissement.

## 12. Ligne de commande

```bash
urbex start
urbex search 'index=main | stats count by host' -output csv -maxout 0
urbex add oneshot access.log -index main -sourcetype access_combined -host web01
urbex list index
urbex btool props list access_combined
urbex hash-passwd 'mot-de-passe'
urbex-forwarder start
```

Les options s'écrivent avec un ou deux tirets. `search` accepte aussi
`-earliest_time` et `-latest_time`. `start` reste au premier plan.

`RUST_LOG` règle les traces : `warn`, `debug`, `urbex_core=debug,info`…

## 13. Dépannage

| Problème | À vérifier |
|---|---|
| `Login failed` sur une installation neuve | `user-seed.conf` créé avant le premier démarrage |
| Une recherche sans `index=` ne rend rien | `srchIndexesDefault` du rôle |
| `Unknown search command 'index'` par l'API | l'API veut la commande : `search index=…` |
| `Incorrect index` à la collecte | l'index existe et figure dans `indexes` du jeton |
| La collecte ne répond pas | `[http] disabled = 0`, port 8088 |
| Un champ manque | `urbex btool props list <sourcetype>`, puis redémarrer |
| Mauvais découpage ou mauvaise date | `props.conf` **de l'indexeur**, puis recharger les données |
| Le forwarder semble lent | `batchTimeout` : un petit lot attend 30 s |
