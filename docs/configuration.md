# Guide de configuration

Urbex lit des fichiers `.conf` à la manière de Splunk : stanzas `[nom]`,
paires `clé = valeur`, commentaires `#`, une stanza `[default]` au plus
par fichier.

## 1. L'arborescence `$SPLUNK_HOME`

`--etc` désigne le répertoire `etc`, qui joue le rôle de `$SPLUNK_HOME/etc`.
`--data` joue le rôle de `$SPLUNK_DB`.

```
$SPLUNK_HOME/
└── etc/
    ├── system/
    │   ├── default/        ← valeurs livrées, priorité la plus faible
    │   │   ├── server.conf
    │   │   ├── indexes.conf
    │   │   ├── props.conf
    │   │   ├── users.conf
    │   │   ├── authorization.conf
    │   │   ├── datamodels.conf
    │   │   └── tags.conf
    │   └── local/          ← priorité la plus forte
    ├── apps/
    │   └── <app>/
    │       ├── default/    ← valeurs par défaut de l'application
    │       └── local/      ← surcharges locales de l'application
    └── …

$SPLUNK_DB/                    ← --data
├── main/                      ← un répertoire par index
├── history/
├── kvstore/                   ← tables de correspondance (CSV)
├── saved-searches.json        ← recherches sauvegardées et alertes
└── audit.log                  ← journal d'audit
```

### 1.1 La précédence exacte

Un même nom de fichier est **fusionné** : la valeur la plus prioritaire
gagne, clé par clé, stanza par stanza.

| Rang | Emplacement |
|---|---|
| 4 (le plus fort) | `system/local` |
| 3 | `apps/<app>/local` |
| 2 | `apps/<app>/default` |
| 1 (le plus faible) | `system/default` |

Autrement dit :

```
system/local > apps/*/local > apps/*/default > system/default
```

Entre deux applications, c'est l'ordre alphabétique du nom qui départage. Le
calcul est fait par `config::precedence_rank()`, puis `ConfTree::merged()`
applique les fichiers du moins prioritaire au plus prioritaire.

La configuration est lue **une seule fois, au démarrage** : toute modification
impose un redémarrage du processus concerné.

## 2. Les fichiers

### 2.1 `server.conf`

```
[splunkd]
listen = 8089

[clustering]
mode = master
master_uri = http://indexer1:8089
peers = http://indexer2:8089, http://indexer3:8089
replication_factor = 2
search_factor = 2
site = site1
pass4SymmKey = secret-partage

[hec]
token = jeton-secret

[ssl]
cert = $SPLUNK_HOME/etc/auth/server.pem
key = $SPLUNK_HOME/etc/auth/server.key
```

| Clé | Section | Effet |
|---|---|---|
| `listen` | `[splunkd]` | Adresse d'écoute. Un port seul devient `127.0.0.1:<port>` ; une adresse complète est respectée. `--bind` de la CLI surcharge cette valeur. |
| `mode` | `[clustering]` | `master`, `peer` ou `standalone` (défaut) |
| `master_uri` | `[clustering]` | Adresse du master, pour un pair |
| `peers` | `[clustering]` | Liste d'adresses séparées par des virgules |
| `replication_factor` | `[clustering]` | Nombre de copies conservées sur les pairs (RF), plafonné au nombre de pairs ; `0` désactive la réplication distante. Le master conserve toujours sa copie locale. |
| `search_factor` | `[clustering]` | Nombre de copies lues par une recherche (SF) ; le master interroge jusqu'à `SF - 1` pairs joignables |
| `site` | `[clustering]` | Site du nœud |
| `pass4SymmKey` | `[clustering]` | Secret partagé entre nœuds du cluster, envoyé dans `Authorization: Urbex <secret>` pour les appels internes (réplication, inventaire, recherche, rebalancement). La casse de la clé est tolérée. |
| `token` | `[hec]` | Jeton exigé par la collecte |
| `cert` | `[ssl]` | Certificat du serveur en PEM (chaîne complète si CA intermédiaire) |
| `key` | `[ssl]` | Clé privée du serveur en PEM, non chiffrée |

`cert` et `key` doivent être déclarés **ensemble** ; un seul des deux est une
erreur au chargement. Quand ils sont présents, la sous-commande `serve` écoute
en HTTPS (HTTP/1.1 et HTTP/2) ; `--bind` surcharge toujours l'adresse. Les
chemins acceptent `$SPLUNK_HOME` et `$SPLUNK_DB`. Pour un essai, un certificat
auto-signé suffit :

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -subj "/CN=urbex.local" \
  -keyout etc/auth/server.key -out etc/auth/server.pem
```

Les clients internes (réplication de buckets, recherche distribuée), le
forwarder et le webhook des alertes acceptent `https://` et vérifient le
certificat du serveur avec les racines webpki embarquées (celles de Mozilla) ;
le fournisseur cryptographique est `ring` (TLS 1.2 et 1.3). En HTTPS, le port
par défaut est 443 pour le client interne, le forwarder et le webhook. Le
serveur ne demande pas de certificat client et aucun magasin de CA système
n'est configurable par fichier.

Les sections `[http]` et `[search]` (`maxThreads`,
`max_concurrent_searches`) figurent dans le fichier d'exemple mais **ne sont
pas lues** par le moteur actuel.

### 2.2 `indexes.conf`

Une stanza par index.

```
[main]
homePath = $SPLUNK_DB/main
coldPath = $SPLUNK_DB/cold/main
maxBucketSize = 256
maxAge = 7
maxTotalAge = 90
```

| Clé | Unité | Effet |
|---|---|---|
| `homePath` | chemin | Répertoire des buckets chauds (`db/`) |
| `coldPath` | chemin | Répertoire des buckets froids (`colddb/`) ; par défaut `<homePath>/colddb` |
| `maxBucketSize` | Mo | Taille maximale d'un bucket ; au-delà, le bucket est roulé |
| `maxBuckets` | nombre | Nombre maximal de buckets archivés ; au-delà, le bucket chaud est roulé |
| `maxAge` | jours | Durée de vie d'un bucket *warm* avant bascule en *cold* |
| `maxTotalAge` | jours | Durée de vie d'un bucket *cold* avant suppression |

Les variables `$SPLUNK_HOME` et `$SPLUNK_DB` sont résolues au chargement :
`$SPLUNK_HOME` vaut le parent du répertoire `etc`, `$SPLUNK_DB` vaut la
valeur de `--data`. Sans `homePath`, l'index est placé dans
`<--data>/<nom>`.

Rappel important : `maxBuckets` est lu mais **pas appliqué** en l'état (voir
[architecture.md](architecture.md)), et le nombre de documents par bucket
(50 000 par défaut) n'est pas configurable par ce fichier.

### 2.3 `props.conf`

Règles d'extraction appliquées **à l'indexation**.

```
[default]
KV_MODE = none

[sourcetype::access_combined]
KV_MODE = delimited
FIELD_DELIMITERS = , ; =
EXTRACT-1 = (?<client_ip>\S+) \S+ \S+ \[(?<ts>[^\]]+)\] "(?<method>[A-Z]+) (?<uri>\S+)[^"]*" (?<status>\d{3}) (?<bytes>\d+)

[sourcetype::keyvalue]
KV_MODE = auto
```

| Clé | Effet |
|---|---|
| `KV_MODE` | `none` (pas d'extraction clé/valeur), `delimited` ou `auto` (extraction activée) |
| `FIELD_DELIMITERS` | Séparateurs du mode délimité, un caractère par séparateur ; `\t`, `\n`, `\r`, `\s` sont acceptés |
| `EXTRACT-<n>` | Expression régulière d'extraction, appliquée **à l'indexation** |

La stanza `[default]` s'applique à tous les sourcetypes ; une stanza
`[sourcetype::<nom>]` la complète. Les groupes capturés **nommés** donnent
leur nom au champ ; les groupes non nommés sont nommés `field1`, `field2`,
etc.

La clause `EXTRACT-1` de l'exemple produit six champs : `client_ip`, `ts`,
`method`, `uri`, `status`, `bytes`.

**Clés non lues** : `DELIMITERS` (le code attend `FIELD_DELIMITERS`),
`EVAL`, `TIMESTAMP` et `TRANSFORMS` sont ignorés. Le champ d'horodatage
n'est donc pas configurable : l'horodatage est déduit du texte de l'événement
(epoch, ISO 8601, horodatage Apache, préfixe syslog) puis, à défaut, de
l'heure de réception.

### 2.4 `users.conf` et `authorization.conf`

`users.conf` déclare les comptes, une stanza par compte :

```
[admin]
password = pbkdf2-sha256$10000$21d4b760fedaacff113dd391e63f8b18$3fd80787cb1e80c3e86bcfb2b430b6715ae03de1b96262da183fd49ab7e8470c
role = admin
email = admin@urbex.local

[analyste]
password = pbkdf2-sha256$10000$3be771a591166dfb400cd540a53490c9$175effe5d20637cda0fec7afe24ba0d6543e2c1e2c5ed1b66b27ad5eee14e8a9
role = power
email = analyste@urbex.local
```

| Clé | Effet |
|---|---|
| `password` | Empreinte PBKDF2-HMAC-SHA256 |
| `role` / `roles` | Rôle(s) accordé(s), séparés par des virgules |
| `email` | Adresse de contact |
| `disabled` | `true` interdit la connexion |

`authorization.conf` déclare les rôles et leurs capacités :

```
[role_power]
search = enabled
list_indexes = enabled
list_jobs = enabled
list_users = enabled
list_roles = enabled
list_server_info = enabled
can_write = enabled
```

Une capacité vaut `enabled` (ou `true`, `yes`, `1`) pour être accordée ;
toute autre valeur la refuse. La capacité `*` accorde tous les droits.

**Les stanzas `[user_<nom>]` de `authorization.conf` n'ont pas d'effet** :
le magasin des comptes est lu *après* `authorization.conf`, il est donc vide
au moment où ces stanzas sont parcourues. Rattachez les comptes aux rôles
par la clé `role` de `users.conf`.

Si aucun compte n'est déclaré, le serveur refuse toute connexion
(`401 "aucun compte declare"`) : il ne s'ouvre jamais à tout le monde.

### 2.5 `datamodels.conf`

```
[Web]
search = search index=main sourcetype=access_combined
description = Acces aux pages web du site
tags = web,http

[Web.fields]
uri = uri
status = status
status.type = number
client_ip.type = ip
```

- `[Model]` : `search` (requête SPL du modèle), `description`, `tags`.
- `[Model.fields]` : `nom = champ_source`, puis `nom.type`
  (`string`, `number`, `time`, `ip`, `boolean`, sinon `auto`) et
  `nom.tag` / `nom.tags`.

Un événement appartient au modèle s'il porte **tous** les champs sources
déclarés.

### 2.6 `tags.conf`

```
[eventtype]
web_access = uri,status
server_error = status

[sourcetype]
web = access_combined
```

Un tag `[eventtype]` est posé dès qu'un des champs cités est présent ; un
tag `[sourcetype]` est posé quand le sourcetype correspond. La commande
`tags` ajoute le champ `tags` à l'événement.

### 2.7 `forwarder.conf` et `inputs.conf`

Lus par le binaire `urbex-forwarder`.

```
[forwarder]
target = http://127.0.0.1:8089
token = jeton-secret
spool = ./spool
batchSize = 100
flushMs = 1000
queueCapacity = 10000
maxRetries = 3
listen = 127.0.0.1:8088
```

| Clé | Défaut | Effet |
|---|---|---|
| `target` | `http://127.0.0.1:8089` | Indexeur destinataire |
| `token` | — | Jeton d'authentification envoyé à l'indexeur |
| `spool` | `./spool` | Répertoire du spool sur disque |
| `batchSize` | 100 | Événements par lot |
| `flushMs` | 1000 | Fenêtre de remplissage d'un lot (ms) |
| `queueCapacity` | 10000 | Capacité de la file d'attente en mémoire |
| `maxRetries` | 3 | Nombre de tentatives d'envoi |
| `listen` | — | Adresse de la collecte HTTP entrante |

**Plusieurs indexeurs.** Une stanza `[target:<nom>]` déclare une destination
supplémentaire, qui prend le relais si la première est indisponible :

```
[forwarder]
target = http://indexeur-1.lan:8089

[target:secondaire]
url = http://indexeur-2.lan:8089
```

Après un envoi réussi, le forwarder reste sur l'indexeur qui a répondu. Sur la
ligne de commande, `--indexer` peut être répétée :

```bash
urbex-forwarder --indexer http://indexeur-1.lan:8089 \
  --indexer http://indexeur-2.lan:8089
```

Les tentatives sont espacées d'une pause exponentielle (200 ms, 400 ms,
800 ms…), plafonnée à 30 s. Les URLs acceptent `http://` et `https://` (port
par défaut 8089 en clair, 443 en TLS) ; en HTTPS, le certificat de l'indexeur
est vérifié par les racines webpki embarquées.

`inputs.conf` déclare les entrées surveillées :

```
[monitor:///var/log/app.log]
index = main
sourcetype = app

[monitor:///var/log/nginx/]
index = web
sourcetype = nginx
```

Seules les stanzas `[monitor://…]` sont prises en compte : le chemin peut
désigner un fichier ou un répertoire.

## 3. Préparer un mot de passe

La commande `hash-password` produit l'empreinte à recopier dans
`users.conf` :

```bash
urbex hash-password 'mot-de-passe-solide'
# pbkdf2-sha256$10000$ea5af273d8fef0366aa4ccaef7dd78d4$495df58d7a3e354212b99767cb1cb4374f8469a417ff79d8eb94deda5d0a9f02
```

Le format est :

```
pbkdf2-sha256$<itérations>$<sel en hexadécimal>$<empreinte en hexadécimal>
```

L'algorithme est **PBKDF2-HMAC-SHA256**, avec 10 000 itérations et un sel
aléatoire de 16 octets. Le sel rend chaque empreinte unique : deux hachages
du même mot de passe diffèrent. La vérification se fait en temps constant et
refuse toute empreinte malformée.

Le mot de passe n'est **jamais** stocké en clair. Les mots de passe des
comptes de démonstration présents dans `etc/system/default/users.conf` doivent
être changés avant toute mise en production.

## 4. Les commandes

Toutes les sous-commandes partagent deux options globales :

| Option | Défaut | Rôle |
|---|---|---|
| `--data <CHEMIN>` | `./data` | Racine des index (`$SPLUNK_DB`) |
| `--etc <CHEMIN>` | `./etc` | Configuration (`$SPLUNK_HOME/etc`) |

```bash
# serveur : API REST et collecte
urbex --data ./data --etc ./etc serve --bind 127.0.0.1:8089

# ingestion d'un fichier, ligne par ligne
urbex --data ./data --etc ./etc ingest \
  --file tests/data/access.log --index main --host web01 \
  --sourcetype access_combined

# recherche SPL, sortie JSON par ligne
urbex --data ./data --etc ./etc query 'search index=main | stats count by status' --max 100

# roulement forcé du bucket chaud
urbex --data ./data --etc ./etc roll --index main

# configuration effective (adresse d'écoute, index, règles d'extraction)
urbex --data ./data --etc ./etc config

# empreinte de mot de passe
urbex hash-password 'mot-de-passe-solide'
```

`ingest` accepte `--index` (défaut `main`), `--sourcetype` (défaut
`unknown`) et `--host` (défaut `localhost`). Le champ `source` est le nom
du fichier. `query` accepte `--max` (défaut 100).

## 5. Les variables d'environnement

| Variable | Rôle |
|---|---|
| `CARGO_HOME` | Emplacement des dépendances Rust (cache et registre) |
| `RUSTUP_HOME` | Emplacement de la toolchain Rust |
| `PATH` | Doit contenir `$CARGO_HOME/bin` pour appeler `cargo` |
| `RUST_LOG` | Niveau de trace : `error`, `warn`, `info` (défaut), `debug`, `trace`, ou un filtre par module |

Construction du projet :

```bash
export CARGO_HOME=/workspace/.cargo
export RUSTUP_HOME=/workspace/.rustup
export PATH=$CARGO_HOME/bin:$PATH
cargo build
```

Traçage :

```bash
RUST_LOG=debug urbex --data ./data --etc ./etc serve
RUST_LOG=urbex_core=debug,info urbex --data ./data --etc ./etc serve
```

Le niveau par défaut est `info`. Les messages d'avertissement du démarrage
(aucun compte déclaré, journal d'audit indisponible, magasin de tables
indisponible) sont visibles à ce niveau.

## 6. Dépannage

| Problème | Cause | Solution |
|---|---|---|
| `401 "aucun compte declare"` à la connexion | `users.conf` ne contient aucune stanza de compte | Ajouter un compte avec `password =` (empreinte `urbex hash-password`) et `role = admin` ; redémarrer |
| `403 "capacite requise : …"` | La session est valide mais le rôle ne porte pas la capacité | Ajouter la capacité dans `authorization.conf` (`[role_x]`) ou changer le `role` du compte dans `users.conf` ; redémarrer |
| `401 "unauthorized"` sur une route | En-tête `Authorization` absent, mal formé, ou session invalidée (redémarrage) | Se reconnecter et renvoyer `Authorization: Urbex <sessionKey>` |
| La table KV est vide (`GET /services/kvstore/tables` ne rend rien) | Les fichiers CSV ne sont pas dans `<--data>/kvstore/`, ou leur en-tête est absent, ou le nombre de valeurs d'une ligne diffère de l'en-tête | Nommer le fichier `<table>.csv`, mettre une ligne d'en-tête, vérifier le nombre de colonnes ; le magasin est lu **au démarrage**, redémarrer |
| `outputlookup` n'écrit rien | Aucune table dans le contexte SPL, ou le répertoire du KV store inaccessible | Vérifier `<--data>/kvstore` ; la commande renvoie un flux vide **par construction** |
| Le cluster ne réplique pas | `mode` n'est pas `master`, ou `peers` est vide, ou `replication_factor` vaut `0`, ou le bucket n'a pas encore été roulé | Contrôler `[clustering]` ; la réplication n'a lieu qu'au `roll()` ; forcer un roulement (`urbex roll`) ; déclencher `POST /services/cluster/rebalance` ; lire `GET /services/cluster/peers` |
| Le pair refuse le bucket | Le pair exige `edit_server_config` sur `/services/cluster/replicate/` ou le secret partagé ne correspond pas | Définir le même `pass4SymmKey` sur le master et les pairs, ou donner le rôle `admin` au compte utilisé |
| Un pair redémarré ne rattrape pas ses buckets | `pass4SymmKey` absent ou différent, ou `master_uri` injoignable au démarrage | Aligner le secret, vérifier `master_uri`, puis appeler `POST /services/cluster/rebalance` sur le master |
| Le jeton HEC est refusé (`401 "invalid token"`) | Le jeton de `server.conf` ne correspond pas à l'en-tête, ou le serveur n'a pas redémarré | Renvoyer `Authorization: Urbex <token>` ; vérifier `[hec] token` ; redémarrer |
| La collecte HEC est ouverte à tous | Aucun jeton n'est configuré | Définir `[hec] token` et redémarrer, ou protéger le port par un pare-feu |
| Une recherche ne rend rien | Mauvais index, bornes temporelles, ou champ extrait absent | Lister les index (`GET /services/data/indexes`), vérifier `GET /services/data/indexes/{nom}/fields`, et noter que les temps relatifs (`-24h`) ne sont pas reconnus |
| Un champ n'est jamais extrait | `props.conf` absent, `KV_MODE = none`, ou sourcetype non déclaré | Vérifier la stanza `[sourcetype::<nom>]` et `EXTRACT-<n>` ; l'extraction se fait à l'indexation : **réindexer** après correction |
| L'index ne roule jamais | `maxBucketSize` très élevé, ou peu de volume | Vérifier `maxBucketSize` en Mo ; forcer avec `urbex roll --index <nom>` |
| Le service ne démarre pas | Port déjà utilisé, répertoire de données inaccessible | Changer `--bind` ; vérifier les droits sur `--data` |
| `certificat TLS illisible` au démarrage | `[ssl]` incomplet (`cert` seul ou `key` seul), chemin faux, ou fichier PEM invalide | Déclarer `cert` et `key` ensemble, vérifier les chemins et le format PEM |
| Un client refuse le certificat du serveur | Certificat auto-signé ou d'une CA non publique | Utiliser un certificat émis par une autorité figurant dans les racines webpki embarquées |
| Les logs sont trop bruyants | Niveau de trace par défaut (`info`) | `RUST_LOG=warn` ou `RUST_LOG=error` |