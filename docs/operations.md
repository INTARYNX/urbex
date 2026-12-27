# Exploitation et déploiement

Ce document couvre l'architecture de déploiement, le forwarder, le cluster,
la supervision, le contrôle d'accès, les alertes, le serveur MCP et les
bonnes pratiques d'exploitation.

## 1. Architecture de déploiement

Deux topologies sont possibles.

### 1.1 Un indexeur et N forwarders

```
┌──────────────┐        ┌──────────────┐
│  forwarder   │  HEC   │              │
│  (poste 1)   │───────▶│              │
└──────────────┘        │              │
                        │   indexeur   │
┌──────────────┐        │   (Tantivy)  │
│  forwarder   │  HEC   │              │
│  (poste 2)   │───────▶│  index/      │
└──────────────┘        │  history/    │
                        └──────────────┘
```

Chaque machine qui produit des journaux installe un `urbex-forwarder`. Il
surveille des fichiers ou reçoit du HTTP, conserve tout sur disque, et
transmet par lots à l'indexeur unique. L'indexeur porte l'API REST, la
recherche et la conservation.

```bash
# sur chaque poste de production
urbex-forwarder --etc /etc/urbex/etc \
  --indexer http://indexeur.lan:8089 --token $JETON \
  --spool /var/spool/urbex --monitor /var/log/app.log
```

### 1.2 Un cluster master / pairs

```
┌──────────────────────┐ réplication (UPAK1)     ┌──────────────────────┐
│      master          │ ──────────────────────▶ │       peer           │
│  mode = master       │                         │   mode = peer        │
│  index/ history/     │ ◀────────────────────── │  index/ history/     │
└──────────────────────┘ recherche distribuée    └──────────────────────┘
    ▲                                                ▲
    │  requêtes et actions                           │
    └────────────────────────┬────────────────────────┘
                             ▼
                     ┌──────────────┐
                     │   clients   │
                     └──────────────┘
```

Le master possède l'API publique et interroge ses pairs en plus de son
propre index. Les pairs reçoivent les buckets répliqués. Les deux rôles
peuvent tourner sur la même machine, dans deux processus distincts, avec des
répertoires `--data` distincts.

### 1.3 Activer HTTPS

Déclarez le certificat et la clé dans `server.conf` (voir
[configuration.md](configuration.md)) :

```
[ssl]
cert = $SPLUNK_HOME/etc/auth/server.pem
key = $SPLUNK_HOME/etc/auth/server.key
```

Au redémarrage, le serveur écoute en HTTPS sur la même adresse ; les clients
utilisent alors `https://`. Le forwarder, le webhook des alertes et les
échanges entre nœuds du cluster acceptent aussi `https://` (port par défaut
443). Les certificats sont vérifiés avec les racines webpki embarquées
(autorités publiques reconnues par Mozilla) : un certificat auto-signé ou
d'une autorité interne n'est **pas** accepté par ces clients en production —
seuls les tests injectent leur propre CA via `with_ca_pem`. Le serveur ne
demande pas de certificat client.

## 2. Le forwarder

### 2.1 Le spool est la source de vérité

Le point critique du forwarder est l'ordre des opérations :

```
  événement reçu
        │
        ▼
  ┌──────────────────────────┐
  │ écriture dans le spool   │  ← AVANT tout envoi
  │ (spool/pending.jsonl)    │
  └────────────┬─────────────┘
               │
               ▼
  ┌──────────────────────────┐
  │ envoi du lot à l'indexeur│
  └────────────┬─────────────┘
               │  réponse 2xx
               ▼
  ┌──────────────────────────┐
  │ retrait du spool         │  ← APRÈS confirmation
  │ (acknowledge)            │
  └──────────────────────────┘
```

Concrètement, dans `sender_task()` :

1. l'événement est écrit dans `spool/pending.jsonl` (une ligne JSON par
   événement) ;
2. le lot est envoyé en `POST /services/collector/batch` ;
3. en cas de réponse 2xx, `spool.acknowledge(n)` réécrit le fichier sans les
   `n` premiers événements ;
4. en cas d'échec, le lot **reste** dans le spool, et le forwarder attend 5
   secondes avant de réessayer.

Au démarrage, le spool est rechargé **en priorité** : les événements
restants sont réémis avant tout nouvel événement. Un indexeur indisponible
ne perd donc rien, au prix d'un fichier `pending.jsonl` qui grossit.

Le spool n'est pas borné : surveillez la taille de `spool/pending.jsonl`.

### 2.2 Les tentatives

`Sender::send()` réessaie jusqu'à `maxRetries` (3 par défaut), avec une
attente croissante de 200 ms, 400 ms, 600 ms… Entre deux tentatives de lot,
la boucle principale attend 5 secondes. Un code HTTP hors 2xx est traité
comme un échec réseau : le lot n'est pas acquitté.

### 2.3 La surveillance de fichiers

`FileWatcher::poll()` est appelé toutes les secondes. Pour chaque fichier
surveillé, il lit à partir du dernier offset connu :

- si le fichier a été tronqué ou remplacé (taille plus petite que l'offset),
  la lecture repart du début ;
- seules les lignes **complètes** sont consommées (jusqu'au dernier retour à
  la ligne) : une ligne encore en cours d'écriture n'est pas tronquée ;
- chaque ligne devient un événement, avec `index`, `sourcetype` et `source`
  (nom du fichier) ;
- les lignes vides sont ignorées.

Un chemin surveillé peut être un fichier ou un répertoire ; dans le cas d'un
répertoire, les fichiers sont parcourus par ordre alphabétique.

### 2.4 La collecte HTTP entrante

Avec `--listen` ou `[forwarder] listen`, le forwarder ouvre deux routes :

| Route | Corps | Comportement |
|---|---|---|
| `POST /services/collector/event` | un objet JSON HEC | un événement par requête |
| `POST /services/collector/raw` | texte brut | une ligne = un événement |

Ces routes **n'exigent aucun jeton** : le forwarder n'implémente pas
d'authentification. Sur un réseau non sur, il faut les protéger (pare-feu,
réseau privé) ou ne pas exposer `--listen`.

### 2.5 La configuration

Voir [configuration.md](configuration.md), section 2.7 : la destination, le
jeton, le répertoire de spool et la taille des lots se déclarent dans
`forwarder.conf` ; les fichiers à surveiller dans `inputs.conf`, une stanza
`[monitor://…]` par entrée.

Chaque option a un équivalent en ligne de commande qui **surcharge** le
fichier : `--indexer`, `--token`, `--spool`, `--listen`, `--monitor`
(répétable), `--batch-size`, `--flush-ms`.

## 3. Le cluster

### 3.1 Les rôles

| | `master` | `peer` |
|---|---|---|
| Condition | `mode = master` **et** `peers` non vide | `mode = peer` **et** `master_uri` défini |
| Écrit dans les index | oui | non (index alimenté par réplication) |
| Réplique vers les pairs | oui | non |
| Interroge les pairs | oui, si `search_factor > 1` | non |

Les deux rôles déclarent le même secret partagé `pass4SymmKey` dans
`[clustering]` : les appels internes (réplication, inventaire, suppression,
recherche, rebalancement) l'envoient dans `Authorization: Urbex <secret>`.
Sans ce secret, un nœud doit présenter une session ou un jeton d'API portant
la capacité requise (en pratique un compte `admin`).

### 3.2 La réplication et le placement

La réplication a lieu **au roulement d'un bucket** : le bucket devient
immuable, il est archivé au format UPAK1, puis envoyé en
`POST /services/cluster/replicate/{index}/{bucket}` aux pairs désignés. Un
bucket chaud n'est jamais répliqué, et il n'existe pas de file de réplication
persistante : si l'envoi échoue, le bucket reste local et l'erreur est
journalisée.

Le placement est **automatique et déterministe** : pour chaque bucket, un
hachage FNV-1a 64 bits de `<identifiant du bucket>\0<URL du pair>` classe les
pairs ; les `replication_factor` premiers reçoivent la copie. Le classement
ne dépend pas de l'ordre de la liste `peers` et ne change pas d'un
redémarrage à l'autre. Si un pair désigné est arrêté, les pairs joignables
suivants complètent le nombre de copies (repli), puis le placement est
rétabli à son retour.

Le pair décompresse l'archive dans son propre répertoire d'index et l'intègre
comme un bucket **warm** ; un nouvel envoi du même identifiant remplace la
copie existante (opération idempotente).

### 3.3 Les facteurs RF et SF

- **`replication_factor`** : nombre de copies conservées **sur les pairs**,
  plafonné au nombre de pairs (le master conserve toujours sa copie locale).
  `0` désactive la réplication distante.
- **`search_factor`** : nombre de copies lues par une recherche. Si SF > 1,
  le master interroge en plus jusqu'à `SF - 1` pairs joignables via
  `POST /services/cluster/search` (un pair indisponible est sauté), fusionne
  les résultats, puis **déduplique** sur le couple `(_time, _raw)` : les
  copies d'un même événement sont identiques, un seul exemplaire est conservé.

### 3.4 Rolling upgrade d'un pair

Un pair peut être arrêté, mis à jour puis redémarré sans configuration
supplémentaire :

1. Arrêter le pair (ou plusieurs pairs si RF le permet). Le master continue
   d'ingérer : les nouveaux buckets destinés au pair absent partent en repli
   chez un autre pair joignable. Les buckets déjà détenus par le pair restent
   sur le master (source d'origine), donc aucune donnée n'est perdue, même
   avec RF = 1 ; avec RF ≥ 2, une copie subsiste sur un autre pair.
2. Remplacer le binaire et redémarrer le pair sur la même adresse.
3. Au démarrage, le pair appelle `POST /services/cluster/rebalance` sur
   `master_uri` avec `pass4SymmKey`. Le master renvoie les copies manquantes
   et supprime les copies de repli en trop. Le master déclenche aussi un
   rebalancement à son propre démarrage, ce qui rattrape un pair revenu
   pendant que le master était arrêté.

Si le master n'était pas joignable au redémarrage du pair, appeler le
rebalancement à la main une fois le master revenu :

```bash
curl -s -X POST -H "Authorization: Urbex $SECRET" \
  http://master:8089/services/cluster/rebalance | jq .
```

La réponse donne `buckets` (buckets immuables examinés), `copies` (copies
confirmées sur les pairs), `sent`, `deleted` et `unavailable` (pairs
injoignables pendant l'opération). Les recherches du master restent
complètes pendant toute l'opération puisque le master conserve ses buckets.

### 3.5 Le rebalancement

`POST /services/cluster/rebalance` (capacité `edit_server_config` ou secret
partagé) compare l'inventaire de chaque pair (`GET /services/cluster/buckets`)
au placement voulu :

- pour chaque bucket du master, les pairs désignés sans copie la reçoivent ;
- si un pair désigné est injoignable, un pair joignable le remplace pour
  conserver RF copies ;
- toute copie d'un pair joignable hors du jeu retenu (placement + repli
  nécessaire) est supprimée via
  `DELETE /services/cluster/replicate/{index}/{bucket}`.

Le rebalancement n'est pas une boucle de fond : il est déclenché au démarrage
du master, à la demande d'un pair qui redémarre, ou manuellement par l'API.

### 3.6 Limites à connaître

- Pas de manager dédié ni de consensus : le nœud `master` est l'indexeur
  d'origine et le coordinateur ; il n'y a pas d'élection.
- Les buckets chauds ne sont ni répliqués ni déplacés par le rebalancement ;
  seuls les buckets immuables (warm, cold, thawed) le sont.
- Les routes `/services/cluster/*` s'authentifient par **capacité** ou par le
  secret partagé `pass4SymmKey` : sans secret, les nœuds doivent se faire
  confiance et présenter une session ou un jeton d'API.

## 4. La supervision

Trois routes suffisent à superviser un indexeur.

```bash
# état général : durée de fonctionnement, index ouverts
curl -s -H "Authorization: Urbex $SESSION" \
  http://127.0.0.1:8089/services/server/status | jq .

# état des buckets : taille, bornes, nombre de documents
curl -s -H "Authorization: Urbex $SESSION" \
  http://127.0.0.1:8089/services/data/indexes/main/buckets | jq .

# journal d'audit : connexions, recherches, refus
curl -s -H "Authorization: Urbex $SESSION" \
  "http://127.0.0.1:8089/services/audit/events?count=50" | jq .
```

La réponse de `/services/data/indexes/main/buckets` ressemble à :

```json
{
  "entry": [
    {
      "id": "hot_v1_1",
      "state": "hot",
      "start": -9223372036854775808,
      "end": 9223372036854775807,
      "docs": 4
    }
  ]
}
```

L'état `state` vaut `hot`, `warm`, `cold` ou `thawed`. Un bucket chaud
n'a pas de bornes (`i64::MIN` / `i64::MAX`) : il est encore alimenté.

Le journal d'audit est un fichier **JSON Lines** (`<--data>/audit.log`), une
entrée par ligne, avec les champs `ts`, `user`, `action`, `target`,
`result`, `source` et `detail`. Les actions journalisées sont notamment
`login`, `logout`, `search`, `ingest`, `authorization` et `saved_search`.

Une fonction de rotation existe dans la bibliothèque (`rotate_if_needed()`,
seuil 10 Mo, le fichier courant devenant `audit.log.1`), mais le serveur ne
l'appelle pas : **le journal croît sans limite** tant qu'il n'est pas archivé
à la main. Surveillez sa taille, ou faites-le tourner par un script externe.

## 5. Le contrôle d'accès

### 5.1 La hiérarchie

| Rôle | Capacités | Usage typique |
|---|---|---|
| `admin` | `*` (tout) | Exploitation, configuration, cluster |
| `power` | recherche, index, jobs, comptes, rôles, infos serveur, écriture | Analyse et administration courante |
| `user` | recherche, index, jobs, infos serveur | Consultation simple |

Ces trois rôles sont **intégrés** : ils existent même si
`authorization.conf` est absent. Les droits d'un compte sont l'union des
capacités de ses rôles.

### 5.2 Déclarer un rôle

Dans `authorization.conf`, une stanza `[role_<nom>]` :

```
[role_auditeur]
search = enabled
list_indexes = enabled
list_jobs = enabled
list_server_info = enabled
```

Une capacité vaut `enabled` pour être accordée ; toute autre valeur la
refuse. Pour retirer une capacité héritée d'un rôle intégré, donnez-lui une
valeur qui n'est pas `enabled` (par exemple `disabled`).

### 5.3 Créer un compte

```bash
# 1. empreinte du mot de passe
urbex hash-password 'mot-de-passe-solide'
# pbkdf2-sha256$10000$ea5af273d8fef0366aa4ccaef7dd78d4$495df…

# 2. stanza du compte dans users.conf
cat >> etc/system/local/users.conf <<'CONF'
[auditeur]
password = pbkdf2-sha256$10000$ea5af273d8fef0366aa4ccaef7dd78d4$495df…
role = auditeur
email = audit@urbex.local
CONF

# 3. redémarrage, puis vérification
curl -s -H "Authorization: Urbex $SESSION" \
  http://127.0.0.1:8089/services/auth/users | jq .
```

La clé `role` peut aussi porter plusieurs rôles séparés par des virgules.
Un compte `disabled = true` ne peut plus se connecter.

## 6. Les alertes

### 6.1 Une recherche sauvegardée

Une recherche sauvegardée est une requête SPL nommée, activable et
planifiable. Elle est stockée dans `<--data>/saved-searches.json`.

```bash
curl -s -X POST http://127.0.0.1:8089/services/saved/searches \
  -H "Authorization: Urbex $SESSION" -H 'Content-Type: application/json' \
  -d '{"name": "erreurs_web",
       "search": "search index=main | stats count",
       "description": "Compte les erreurs",
       "cron": "*/5 * * * *",
       "enabled": true,
       "alert": {"name": "trop_erreurs",
                  "condition": "count > 10",
                  "severity": "warning",
                  "threshold": 3,
                  "actions": ["log", "email"]}}'
```

### 6.2 Le cron

L'expression cron a **cinq champs** :

```
minute  heure  jour  mois  jour-semaine
```

| Champ | Domaine | Exemples |
|---|---|---|
| Minute | 0-59 | `0`, `*/5`, `0,30` |
| Heure | 0-23 | `*`, `0-12`, `9` |
| Jour | 1-31 | `*`, `1,15` |
| Mois | 1-12 | `*`, `1-6` |
| Jour-semaine | 0-6 (0 = dimanche) | `*`, `1-5` |

Sont acceptés `*`, `a`, `a-b`, `*/n`, `a-b/n` et `a,n,m`. Les
champs sont combinés en ET, et l'évaluation se fait en **heure locale**. Une
recherche déjà exécutée pendant la minute courante n'est pas relancée. Une
expression invalide est refusée à la création (`400`) et ignorée à
l'exécution.

### 6.3 Le seuil et les actions

L'alerte se déclenche quand le nombre de résultats atteint `threshold`.
La gravité est `info`, `warning` (défaut) ou `critical`. Les actions
possibles sont `log`, `email`, `webhook` et `script`.

Les actions sont **exécutées** par le serveur, dans l'ordre où elles sont
déclarées. Chacune produit une ligne de compte rendu dans le journal ; une
action qui échoue n'interrompt pas les suivantes.

| Action | Effet |
|---|---|
| `log` | écrit l'alerte dans le journal |
| `email [destinataire]` | rend le message et l'écrit dans le journal — le SMTP n'est pas implémenté |
| `webhook <url>` | envoie la charge utile JSON sur l'URL (HTTP ou HTTPS) |
| `script <commande>` | lance la commande dans un shell, avec les droits du serveur |

Les motifs `{name}`, `{search}`, `{severity}`, `{count}` et `{message}` sont
remplacés dans la commande du script. Le webhook et le script ont un délai
d'attente (10 s et 60 s) : au-delà, l'action est abandonnée.

**Point de vigilance** : une action `script` execute une commande libre
avec les droits du serveur. Ne déclarez que des commandes de confiance.

### 6.4 Lire les alertes déclenchées

```bash
curl -s -H "Authorization: Urbex $SESSION" \
  http://127.0.0.1:8089/services/alerts | jq .
```

Le planificateur tourne toutes les 60 secondes ; les 100 dernières alertes
sont conservées en mémoire. Une alerte produite a la forme :

```json
{
  "name": "trop_erreurs",
  "search": "test_alerte",
  "severity": "critical",
  "count": 1,
  "message": "alerte « trop_erreurs » déclenchée sur la recherche « test_alerte » : 1 résultat(s), seuil 0 (gravité critical)",
  "ts": 1798362334373
}
```

La recherche sauvegardée conserve par ailleurs `last_run` et
`last_result_count`, visibles sur `GET /services/saved/searches/{name}`.

## 7. Le serveur MCP

### 7.1 Ce qu'il fait

`urbex-mcp` expose les index locaux à un client MCP (Model Context Protocol).
Il parle **JSON-RPC 2.0 sur stdio**, une requête par ligne ; stdout est
réservé au protocole et les diagnostics sortent sur stderr. Le serveur est
**strictement en lecture** : il n'écrit jamais dans les index.

Il ouvre les index au démarrage d'après la configuration (`--etc`), puis
sert les requêtes jusqu'à la fermeture de stdin.

### 7.2 Les outils exposés

| Outil | Paramètres | Résultat |
|---|---|---|
| `urbex_search` | `query` (obligatoire), `max_count` (défaut 100, max 10 000) | Lignes trouvées, au format JSON ; `max_count` borne les lignes rendues, pas les événements lus |
| `urbex_list_indexes` | — | Index ouverts, nombre de buckets et d'événements |
| `urbex_server_info` | — | Version, nombre d'index, instant de démarrage |
| `urbex_fields` | — | Champs disponibles par index (échantillon de 200 événements) |

`urbex_search` attend une requête SPL ; une suite de mots simples qui ne
commence pas par une commande suivie d'arguments est traitée comme une recherche
plein texte.

### 7.3 Le lancer

```bash
urbex-mcp --data ./data --etc ./etc --transport stdio
```

| Option | Défaut | Rôle |
|---|---|---|
| `--data <chemin>` | `./data` | Racine des index |
| `--etc <chemin>` | `./etc` | Configuration, lue comme `indexes.conf` |
| `--transport <nom>` | `stdio` | Seul `stdio` est implémenté ; les autres valeurs sont acceptées puis ignorées, avec un avertissement sur stderr |

### 7.4 Le brancher sur un client MCP

```json
{
  "mcpServers": {
    "urbex": {
      "command": "urbex-mcp",
      "args": ["--data", "/opt/urbex/data", "--etc", "/opt/urbex/etc", "--transport", "stdio"],
      "env": {}
    }
  }
}
```

Les erreurs de protocole suivent le standard JSON-RPC : `-32700` pour une
ligne JSON invalide, `-32601` pour une méthode inconnue, `-32602` pour un
outil inconnu ou des paramètres invalides. Une erreur d'exécution (requête
SPL invalide) est renvoyée dans le contenu, avec `isError: true`.

## 8. Bonnes pratiques

### 8.1 Exploitation courante

- **Changez les mots de passe de démonstration.** Les comptes `admin` et
  `analyste` de `etc/system/default/users.conf` ont des empreintes
  publiques ; régénérez-les et déclarez les comptes dans
  `etc/system/local/users.conf`.
- **Déclarez un jeton HEC** (`[hec] token`) avant d'ouvrir le port de
  collecte : sans jeton, `/services/collector/*` est accessible à quiconque
  atteint le réseau.
- **Restreignez l'écoute.** `listen = 8089` sur toutes les interfaces expose
  l'API ; préférez une adresse interne et un reverse-proxy en front.
- **Sauvegardez `--data`** : index, tables KV, recherches sauvegardées et
  journal d'audit. Le KV store et les recherches sauvegardées sont des
  fichiers ordinaires, faciles à sauvegarder à chaud.
- **Surveillez la taille du spool** du forwarder : un spool qui grossit
  signale un indexeur injoignable.
- **Roulez les buckets** régulièrement : `urbex roll --index <nom>` pour
  forcer la bascule, ou laissez `maxBucketSize` faire son travail.
- **Restituez les données avant leur suppression** : au-delà de
  `maxTotalAge`, le bucket cold est **supprimé**, sans archive.

### 8.2 Diagnostic

- `urbex config` affiche la configuration effective : c'est le premier
  réflexe quand une règle d'extraction ou une rétention ne semble pas
  s'appliquer.
- `RUST_LOG=debug` (ou `RUST_LOG=urbex_core=debug,info`) expose les règles
  appliquées et les erreurs d'indexation.
- `/services/audit/events` retrace les connexions, les recherches et les
  refus : c'est la source de vérité en cas d'incident d'accès.
- `/services/data/indexes/{nom}/fields` liste les champs réellement observés :
  si un champ manque, l'extraction n'a pas fonctionné — et comme
  l'extraction est faite **à l'indexation**, il faut réindexer.

### 8.3 Capacité

- **N'augmentez pas `maxBucketSize` sans surveiller la mémoire** : la
  mémoire d'indexation d'un bucket vaut 50 Mo par writer, plus la mémoire du
  processus de recherche.
- **Une recherche lit au plus 500 000 événements** ; au-delà, le job porte un
  avertissement. Restreignez les recherches avec `earliest_time` et
  `latest_time`.
- **Le temps de réponse croît avec le nombre de buckets** : une recherche
  interroge chaque répertoire de l'index. Un index.old et non roulé est
  costly : roulez plus souvent.
- **`tstats` recalcule tout** : sur un gros volume, il est plus coûteux
  qu'une recherche filtrée. Utilisez-le sur des data models déjà
  restreints.