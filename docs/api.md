# Référence de l'API REST

L'API d'Urbex expose le préfixe `/services`, avec des formes de réponse
proches de celles de Splunk, pour qu'un client existant pilote Urbex sans
adaptation. Toutes les routes sont relatives à la racine du serveur HTTP.

## 1. Authentification

### 1.1 Se connecter

`POST /services/auth/login`, corps `application/x-www-form-urlencoded` :

```bash
curl -s -X POST http://127.0.0.1:8089/services/auth/login \
  -d 'username=admin&password=admin'
```

Réponse `200` :

```json
{
  "sessionKey": "00000000000000000000000000000002000001a2b6b857bc",
  "username": "admin",
  "capabilities": ["*"]
}
```

La clé de session est un compteur de 32 chiffres hexadécimaux suivi de
l'horodatage en millisecondes sur 16 chiffres.

**Aucun compte déclaré = aucune connexion possible.** Si `users.conf` ne
contient aucune stanza de compte, `POST /services/auth/login` répond
`401 {"messages": ["aucun compte declare"]}` : le serveur refuse de s'ouvrir à
tout le monde.

### 1.2 Utiliser la session

L'en-tête `Authorization` porte la clé de session. Le préfixe natif est
`Urbex` ; le préfixe historique `Splunk` reste accepté, ainsi qu'une clé
sans préfixe :

```bash
curl -s -H "Authorization: Urbex $SESSION" http://127.0.0.1:8089/services/data/indexes
```

### 1.3 Se déconnecter

`POST /services/auth/logout` invalide la session :

```bash
curl -s -X POST -H "Authorization: Urbex $SESSION" http://127.0.0.1:8089/services/auth/logout
# {"messages":[],"success":true}
```

Après l'invalidation, la clé renvoie `401` sur les routes protégées. Les
sessions sont conservées **en mémoire** : elles disparaissent au redémarrage
du serveur.

Une session a une durée de vie : `server.conf`, `[auth] sessionTimeout`,
exprimée en minutes (60 par défaut). Passé ce délai, la clé est refusée
(`401`) et la session supprimée. La réponse de connexion indique la date
d'expiration :

```json
{
  "sessionKey": "1f3c…",
  "username": "admin",
  "capabilities": ["*"],
  "expiresAt": 1798366342000
}
```

### 1.4 Les jetons d'API

Une session expire ; un script, lui, a besoin d'un accès durable. Un **jeton
d'API** porte les mêmes droits que la session qui l'a créé :

```bash
curl -s -X POST http://127.0.0.1:8089/services/auth/tokens \
  -H "Authorization: Urbex $SESSION" -H 'Content-Type: application/json' \
  -d '{"expires_in_hours": 24}'
```

La réponse est `201` :

```json
{ "token": "9a7f…", "username": "admin", "expiresAt": 1798366342000 }
```

- `expires_in_hours` est facultatif : sans lui, le jeton ne expire pas.
- Le jeton s'utilise dans l'en-tête `Authorization` comme une session :
  `Authorization: Urbex <jeton>`.
- `GET /services/auth/tokens` liste les jetons du compte : **seuls les huit
  premiers caractères** sont renvoyés, la valeur complète n'est jamais
  réémise.
- `DELETE /services/auth/tokens/{jeton}` révoque un jeton ; il devient
  immédiatement inutilisable.

Les jetons sont conservés **en mémoire** : ils disparaissent au redémarrage
du serveur, comme les sessions.

L'authentification HTTP « Basic » (`curl -u nom:mot-de-passe`) est aussi
acceptée, comme chez Splunk.

## 2. Les capacités

Chaque route protégée exige une capacité. Une capacité absente donne
`403` ; le corps nomme la capacité manquante :

```json
{
  "messages": ["capacite requise : list_users"],
  "capability": "list_users"
}
```

Les capacités connues du système :

| Capacité | Effet |
|---|---|
| `search` | Exécuter des recherches SPL, lire leurs résultats |
| `list_indexes` | Lister les index, leurs buckets et leurs champs |
| `list_jobs` | Consulter les jobs de recherche et les recherches sauvegardées |
| `list_users` | Lister les comptes |
| `list_roles` | Lister les rôles et leurs capacités |
| `list_audit` | Lire le journal d'audit et les alertes déclenchées |
| `list_server_info` | Consulter l'état du serveur, les data models, les pairs |
| `can_write` | Capacité prévue pour soumettre des événements |
| `edit_user` | Capacité prévue pour créer ou modifier un compte |
| `edit_role` | Capacité prévue pour créer ou modifier un rôle |
| `edit_index_config` | Capacité prévue pour modifier la configuration des index |
| `edit_server_config` | Modifier la configuration : recherches sauvegardées, réplication de cluster |

La capacité `*` accorde tous les droits. Les capacités `can_write`,
`edit_user`, `edit_role` et `edit_index_config` sont déclarées et
reconnues, mais **aucune route REST ne les exige aujourd'hui** : elles
préparent l'extension de l'API.

Les droits effectifs d'un compte sont l'union des capacités de ses rôles. Voir
[operations.md](operations.md) pour la déclaration des rôles et des comptes.

## 3. Le tableau des endpoints

| Méthode | Chemin | Capacité | Description |
|---|---|---|---|
| POST | `/services/auth/login` | — | Authentification ; renvoie la `sessionKey` |
| POST | `/services/auth/logout` | — | Invalidation de la session |
| GET | `/services/auth/users` | `list_users` | Comptes déclarés, leurs rôles et leurs capacités |
| GET | `/services/auth/roles` | `list_roles` | Rôles et capacités accordées |
| POST | `/services/auth/tokens` | `search` | Émet un jeton d'API de longue durée |
| GET | `/services/auth/tokens` | `search` | Jetons d'API du compte (valeurs masquées) |
| DELETE | `/services/auth/tokens/{jeton}` | `search` | Révoque un jeton d'API |
| GET | `/services/audit/events` | `list_audit` | Entrées récentes du journal d'audit |
| GET | `/services/datamodels` | `list_server_info` | Data models déclarés |
| GET | `/services/datamodels/{name}` | `list_server_info` | Détail d'un data model |
| GET | `/services/kvstore/tables` | `list_indexes` | Tables de correspondance et nombre de lignes |
| GET | `/services/kvstore/tables/{name}` | `list_indexes` | Colonnes et lignes d'une table |
| POST | `/services/kvstore/tables/{name}` | `can_write` | Ajoute des lignes à une table de correspondance |
| DELETE | `/services/kvstore/tables/{name}` | `can_write` | Supprime une table de correspondance |
| GET | `/services/saved/searches` | `list_jobs` | Recherches sauvegardées |
| POST | `/services/saved/searches` | `edit_server_config` | Crée ou remplace une recherche sauvegardée |
| GET | `/services/saved/searches/{name}` | `list_jobs` | Détail d'une recherche sauvegardée |
| DELETE | `/services/saved/searches/{name}` | `edit_server_config` | Supprime une recherche sauvegardée |
| GET | `/services/alerts` | `list_audit` | Alertes déclenchées au dernier tour du planificateur |
| GET | `/services/server/info` | — | Version, nom et identifiant du serveur |
| GET | `/services/server/status` | `list_server_info` | Durée de fonctionnement et index ouverts |
| GET | `/services/server/metrics` | `list_server_info` | Métriques : index, buckets, documents, sessions, jobs |
| GET | `/metrics` | `list_server_info` | Métriques au format Prometheus (exposant texte) |
| GET | `/services/tags` | `list_indexes` | Tags déclarés dans `tags.conf` |
| GET | `/services/data/indexes` | `list_indexes` | Index, nombre de buckets et état de chaque bucket |
| POST | `/services/data/indexes` | `edit_index_config` | Crée un index vide |
| DELETE | `/services/data/indexes/{name}` | `edit_index_config` | Supprime un index et tous ses buckets |
| GET | `/services/data/indexes/{name}/fields` | `list_indexes` | Champs observés (métadonnées + champs extraits) |
| GET | `/services/data/indexes/{name}/buckets` | `list_indexes` | Buckets d'un index : état, bornes, nombre de documents |
| GET | `/services/search/jobs` | `list_jobs` | Jobs de recherche, les plus récents d'abord |
| POST | `/services/search/jobs` | `search` | Soumet une recherche ; renvoie un `sid` |
| GET | `/services/search/jobs/{sid}` | `list_jobs` | État d'un job (`RUNNING`, `FINISHED`, `FAILED`) |
| POST | `/services/search/jobs/{sid}/control` | `list_jobs` | Annule (`cancel`) ou supprime (`delete`) un job |
| GET | `/services/search/jobs/{sid}/results` | `search` | Résultats, en JSON ou en CSV |
| GET | `/services/search/jobs/{sid}/events` | `search` | Événements paginés (`_time`, `_raw`, `host`) |
| GET | `/services/search/jobs/export` | `search` | Export direct des résultats, sans job |
| POST | `/services/search/jobs/export` | `search` | Export direct des résultats, corps JSON |
| POST | `/services/collector/event` | jeton HEC | Collecte HEC, un événement JSON |
| POST | `/services/collector/batch` | jeton HEC | Collecte HEC, un lot d'événements JSON |
| POST | `/services/collector/raw` | jeton HEC | Collecte HEC, du texte brut (une ligne = un événement) |
| GET | `/services/collector/health` | — | Sonde de santé de la collecte |
| POST | `/services/collector/ack` | — | Accusé de réception d'un lot |
| POST | `/services/cluster/replicate/{index}/{bucket}` | `edit_server_config` | Réception d'un bucket répliqué (archive UPAK1) |
| DELETE | `/services/cluster/replicate/{index}/{bucket}` | `edit_server_config` | Suppression d'une copie de bucket (rebalancement) |
| POST | `/services/cluster/search` | `search` | Recherche exécutée par un pair pour le master |
| GET | `/services/cluster/peers` | `list_server_info` | Mode, site, facteurs RF/SF et liste des pairs |
| GET | `/services/cluster/buckets` | `list_server_info` | Inventaire des buckets immuables du nœud |
| POST | `/services/cluster/rebalance` | `edit_server_config` | Rebalancement de la répartition des buckets sur les pairs |

## 4. Les routes de recherche

### 4.1 Soumettre une recherche

`POST /services/search/jobs`, corps JSON :

```json
{
  "search": "search index=main | stats count by status",
  "earliest": "1466784665000",
  "latest": "2016-06-24T16:11:07Z",
  "max_count": 10000
}
```

Seul `search` est obligatoire. `earliest` et `latest` acceptent les formats
absolus (epoch en secondes ou en millisecondes, RFC 3339, ISO 8601,
horodatage Apache) **et** les temps relatifs de Splunk : `now`, `-24h`,
`+30m`, `now-1h@h`, `@d`, `@d+1h`. Une valeur illisible est ignorée et la
recherche n'est pas bornée. `max_count` vaut 10 000 par défaut et plafonne
le nombre d'événements renvoyés.

Réponse `201` :

```json
{ "sid": "0000000000000001" }
```

La recherche s'exécute en tâche de fond : l'état se consulte ensuite sur
`/services/search/jobs/{sid}` (`RUNNING`, puis `FINISHED` ou `FAILED`).
En cas d'erreur SPL, le job passe à `FAILED` et le champ `error` contient le
message du parseur.

### 4.2 Lire les résultats

`GET /services/search/jobs/{sid}/results?offset=0&count=30&output_mode=json`.

- `offset` (0) et `count` (30) pilotent la pagination.
- `output_mode=csv` renvoie du texte `text/csv` : une ligne d'en-tête puis une
  ligne par résultat. Les colonnes sont l'union des champs portés par les
  résultats, après les métadonnées (`_time`, `host`, `sourcetype`,
  `source`, `index`, `_raw`) ; les valeurs contenant une virgule sont
  encadrées par des guillemets. C'est le même format que celui du CLI
  (`urbex query --output csv`).
- `output_mode=xml` renvoie du texte `text/xml` : un élément `<event>` par
  résultat, avec un élément par champ.
- `output_mode=json` (défaut) renvoie `{"results": [ … ]}`. Chaque objet
  contient `_time`, `host`, `source`, `sourcetype`, `index`, `_raw`
  et les champs extraits.

Les valeurs numériques sont rendues en flottants : un compteur de `stats`
apparaît `2.0`, et non `2`.

`GET /services/search/jobs/{sid}/events?offset=0&count=30` renvoie la forme
allégée `{"results": [{"_time":…, "_raw":…, "host":…}]}`.

### 4.3 Exporter sans job

`GET /services/search/jobs/export?search=<requête>` — ou la même route en
`POST` avec le corps JSON `{"search": …, "output_mode": …}` — exécute la
recherche et renvoie les résultats **directement**, sans créer de job.

```bash
curl -s -G -H "Authorization: Urbex $SESSION" \
  --data-urlencode 'search=search index=main | stats count by host' \
  http://127.0.0.1:8089/services/search/jobs/export
```

→ le même CSV que `/services/search/jobs/{sid}/results?output_mode=csv` :
l'export rend du **CSV par défaut**, `output_mode=xml` et
`output_mode=json` restant disponibles.

Les paramètres `earliest`, `latest` et `max_count` sont acceptés comme
sur la soumission d'un job. Une recherche absente ou invalide répond
`400 {"messages": [ … ]}` ; sans session, la réponse est `401`.

**Divergence assumée :** Splunk fait couler la réponse au fur et à mesure
que la recherche avance. Urbex termine la recherche avant d'envoyer quoi
que ce soit : le contenu arrive en un bloc, jamais par morceaux.

### 4.4 Contrôler un job

`POST /services/search/jobs/{sid}/control`, corps JSON :

```json
{ "action": "cancel" }
```

| Action | Effet |
|---|---|
| `cancel` (ou `stop`, `terminate`) | Interrompt la recherche en cours ; le job passe à l'état `CANCELLED` |
| `delete` | Interrompt puis supprime le job |

Une action inconnue est refusée en `400`. Le job doit exister et être encore
en cours pour être annulé ; sinon la réponse est `404`.

### 4.5 Les métriques Prometheus

`GET /metrics` renvoie les compteurs du serveur au format Prometheus :

```
# HELP urbex_uptime_seconds Temps de fonctionnement du serveur.
# TYPE urbex_uptime_seconds gauge
urbex_uptime_seconds 128.374
urbex_sessions 2
urbex_jobs 0
urbex_index_buckets{index="main"} 3
urbex_index_documents{index="main"} 4
```

La route exige la capacité `list_server_info`, comme
`/services/server/metrics`.

### 4.6 Exemple complet

```bash
# 1. connexion
SESSION=$(curl -s -X POST http://127.0.0.1:8089/services/auth/login \
  -d 'username=admin&password=admin' | jq -r .sessionKey)

# 2. soumission
SID=$(curl -s -X POST http://127.0.0.1:8089/services/search/jobs \
  -H "Authorization: Urbex $SESSION" -H 'Content-Type: application/json' \
  -d '{"search":"search index=main | stats count by status"}' | jq -r .sid)

# 3. état
curl -s -H "Authorization: Urbex $SESSION" \
  http://127.0.0.1:8089/services/search/jobs/$SID | jq .

# 4. résultats
curl -s -H "Authorization: Urbex $SESSION" \
  "http://127.0.0.1:8089/services/search/jobs/$SID/results?count=10" | jq .

# 5. export CSV
curl -s -H "Authorization: Urbex $SESSION" \
  "http://127.0.0.1:8089/services/search/jobs/$SID/results?output_mode=csv"
```

## 5. La collecte HEC

Cinq routes constituent la collecte. Elles **ne dépendent pas d'une session** :
elles sont ouvertes, sauf si un jeton est configuré.

| Route | Corps | Réponse |
|---|---|---|
| `POST /services/collector/event` | un objet JSON, ou plusieurs à la suite | `{"text":"Success","code":0}` |
| `POST /services/collector/batch` | un tableau JSON d'objets | `{"text":"Success","code":0,"accepted":N}` |
| `POST /services/collector/raw` | texte brut, une ligne par événement | `{"text":"Success","code":0}` |
| `GET /services/collector/health` | — | `{"text":"Success","code":0}` |
| `POST /services/collector/ack` | `{"acks":[…]}` | `{"acks":{"status":"done","count":N}}` |

Si le pipeline d'ingestion est indisponible, la collecte répond
`503 {"text":"pipeline unavailable","code":1}`. Un lot partiellement accepté
(`batch`) reçoit le même `503`, avec le champ `accepted` : le forwarder
garde alors le lot dans son spool et le rejoue, au lieu de l'acquitter et de
perdre les événements refusés.

Pour un événement HEC, `time` fixe l'horodatage de l'événement (il prime sur
celui extrait du texte) et n'est pas conservé comme champ extrait.

### 5.1 Le format d'un événement

```json
{
  "time": 1466784663,
  "host": "web01",
  "source": "access.log",
  "sourcetype": "access_combined",
  "index": "main",
  "event": "127.0.0.1 - - [24/Jun/2016:18:11:03 +0200] \"GET /index.html HTTP/1.1\" 200 1234",
  "fields": { "client_ip": "127.0.0.1", "status": 200 }
}
```

`event` peut être un texte ou un objet JSON ; les champs d'un objet sont
extraits à l'ingestion.

Tous les membres sont facultatifs. `time` est en **secondes** chez Splunk : une
valeur supérieure à 10^12 est prise pour des millisecondes. Le champ `index`
vaut `main` par défaut.

Les champs fournis dans `fields` sont indexés **tels quels** : ils ne
passent pas par les règles d'extraction de `props.conf`, et ils priment sur
elles (`ingest.rs`).

### 5.2 Le jeton HEC

Si `server.conf` déclare un jeton, la collecte l'exige :

```
[hec]
token = jeton-secret
```

Le jeton est transmis dans l'en-tête `Authorization`, comme une clé de
session :

```bash
curl -s -X POST http://127.0.0.1:8089/services/collector/event \
  -H 'Authorization: Urbex jeton-secret' -H 'Content-Type: application/json' \
  -d '{"index":"main","event":"ligne de test"}'
```

Un jeton absent ou faux donne `401 {"text":"invalid token","code":1}`.
**Sans jeton configuré, la collecte est ouverte** : sur un réseau non sur,
il faut protéger ces routes (pare-feu) ou définir un jeton.

### 5.3 Exemples

```bash
# un événement
curl -s -X POST http://127.0.0.1:8089/services/collector/event \
  -H 'Content-Type: application/json' \
  -d '{"index":"main","host":"web01","sourcetype":"app","event":"hello world"}'

# un lot (c'est le format utilisé par le forwarder)
curl -s -X POST http://127.0.0.1:8089/services/collector/batch \
  -H 'Content-Type: application/json' \
  -d '[{"index":"main","event":"ligne A"},{"index":"main","event":"ligne B"}]'

# du texte brut
curl -s -X POST http://127.0.0.1:8089/services/collector/raw \
  --data-binary $'premiere ligne\nseconde ligne'

# santé de la collecte
curl -s http://127.0.0.1:8089/services/collector/health
```

## 6. Les routes de cluster

Ces routes sont un **usage réseau interne** entre nœuds du cluster.

| Route | Rôle | Sens |
|---|---|---|
| `POST /services/cluster/replicate/{index}/{bucket}` | Réception d'un bucket répliqué. Le corps est l'archive binaire UPAK1 ; la route décompresse le bucket et l'intègre à l'index. Un nouvel envoi du même identifiant remplace la copie. | pair |
| `DELETE /services/cluster/replicate/{index}/{bucket}` | Suppression d'une copie de bucket sur un pair (rebalancement). Réponse `{"text":"Success","code":0,"bucket":…,"deleted":true}`. Refuse un bucket chaud. | pair |
| `POST /services/cluster/search` | Recherche exécutée par le master sur un pair. Corps `{"search":…,"max_count":…,"earliest":…,"latest":…}`, réponse `{"results":[…]}`. | pair |
| `GET /services/cluster/peers` | État du cluster : mode, site, `replication_factor`, `search_factor`, liste des pairs. | tous |
| `GET /services/cluster/buckets` | Inventaire des buckets immuables : `{"buckets":[{"index":…,"bucket":…}]}`. | pair |
| `POST /services/cluster/rebalance` | Rebalancement du master : compare l'inventaire des pairs au placement RF, envoie les copies manquantes, complète avec un repli si un pair est injoignable et supprime les copies en trop. Réponse `{"buckets":…,"copies":…,"sent":…,"deleted":…,"unavailable":[…]} | master |

`/services/cluster/replicate/` (POST et DELETE) et
`/services/cluster/rebalance` exigent `edit_server_config` ;
`/services/cluster/search` exige `search` ; `/services/cluster/peers` et
`/services/cluster/buckets` exigent `list_server_info`.

Toutes ces routes acceptent aussi le **secret partagé du cluster** :
`Authorization: Urbex <pass4SymmKey>` avec la même valeur que
`[clustering] pass4SymmKey` sur le couple master/pairs. C'est ce secret
qu'utilisent les appels internes (réplication, recherche, inventaire,
rebalancement, et la demande de rebalancement d'un pair à son démarrage).
Sans secret configuré, un nœud doit présenter une session ou un jeton d'API
portant la capacité requise (en pratique un compte `admin`) : les nœuds
doivent alors se faire confiance, contrainte réseau à traiter en conséquence.

## 7. Les réponses d'erreur

| Code | Corps | Quand |
|---|---|---|
| 401 | `{"messages":["unauthorized"]}` | Session absente, invalide ou expirée |
| 401 | `{"messages":["aucun compte declare"]}` | `users.conf` ne déclare aucun compte |
| 401 | `{"messages":["identifiant ou mot de passe invalide"]}` | Échec d'authentification |
| 403 | `{"messages":["capacite requise : X"],"capability":"X"}` | Capacité manquante |
| 404 | `{"messages":["job not found"]}` | `sid` inconnu |
| 404 | `{"messages":["data model « X » inconnu"]}` | Data model inconnu |
| 404 | `{"messages":["table « X » inconnue"]}` | Table KV inconnue |
| 404 | `{"messages":["recherche « X » inconnue"]}` | Recherche sauvegardée inconnue |
| 400 | `{"messages":["cron invalide : …"]}` | Expression cron mal formée |
| 400 | `{"messages":["nom et recherche obligatoires"]}` | Recherche sauvegardée incomplète |
| 500 | `{"messages":["…"]}` | Erreur interne (journal d'audit illisible, écriture impossible) |

Les routes de collecte utilisent un format distinct, calqué sur HEC :
`{"text":"invalid token","code":1}`.

## 8. Les recherches sauvegardées et les alertes

Créer une recherche sauvegardée :

```bash
curl -s -X POST http://127.0.0.1:8089/services/saved/searches \
  -H "Authorization: Urbex $SESSION" -H 'Content-Type: application/json' \
  -d '{
        "name": "erreurs_web",
        "search": "search index=main | stats count",
        "description": "Compte les erreurs",
        "cron": "*/5 * * * *",
        "enabled": true,
        "alert": {
          "name": "trop_erreurs",
          "condition": "count > 10",
          "severity": "warning",
          "threshold": 3,
          "actions": ["log", "email"]
        }
      }'
```

- `cron` : expression à **5 champs** (minute, heure, jour, mois,
  jour-semaine). Une expression mal formée est refusée en `400`.
- `severity` : `info`, `warning` (défaut) ou `critical`.
- `threshold` : nombre de résultats à partir duquel l'alerte se déclenche.
- `actions` : `log`, `email`, `webhook`, `script`. Une action peut
  porter un paramètre : `webhook http://cible/hook`,
  `script /chemin/script.sh`, `email admin@example.org`. Une action
  inconnue est ignorée.

Les actions sont **exécutées** par le serveur quand l'alerte se déclenche.
`log` écrit l'alerte dans le journal, `script` lance la commande (dans un
shell — `sh -c` hors Windows, `cmd /C` sur Windows — avec les droits du
serveur), `webhook` envoie la charge utile JSON
sur l'URL (HTTP ou HTTPS ; le certificat est vérifié avec les racines webpki
embarquées) et `email` se limite au journal, le SMTP n'étant pas implémenté.

La réponse est `201 {"messages":[],"success":true}`. La liste se lit sur
`GET /services/saved/searches`, le détail sur
`GET /services/saved/searches/{name}`, la suppression par
`DELETE /services/saved/searches/{name}`.

Les alertes effectivement déclenchées par le planificateur sont listées par
`GET /services/alerts` (les 100 dernières sont conservées en mémoire).

## 9. La gestion des index et des tables de correspondance

### 9.1 Les index

Créer un index :

```bash
curl -s -X POST http://127.0.0.1:8089/services/data/indexes \
  -H "Authorization: Urbex $SESSION" -H 'Content-Type: application/json' \
  -d '{"name": "web_prod"}'
```

Le nom doit être composé de lettres, de chiffres, de `-` et de `_`, sans
commencer par `-` ou `_`. Les noms réservés (`main`, `history`, `journal`,
`_internal`, `_cluster`, `_telemetry`) sont refusés en `400`.

Supprimer un index et tous ses buckets :

```bash
curl -s -X DELETE -H "Authorization: Urbex $SESSION" \
  http://127.0.0.1:8089/services/data/indexes/web_prod
```

La suppression est **définitive** : le répertoire des buckets et celui de
cold sont effacés. Elle est journalisée dans l'audit.

### 9.2 Les tables de correspondance

Ajouter des lignes à une table, ou la créer :

```bash
curl -s -X POST http://127.0.0.1:8089/services/kvstore/tables/vendeurs \
  -H "Authorization: Urbex $SESSION" -H 'Content-Type: application/json' \
  -d '{"columns": ["code", "nom"], "rows": [["1", "Alice"], ["2", "Bob"]]}'
```

- `columns` est obligatoire pour une table qui n'existe pas encore ; sinon
  les colonnes de la table existante sont conservées.
- Une ligne dont le nombre de valeurs ne correspond pas aux colonnes est
  refusée en `400`, et rien n'est écrit.

La table est immédiatement utilisable par `lookup` et `inputlookup`. Elle se
supprime par `DELETE /services/kvstore/tables/{name}`.

### 9.3 Les tags et les métriques

`GET /services/tags` liste les tags déclarés dans `tags.conf`, avec le type
(`eventtype` ou `sourcetype`) et les champs qui les déclenchent.

`GET /services/server/metrics` renvoie l'état chiffré du serveur : durée de
fonctionnement, nombre de sessions ouvertes, nombre de jobs, et pour chaque
index le nombre de buckets et de documents.

```json
{
  "entry": [{
    "uptime_ms": 128374,
    "sessions": 2,
    "jobs": 0,
    "buckets": 3,
    "documents": 4,
    "indexes": [{ "name": "main", "buckets": 3, "documents": 4 }]
  }]
}
```

## 10. Les clients web de Splunk

Un front écrit pour l'API de Splunk peut viser Urbex. Ces routes rendent les
formes de Splunk (`output_mode=json`) et s'ajoutent aux précédentes, qui ne
changent pas. Elles reçoivent des formulaires
(`application/x-www-form-urlencoded`).

Les recherches y sont exécutées par le moteur compatible, voir
[spl-splunk.md](spl-splunk.md).

| Route | Rôle |
|---|---|
| `GET /services/authentication/current-context` | compte connecté |
| `POST /services/search/v2/jobs` | soumettre (`search`, `earliest_time`, `latest_time`) → `{"sid":…}` |
| `GET`, `DELETE /services/search/v2/jobs/{sid}` | état, suppression |
| `GET …/{sid}/events`, `…/results`, `…/summary` | événements, résultats, résumé des champs |
| `GET`, `POST`, `DELETE /servicesNS/{compte}/{app}/data/ui/views` | tableaux de bord (XML conservé tel quel) |
| `GET`, `POST`, `DELETE /servicesNS/{compte}/{app}/saved/searches` | recherches planifiées |
| `GET /servicesNS/{compte}/{app}/alerts/fired_alerts/{nom}` | déclenchements (404 tant qu'il n'y en a pas) |
| `POST /servicesNS/{compte}/{app}/configs/conf-fields` | accepté sans effet |

Différences avec les routes `/services/search/jobs` :

- les valeurs sont des textes et `_time` est au format ISO 8601 ;
- un `timechart … by champ` final est rendu en colonnes, une par série ;
- `stats avg(x)` nomme la colonne `avg(x)` ;
- une recherche lit jusqu'à 500 000 événements, et son job expire après dix
  minutes.

Les tableaux de bord et les recherches planifiées sont propres à chaque
compte et conservés dans `splunk-compat.json`, dans le répertoire de données.
Le planificateur de ces recherches est distinct de celui de la section 8 :
il applique la période `dispatch.earliest_time` / `dispatch.latest_time`, et
la comparaison est celle de `alert_comparator` (par défaut « strictement plus
que » `alert_threshold`). Il n'exécute pas d'action (courriel, script) : les
déclenchements sont consignés et conservés sept jours.
