# Référence de l'API REST

L'API reprend les routes, paramètres, codes et formes de Splunk. Elle écoute sur
`mgmtHostPort` (8089) ; la collecte HTTP a son propre port (8088).

## 1. Conventions

- Les paramètres d'un `POST` sont un formulaire, pas du JSON.
- La réponse est en **Atom (XML)** par défaut ; `output_mode=json` donne le JSON.
- `/servicesNS/<compte>/<app>/…` désigne un espace, `-` valant « tous ».
  `/services/…` prend l'espace du compte connecté.
- `count` (30 par défaut, 0 pour tout), `offset` et `search` (`name=erreur*`)
  s'appliquent aux listes.
- Une erreur s'écrit `{"messages":[{"type":"ERROR","text":"…"}]}`.

| Code | Quand |
|---|---|
| 400 | paramètre ou recherche invalide |
| 401 | pas de session, ou session expirée |
| 403 | capacité manquante, nommée dans le message |
| 404 | objet inconnu |
| 409 | l'objet existe déjà |

## 2. Authentification

```bash
CA=$SPLUNK_HOME/etc/auth/cacert.pem
CLE=$(curl -s --cacert $CA https://127.0.0.1:8089/services/auth/login \
  -d username=admin -d password=... -d output_mode=json | jq -r .sessionKey)
curl -s --cacert $CA -H "Authorization: Splunk $CLE" \
  'https://127.0.0.1:8089/services/data/indexes?output_mode=json'
```

L'authentification `Basic` est aussi acceptée. Une session vit
`sessionTimeout` après son dernier usage et disparaît au redémarrage.
`DELETE /services/authentication/httpauth-tokens/<clé>` la ferme. Les jetons JWT de
Splunk (`authorization/tokens`) n'existent pas.

## 3. Routes

| Méthode | Route sous `/services` | Capacité |
|---|---|---|
| POST | `auth/login` | — |
| GET | `authentication/current-context` | — |
| GET, POST, DELETE | `authentication/users[/{nom}]` | `edit_user` pour écrire ou voir les autres |
| GET, POST, DELETE | `authorization/roles[/{nom}]` | `edit_roles` pour écrire |
| GET | `authorization/capabilities` | — |
| GET, POST | `admin/LDAP-groups[/{stratégie},{groupe}]` | `change_authentication` ; `roles` attribue un groupe d'annuaire |
| GET, POST, DELETE | `admin/SAML-groups[/{groupe}]` | `change_authentication` ; `roles` |
| POST | `admin/SAML-idp-metadata` | `change_authentication` ; lit `idpMetadataPayload` et range son certificat |
| GET | `admin/SAML-sp-metadata` | `change_authentication` |
| GET, POST | `auth/saml` | — ; propre à urbex : état, puis début d'une connexion SAML |
| POST | `auth/saml/session` | — ; propre à urbex : `code` et `state` contre une `sessionKey` |
| GET, POST | `auth/portable` | — ; propre à urbex : état, puis le `ticket` d'`urbex portable` contre une `sessionKey` |
| POST | `receivers/simple` | `edit_tcp` ; le corps est un fichier, 512 Mo au plus ; `index`, `source`, `sourcetype`, `host` |
| GET | `server/info` | — |
| GET | `server/status/partitions-space` | `list_introspection` |
| GET, POST, DELETE | `data/inputs/monitor[/{chemin}]` | `list_inputs` ; `edit_monitor` pour écrire |
| GET, POST, DELETE | `data/inputs/tcp/raw[/{port}]` | `list_inputs` ; `edit_tcp` |
| GET, POST, DELETE | `data/inputs/tcp/cooked[/{port}]` | `list_inputs` ; `edit_splunktcp` ; ports des forwarders |
| GET, POST, DELETE | `data/inputs/udp[/{port}]` | `list_inputs` ; `edit_udp` |
| GET, POST, DELETE | `data/inputs/script[/{chemin}]` | `list_inputs` ; `edit_scripted` |
| GET, POST, DELETE | `data/inputs/http[/{jeton}]` | `list_token_http` ; `edit_token_http` |
| GET, POST | `data/inputs/http/http` | les mêmes ; réglages de la collecte |
| POST | `data/inputs/…/{nom}/enable`, `…/disable` | celle qui écrit |
| GET, POST, DELETE | `data/indexes[/{nom}]` | `indexes_edit` pour écrire |
| POST | `data/indexes/{nom}/roll-hot-buckets` | `indexes_edit` |
| GET, POST, DELETE | `apps/local[/{nom}]` | `install_apps` pour écrire |
| POST | `apps/local/{nom}/enable`, `/disable` | `install_apps` |
| POST | `apps/upload` | `install_apps` ; propre à urbex |
| GET, DELETE | `deployment/server/clients[/{guid}]` | `list_deployment_server` ; `edit_deployment_server` pour oublier une machine |
| GET, POST, DELETE | `deployment/server/serverclasses[/{classe}]` | les mêmes ; un motif donné remplace les deux listes |
| GET, POST | `deployment/server/applications[/{app}]` | les mêmes ; `serverclass` range l'application, `unmap=1` l'en retire |
| GET, POST | `deployment/server/config[/_reload]` | les mêmes |
| POST | `deployment/server/upload` | `edit_deployment_server` ; propre à urbex : dépose une archive |
| POST | `broker/…`, `streams/deployment` | — ; appels des forwarders, sans compte |
| GET, POST, DELETE | `configs/conf-app`, `configs/conf-app/urbex:{app}` | lecture : tous ; écriture : `admin_all_objects` |
| GET, POST, DELETE | `configs/conf-{fichier}[/{stanza}]` | `admin_all_objects`, et la capacité propre à l'objet |
| GET | `properties` | `admin_all_objects` |
| POST | `properties/{fichier}/{stanza}` | comme `configs/conf-{fichier}` |
| GET | `messages[/{nom}]` | `admin_all_objects` |
| POST | `server/control/restart` | `restart_splunkd` |
| GET, DELETE | `data/lookup-table-files[/{nom}]` | `upload_lookup_files` pour supprimer ; une table s'écrit par une recherche `outputlookup` |
| GET, POST, DELETE | `datamodel/model[/{nom}]` | écriture : `admin_all_objects`, dans l'espace `nobody` ; `description` et `acceleration` en JSON, `provisional=true` vérifie sans écrire |
| GET | `admin/summarization[/tstats:DM_{app}_{modèle}]` | — ; état des modèles accélérés : `summary.complete` (de 0 à 1), `summary.size` (octets), `summary.buckets`, `summary.last_error` |
| GET | `search/tags[/{tag}]`, `search/fields/{champ}/tags` | — |
| GET | `saved/eventtypes[/{nom}]` | — |
| GET, POST, DELETE | `saved/searches[/{nom}]` | `schedule_search` pour planifier |
| GET, POST, DELETE | `data/macros[/{nom}]`, `admin/macros[/{nom}]` | — |
| POST | `saved/searches/{nom}/dispatch` | `search` |
| GET, DELETE | `alerts/fired_alerts[/{nom}]` | — |
| GET | `alerts/alert_actions` | — |
| GET | `saved/searches/{nom}/suppress` | — |
| POST | `saved/searches/{nom}/acknowledge` | — |
| GET, POST, DELETE | `data/ui/views[/{nom}]` | — |
| GET | `data/ui/nav[/{nom}]` | — ; menus des applications |
| GET, POST | `data/ui/views/{nom}/acl` | droits d'écriture sur la vue |
| | `search/jobs…`, `search/v2/jobs…` | `search` |
| GET | `cluster/manager/peers` | `list_indexer_cluster` |
| GET | `search/distributed/peers` | `edit_search_server` |

`acl` partage une vue comme chez Splunk : `owner` et `sharing` (`user`, `app`, `global`) sont
obligatoires, `perms.read` et `perms.write` sont des listes de rôles séparés par des virgules.
Une vue partagée se modifie et se supprime dans `/servicesNS/nobody/{app}/…` ; l'écrire dans
l'espace d'un compte lui en fait une version privée. Seules les vues ont cette route.

Une macro à arguments porte leur nombre dans son nom : `erreurs(1)`.
Sur `data/indexes`, l'API règle `frozenTimePeriodInSecs`, `maxTotalDataSizeMB`, `homePath.maxDataSizeMB`,
`coldPath.maxDataSizeMB` et `coldToFrozenDir`, à la
création comme ensuite. **Une limite plus basse supprime les plus anciens buckets dans la minute** (ou les archive, avec
`coldToFrozenDir`). Le dossier d'archive est un chemin absolu, hors des dossiers des index ; il est créé
aussitôt. Vide, les données gelées sont de nouveau supprimées. Les autres clés se règlent dans `indexes.conf`.

`configs/conf-app` ne montre que les autorisations de scripts : une stanza `[urbex:<app>]` avec
`dashboard_scripts = 1`, dans `etc/system/local/app.conf`, permet aux tableaux classiques d'exécuter le
JavaScript de cette application. Une application ne peut pas s'autoriser dans son propre `app.conf`.

### Fichiers `.conf`

`configs/conf-{fichier}` lit et écrit les stanzas, avec les adresses et les réponses de Splunk. Fichiers
acceptés : `alert_actions`, `datamodels`, `db_lookups`, `db_outputs`, `distsearch`, `eventtypes`,
`federated`, `indexes`, `inputs`, `limits`, `macros`, `props`, `server`, `tags`, `transforms`, `web` ;
`properties` en donne la liste.

- Une création va dans l'application de l'adresse (`servicesNS/nobody/<app>/…`), `search` par défaut. Une
  modification va dans le `local` de l'application qui l'emporte pour cette stanza.
- Une valeur vide rend la clé à sa valeur livrée. Une stanza livrée se change, mais ne se supprime pas (409).
- **Mots de passe et secrets** : rendus `********` ; renvoyer cette valeur ne change rien. `auth_password`
  d'`alert_actions` est chiffré dans le fichier ; `pass4SymmKey` y reste en clair.
- Une expression régulière fausse, ou un réglage avec lequel urbex ne démarrerait plus, est refusé (400) et
  le fichier revient comme avant. Une clé inconnue est acceptée, comme chez Splunk.
- Le reste vaut aussitôt. Ce qui attend un redémarrage est nommé par `messages`, sous `restart_required` ;
  l'annonce disparaît si la valeur d'origine revient. Splunk, lui, n'annonce rien pour ces fichiers.
- Splunk ne trouve pas dans `configs` une stanza dont le nom contient `%2F`, comme un tag de chemin ; il la
  trouve dans `properties`. urbex accepte les deux.

`server/control/restart` répond, puis redémarre ; les sessions sont perdues.

### Applications

`POST apps/local` avec `name=<chemin sur le serveur>` et `filename=1` installe une archive, comme sur
Splunk ; sans `filename`, il crée une application vide (`label`, `version`, `author`, `description`,
`visible`). `POST apps/upload` reçoit l'archive dans le corps de l'appel ; `preview=1` rend ce qu'elle
contient sans rien installer. `update=1` remplace une application en place, sinon la réponse est 409.

- Formats : `.tgz`, `.spl`, `.tar`, `.zip` ; un seul dossier, au plus 128 Mo, 512 Mo et 20 000 fichiers
  déballée. Un chemin qui sort du dossier, un lien, ou un nom interdit par Windows font refuser
  l'archive. Les fichiers cachés sont laissés de côté.
- Une mise à jour garde `local/`, `metadata/local.meta` et les tables absentes de l'archive.
- Vues, recherches, macros, tags, extractions, tables, bases, rôles et entrées suivent aussitôt.
  `state_change_requires_restart` dit qu'un redémarrage est nécessaire : `indexes.conf`, `server.conf`,
  `web.conf`, `limits.conf`, `distsearch.conf`, ou la découpe et la date dans `props.conf`.
- Si le serveur ne pouvait plus démarrer, ou si aucun compte ne gardait `edit_user`, tout revient comme
  avant et la réponse est 400.
- `search`, `splunk_httpinput`, `splunk_app_db_connect` et `user-prefs` ne se remplacent ni ne se retirent.
- Retirer une application retire aussi l'accord donné à ses scripts. Les objets privés des comptes
  restent dans `etc/users`.
- **`install_apps` vaut un accès au serveur** : une application peut apporter des programmes qu'il lance.

Une entrée changée par l'API va dans `inputs.conf`, dans l'application qui la déclare (`search`, ou
`splunk_httpinput` pour un jeton), et vaut aussitôt. Seule l'entrée touchée redémarre ; tous les fichiers
surveillés vont ensemble. Un jeton créé sans `token` reçoit un GUID. `data/inputs/http/http` accepte
`disabled`, `port` et `enableSSL`. Un port déjà pris, un index absent ou interne sont refusés. Une entrée
livrée avec une application se coupe, mais ne se supprime pas. Un script se crée avec `name` (chemin
absolu ou `$SPLUNK_HOME/…`, dans un des dossiers permis) et `interval`. Les ports chiffrés (`tcp-ssl`),
journaux de Windows et `batch` passent par `configs/conf-inputs`.

Un rôle accepte `imported_roles`, `capabilities`, `srchIndexesAllowed`, `srchIndexesDisallowed`,
`srchIndexesDefault` (répétés, ou séparés par `;`) et `srchFilter`. Une liste envoyée remplace la
précédente ; vide, elle l'efface. Le changement va dans `etc/system/local/authorize.conf` et vaut aussitôt,
même pour les sessions ouvertes. Un rôle livré, porté par un compte ou hérité par un autre ne se supprime
pas. urbex refuse un changement qui ne laisserait aucun compte avec `edit_user`. Ces refus sont propres
à urbex : Splunk 10.9 supprime un rôle porté par un compte et le retire de ce compte. Les quotas de recherche des rôles n'existent pas.

`authorization/roles` donne les droits propres au rôle et, sous `imported_*`, ceux dont
il hérite. `configs/conf-fields` est accepté sans effet. Les tags, eventtypes et data models se
modifient par [`configs/conf-*`](#fichiers-conf). Les entrées portent les champs
utiles de Splunk, pas tous : `data/indexes` en rend une quinzaine sur une centaine.
La liste de `data/indexes` ne montre que les index d'événements ; `datatype=metric` ou
`datatype=all` montre les autres. `datatype=metric` à la création donne un index de
métriques.

## 4. Recherches

`POST search/jobs` :

| Paramètre | Rôle |
|---|---|
| `search` | la recherche, **avec sa commande** : `search index=main` ou `\| tstats …` |
| `earliest_time`, `latest_time` | période : `-24h`, `@d`, `now`, secondes depuis 1970 |
| `exec_mode` | `normal`, `blocking` (répond à la fin) ou `oneshot` (rend les résultats, avec dans `messages` les avertissements qu'aurait le job) |
| `tz` | fuseau de la recherche, au lieu de celui du compte : `Europe/Paris`, ou la forme POSIX (`CET-1CEST,M3.5.0,M10.5.0/3`), seule que Splunk accepte |

La réponse est `201` avec un `sid`. Comme chez Splunk, `index=main` seul est refusé :
ajouter `search` est le travail de l'interface ou de la ligne de commande.

| Route | Rôle |
|---|---|
| `GET search/jobs/{sid}` | état : `dispatchState`, `isDone`, `isFailed`, `eventCount`, `resultCount`, `messages` |
| `GET …/{sid}/results` | résultats ; `count` vaut 100 par défaut, 0 pour tout ; `204` tant que la recherche tourne |
| `POST …/v2/jobs/{sid}/results` | les mêmes, après les commandes de `search` : c'est le post-traitement des tableaux de bord |
| `GET …/{sid}/events` | événements ; vide pour une recherche statistique |
| `GET …/{sid}/summary` | résumé des champs |
| `POST …/{sid}/control` | `action` : `cancel`, `finalize` (sans résultat partiel) ou `touch` |
| `DELETE …/{sid}` | supprime le job |
| `GET`, `POST search/jobs/export` | résultats directs, sans job |

`output_mode` vaut `json`, `csv`, `xml` ou `raw`. Un job expire dix minutes après
son dernier usage. `export` répond en un bloc, une fois la recherche finie.

## 5. Recherches planifiées et alertes

```bash
curl -s --cacert $CA -H "Authorization: Splunk $CLE" \
  https://127.0.0.1:8089/servicesNS/admin/search/saved/searches \
  -d name=erreurs --data-urlencode 'search=index=web status>=500' \
  -d is_scheduled=1 --data-urlencode 'cron_schedule=*/5 * * * *' \
  -d dispatch.earliest_time=-5m -d dispatch.latest_time=now \
  -d alert_type='number of events' -d alert_comparator='greater than' -d alert_threshold=10 \
  -d alert.track=1 -d actions=webhook -d action.webhook.param.url=http://127.0.0.1:9000/hook
```

- `alert_type` : `always` (un rapport), `number of events`, `number of hosts`,
  `number of sources` ou `custom`. Pour `custom`, `alert_condition` est une suite de
  commandes appliquée aux résultats, par exemple `where count > 10` : l'alerte part s'il
  reste une ligne.
- `alert_comparator` : `greater than`, `less than`, `equal to`, `not equal to`, `drops by`,
  `rises by`. Ces deux derniers comparent à l'exécution précédente, écart égal compris ;
  `alert_threshold` y accepte un pourcentage (`10%`). La première exécution ne déclenche rien.
- `alert.suppress=1` et `alert.suppress.period=30m` font taire l'alerte après un
  déclenchement. `alert.suppress.group_name` fait taire ensemble les alertes d'un même
  compte. Le silence survit à un redémarrage ; modifier l'alerte le lève.
- `alert.digest_mode=0` lance les actions pour chaque résultat. Le silence porte alors sur
  les valeurs d'`alert.suppress.fields`, obligatoire dans ce cas.
- `actions` : `email`, `webhook`, `script`, `lookup`, `populate_lookup`, `summary_index`,
  `logevent`, ou une action déclarée par une application. Leurs réglages sont dans
  [configuration.md](configuration.md#101-actions-des-alertes). Une action inconnue est refusée.
- « now » est la minute prévue par le cron : deux exécutions se suivent sans trou.
- `alert.track` vide ou `auto` : l'alerte est gardée si une de ses actions le demande
  (`email`, `script`), jamais pour un rapport.
- `GET saved/searches/{nom}/suppress` dit si l'alerte se tait et pour combien de secondes ;
  `POST saved/searches/{nom}/acknowledge` lève ce silence.
- `GET alerts/alert_actions` liste les actions et leurs réglages, secrets masqués.
- `fired_alerts` donne le nombre de déclenchements par alerte, `-` portant le total.
  `fired_alerts/{nom}` répond `404` tant que l'alerte ne s'est jamais déclenchée. Un
  déclenchement est conservé pendant `alert.expires` (24 h par défaut), redémarrage compris ;
  `DELETE fired_alerts/{sid}` l'efface.

## 6. Collecte HTTP (HEC)

Port 8088, ouvert par `inputs.conf` (voir [configuration.md](configuration.md)).

```bash
curl --cacert $CA https://127.0.0.1:8088/services/collector \
  -H 'Authorization: Splunk 11111111-2222-3333-4444-555555555555' \
  -d '{"event":{"action":"achat"},"host":"web-01","index":"web","time":1798365600.5}'

curl --cacert $CA 'https://127.0.0.1:8088/services/collector/raw?sourcetype=access_combined&host=web-01' \
  -H 'Authorization: Splunk 11111111-2222-3333-4444-555555555555' --data-binary @access.log
```

- `collector` et `collector/event` : des objets JSON à la suite. Chaque `event` est
  un événement entier, sans découpage ; `fields` porte des champs indexés.
- Une mesure est un événement `"metric"` envoyé vers un index de métriques. Ses `fields`
  portent `metric_name:<métrique>` et sa valeur, ou la paire `metric_name` et `_value` ;
  les autres sont ses dimensions :
  `{"event":"metric","index":"mesures","fields":{"metric_name:cpu.idle":10.5,"region":"eu"}}`.
  Cette forme suit la documentation de Splunk. Un événement sans mesure y est accepté,
  mais aucune recherche ne le rend.
- `collector/raw` : du texte, découpé et horodaté selon `props.conf`.
- `collector/health` : sonde.

| HTTP | `code` | Texte |
|---|---|---|
| 200 | 0 | `Success` |
| 401 | 2 | `Token is required` |
| 401 | 3 | `Invalid authorization` |
| 403 | 4 | `Invalid token` |
| 400 | 5 | `No data` |
| 400 | 6 | `Invalid data format` |
| 400 | 7 | `Incorrect index` |
| 503 | 9 | `Server is busy` |
| 400 | 10 | `Data channel is missing` |
| 400 | 11 | `Invalid data channel` |
| 400 | 12 | `Event field is required` |
| 400 | 13 | `Event field cannot be blank` |
| 400 | 14 | `ACK is disabled` |
| 400 | 15 | `Error in handling indexed fields` |

Un envoi refusé n'est jamais indexé à moitié.

### Accusés de réception

Avec `useACK = true`, chaque envoi porte un canal, un GUID choisi par l'émetteur, dans
l'en-tête `X-Splunk-Request-Channel` ou le paramètre `channel`. La réponse donne le numéro
de l'envoi dans ce canal, et `collector/ack` dit s'il est sur le disque :

```bash
curl --cacert $CA https://127.0.0.1:8088/services/collector \
  -H 'Authorization: Splunk 11111111-2222-3333-4444-555555555555' \
  -H 'X-Splunk-Request-Channel: fe0ecfad-13d5-401b-847d-77833bd77131' -d '{"event":"achat"}'
# {"text":"Success","code":0,"ackId":0}

curl --cacert $CA https://127.0.0.1:8088/services/collector/ack \
  -H 'Authorization: Splunk 11111111-2222-3333-4444-555555555555' \
  -H 'X-Splunk-Request-Channel: fe0ecfad-13d5-401b-847d-77833bd77131' -d '{"acks":[0,1]}'
# {"acks":{"0":true,"1":false}}
```

- `true` signifie que les événements survivent à une panne de courant. Il n'est rendu
  qu'une fois ; l'envoi est ensuite oublié et redevient `false`.
- Un envoi dont un événement n'a pas pu être écrit reste à `false` : l'émetteur le renvoie.
- Les numéros sont en mémoire : un redémarrage les oublie, sans perdre les événements.
- Au-delà d'un million d'envois non confirmés dans un canal, ou d'un million de canaux :
  code 9.

## 7. Échanges entre nœuds

`streams/search`, `streams/count`, `streams/buckets` (pour `dbinspect`),
`streams/summaries`, `streams/summaries/extent` et `streams/bundle` (data models accélérés),
`cluster/manager/generation`, `cluster/peer/buckets/…` et
`POST cluster/manager/peers` servent aux nœuds d'urbex entre eux et exigent
`pass4SymmKey`. Leur format est propre à urbex : un nœud Splunk ne peut pas
rejoindre un cluster urbex, ni l'inverse.
