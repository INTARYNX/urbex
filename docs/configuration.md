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
| `etc/splunk-launch.conf` | `SPLUNK_BINDIP`, adresse d'écoute des ports TCP et UDP |
| `etc/passwd` | comptes |
| `etc/apps/<app>/bin`, `etc/system/bin`, `bin/scripts` | scripts que `[script://]` peut lancer |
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
| Forwarder | `inputs.conf` (sauf `[http]`), `outputs.conf`, `deploymentclient.conf` ; `props.conf` pour `CHARSET`, `NO_BINARY_CHECK`, le `sourcetype` d'une source et les limites d'événement |
| Indexeur | `indexes.conf`, `inputs.conf`, `props.conf` et `transforms.conf` (découpage, horodatage, routage) |
| Search head | `props.conf` et `transforms.conf` (extractions), `eventtypes.conf`, `tags.conf`, `macros.conf`, data models, `savedsearches.conf`, `limits.conf`, `distsearch.conf`, `authorize.conf` |
| Serveur de déploiement | `serverclass.conf` |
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
être supprimé. Les comptes suivants se créent par l'API, ou viennent d'un
[annuaire LDAP](#annuaire-ldap) ou d'un [fournisseur d'identité SAML](#fournisseur-didentité-saml).

`authorize.conf` déclare les rôles :

```
[role_auditeur]
importRoles = user
srchIndexesAllowed = web;_audit
srchIndexesDefault = web
list_indexer_cluster = enabled
```

- `*` ne couvre pas les index internes, qui se désignent par `_*`.
- `output_file` permet d'écrire une table avec `outputlookup`. `user` l'a, comme dans Splunk ;
  un rôle qui n'importe pas `user` doit la recevoir. De même `run_collect` pour `collect`,
  qui n'écrit que dans un index existant.
- `srchIndexesDefault` s'applique aux recherches sans `index=`.
- `srchIndexesDisallowed` interdit des index, même si un autre rôle les permet. Là non
  plus, `*` ne couvre pas les index internes.
- `srchFilter` est une condition ajoutée à chaque lecture : `srchFilter = host=web-*`.
  Les filtres des rôles du compte et de leurs rôles importés sont réunis par `OR` ; un
  filtre vide ne compte pas, `*` lève les autres.
- Avec `srchFilterSelecting = false`, le filtre du rôle est au contraire exigé (`AND`) en
  plus des autres. Ce cas suit la documentation de Splunk, il n'a pas été relevé.
- Un filtre illisible fait refuser la recherche. `eventcount` n'est pas filtré.

Capacités vérifiées : `search`, `schedule_search`, `edit_user`, `edit_roles`, `indexes_edit`,
`upload_lookup_files`, `list_indexer_cluster`, `list_introspection`, `edit_search_server`,
`output_file`, `run_collect`, `admin_all_objects` ; pour les entrées, `list_inputs`,
`list_token_http`, `edit_monitor`, `edit_tcp`, `edit_splunktcp`, `edit_splunktcp_ssl`,
`edit_splunktcp_token`, `edit_udp`, `edit_scripted`, `edit_token_http` ; pour les
applications, `install_apps` ; pour redémarrer par l'API, `restart_splunkd`. En mettant à
jour urbex, remplacer aussi `etc/system/default` : `role_admin` y reçoit cette capacité.

Tout ce guide se règle aussi dans l'onglet « Administration » d'urbex-front, qui passe par
[l'API](api.md#fichiers-conf). Un redémarrage demandé par l'API relance urbex sur place. Sous Windows, le
premier processus reste et surveille le nouveau : pour tout arrêter, arrêter le premier avec ses enfants
(`taskkill /T`).

### Annuaire LDAP

`authentication.conf`, avec les clés de Splunk. Les comptes locaux passent toujours en premier.

```
[authentication]
authType = LDAP
authSettings = corp

[corp]
host = ldap.exemple.org
SSLEnabled = 1
bindDN = cn=urbex,ou=services,dc=exemple,dc=org
bindDNpassword = <mot de passe>
userBaseDN = ou=personnes,dc=exemple,dc=org
userNameAttribute = uid
realNameAttribute = cn
groupBaseDN = ou=groupes,dc=exemple,dc=org
groupNameAttribute = cn
groupMemberAttribute = member

[roleMap_corp]
admin = exploitants
user = equipe-web;equipe-reseau
```

- `bindDNpassword` est chiffré au démarrage, ou dès son envoi par l'API. Sans `bindDN`, la recherche est anonyme.
- Un compte entre si l'un de ses groupes donne un rôle. Il apparaît alors parmi les comptes, avec le type
  `LDAP` : seul son fuseau se change ici.
- Un nom porté par un compte local n'est jamais cherché dans l'annuaire, à la casse près.
- `authSettings` accepte plusieurs stratégies, séparées par des virgules. Elles sont essayées dans l'ordre,
  jusqu'à la première qui connaît le nom.
- Les comptes déjà venus sont relus toutes les cinq minutes. Celui qui a quitté l'annuaire, ou n'a plus de
  rôle, est retiré et ses sessions ferment. Pendant une panne de l'annuaire, rien ne change pour eux.
- Un mot de passe envoyé par `Basic` est retenu une minute, sous forme d'empreinte.
- Régler l'annuaire demande la capacité `change_authentication`. Une installation qui a son propre
  `role_admin` doit l'y ajouter.
- Aussi lus : `port`, `userBaseFilter`, `groupBaseFilter`, `emailAttribute`, `groupMappingAttribute`,
  `sizelimit`, `pagelimit`, `timelimit`, `network_timeout`.

Différences avec Splunk :

- Le certificat du serveur est vérifié, sauf avec `sslVerifyServerCert = false`. `sslRootCAPath` désigne
  l'autorité ; à défaut, celle de `server.conf`. `etc/openldap/ldap.conf` n'est pas lu.
- `nestedGroups = 1` suit les groupes contenus dans d'autres, sans l'extension `memberOf`.
- Un compte n'est listé qu'après sa première connexion.
- Ne sont pas pris en charge : groupes dynamiques, renvois vers un autre annuaire (`anonymous_referrals`),
  `charset`, `enableRangeRetrieval`. Ce dernier ne touche que la liste des membres affichée, pas les connexions.

### Fournisseur d'identité SAML

Mêmes clés que Splunk. Les comptes locaux gardent leur connexion par mot de passe.

```
[authentication]
authType = SAML
authSettings = idp

[idp]
entityId = urbex
fqdn = https://urbex.exemple.org
issuerId = https://idp.exemple.org/realms/corp
idpSSOUrl = https://idp.exemple.org/realms/corp/protocol/saml
idpCertPath = idp.pem

[roleMap_SAML]
power = exploitants
user = equipe-web;equipe-reseau
```

- `fqdn` est l'adresse où les personnes ouvrent le front. Le fournisseur doit les renvoyer à
  `<fqdn>/saml/acs`, que le front transmet à urbex. `redirectPort` ajoute un port à cette adresse.
- Le front importe les métadonnées du fournisseur et remplit ces réglages. Celles d'urbex, à donner au
  fournisseur, sont à `<fqdn>/saml/spmetadata` une fois SAML en service.
- `idpCertPath` est un fichier ou un dossier sous `etc/auth/idpCerts`. Plusieurs certificats permettent
  d'en changer sans coupure.
- Les groupes viennent de l'attribut `role`, le nom complet de `realName`, le courriel de `mail`.
  `[authenticationResponseAttrMap_SAML]` change ces noms.
- Une personne entre si l'un de ses groupes donne un rôle, ou par `defaultRoleIfMissing`. Un groupe du nom
  d'un rôle le donne (`enableAutoMappedRoles`), sauf `admin` et `power` (`excludedAutoMappedRoles`).
- Les demandes sont signées (`signAuthnRequest`) par `clientCert`, à défaut par le certificat du serveur
  s'il est en RSA, sinon par `etc/auth/saml.pem`, qu'urbex crée. Le remplacer oblige à prévenir le fournisseur.
- L'horloge du serveur doit être juste : l'écart admis est de `assertionTimeSkew` secondes (120).
- Le navigateur n'apprend pas pourquoi une connexion est refusée. La raison est au journal et dans `_audit`.
- Les rôles sont ceux de la dernière connexion. Changer la table des groupes les revoit aussitôt.

Différences avec Splunk :

- Une réponse que personne n'a demandée est refusée : la connexion part toujours du front.
- La signature est obligatoire (`signedAssertion = false` est refusé), en RSA et en SHA-256 au moins.
- Ne sont pas pris en charge : assertions chiffrées, déconnexion commune, requêtes d'attributs,
  `userToRoleMap`.

## 4. `web.conf` et `server.conf`

```
# web.conf
[settings]
mgmtHostPort = 127.0.0.1:8089
startwebserver = 1
httpport = 8000
server.socket_host = 127.0.0.1
enableSplunkWebSSL = false

# server.conf
[general]
serverName = idx1
sessionTimeout = 1h

[sslConfig]
enableSplunkdSSL = true
serverCert = $SPLUNK_HOME/etc/auth/server.pem
sslRootCAPath = $SPLUNK_HOME/etc/auth/cacert.pem
sslVerifyServerCert = true
```

L'API et la collecte sont en HTTPS. Au premier démarrage, urbex crée dans `etc/auth` :

| Fichier | Contenu |
|---|---|
| `ca.pem` | l'autorité de cette installation **et sa clé** : à protéger ; 10 ans |
| `cacert.pem` | l'autorité seule : à donner aux clients et aux forwarders |
| `server.pem` | le certificat du serveur et sa clé ; 3 ans |

- Le certificat vaut pour `localhost`, `127.0.0.1`, `::1`, le nom de la machine,
  `serverName`, et les adresses de `mgmtHostPort` et du cluster.
- Pour le renouveler ou changer ses noms : supprimer `server.pem`, puis redémarrer.
- Pour que plusieurs nœuds se reconnaissent, copier `ca.pem` et `cacert.pem` du premier
  dans `etc/auth` des autres **avant leur premier démarrage**.
- Pour son propre certificat, `serverCert` réunit le certificat, sa clé non chiffrée et
  les intermédiaires. Un autre chemin que celui par défaut doit exister.
- `sslRootCAPath` est l'autorité qui valide les autres nœuds. Sans lui, c'est
  `cacert.pem` ; sans ce fichier, les racines publiques embarquées.
- `sslVerifyServerCert` vaut `true` ; Splunk met `false`. Le secret du cluster passe par
  ces liens : ne le couper que pour un essai.
- `enableSplunkdSSL = false` met l'API en clair ; pour la collecte, `enableSSL = 0` dans
  `inputs.conf`.

`startwebserver` sert le front, si le programme a été construit avec lui (`URBEX_FRONT`).
Il est coupé par défaut, et n'écoute que sur ce poste ; Splunk écoute partout. Ouvert à
d'autres machines, le mettre en HTTPS par `enableSplunkWebSSL`, avec le même certificat
que l'API.

`[clustering]` est décrit dans [operations.md](operations.md).

## 5. `indexes.conf`

| Clé | Défaut | Effet |
|---|---|---|
| `homePath`, `coldPath`, `thawedPath` | `$SPLUNK_DB/<nom>/{db,colddb,thaweddb}` | emplacements |
| `maxDataSize` | `auto` (750 Mo) | taille d'un bucket hot ; `auto_high_volume` vaut 10 Go |
| `maxHotSpanSecs` | 7776000 | étendue de temps d'un bucket hot |
| `maxHotBuckets` | `auto` (3) | buckets hot ouverts ensemble, sans compter la quarantaine |
| `maxHotIdleSecs` | 0 | repos après lequel un bucket hot roule ; 0 : jamais |
| `quarantinePastSecs`, `quarantineFutureSecs` | 77760000, 2592000 | plus loin de l'heure actuelle, un événement va dans le bucket de quarantaine |
| `maxWarmDBCount` | 300 | au-delà, le plus ancien bucket warm passe en cold |
| `maxTotalDataSizeMB` | 500000 | au-delà, les plus anciens buckets sont gelés |
| `frozenTimePeriodInSecs` | 188697600 | âge auquel un bucket est gelé |
| `coldToFrozenDir` | — | destination des buckets gelés, réglable dans « Administration » ; **sans elle, ils sont supprimés** |
| `coldToFrozenScript` | — | programme qui archive chaque bucket gelé, sans `coldToFrozenDir` ; voir plus bas |
| `homePath.maxDataSizeMB` | 0 | taille des buckets hot et warm ; au-delà, les plus anciens warm passent en cold ; 0 : sans limite |
| `coldPath.maxDataSizeMB` | 0 | taille des buckets cold ; au-delà, les plus anciens sont gelés ; 0 : sans limite |
| `datatype` | `event` | `metric` : index de métriques, lu par `mstats` et `mcatalog` |
| `disabled` | 0 | ignore l'index |

Un événement destiné à un index non déclaré est refusé par la collecte.

Un volume est un emplacement que plusieurs index partagent, avec une taille totale :

```
[volume:rapide]
path = /ssd/urbex
maxVolumeDataSizeMB = 200000

[volume:lent]
path = /disque/urbex

[web]
homePath = volume:rapide/web/db
coldPath = volume:lent/web/colddb
thawedPath = $SPLUNK_DB/web/thaweddb
```

- Un volume plein écarte ses buckets les plus anciens, tous index confondus, une fois par
  minute : un bucket warm passe en cold si `coldPath` est sur un autre volume, sinon il
  est gelé. Les buckets hot comptent dans la taille, mais restent.
- Sans `maxVolumeDataSizeMB`, pas de limite.
- `thawedPath` et `coldToFrozenDir` ne peuvent pas citer un volume. Un volume absent ou
  sans `path` empêche le démarrage.
- `storageType = remote` (SmartStore) n'est pas pris en charge.

### Archiver par un programme : `coldToFrozenScript`

```
[web]
coldToFrozenScript = "$SPLUNK_HOME/etc/apps/archives/bin/archiver.sh"
```

Le programme reçoit le chemin du bucket en dernier argument. S'il finit avec le code 0, urbex supprime
le bucket ; **sinon le bucket reste, cherchable**, et l'essai reprend cinq minutes après. Un programme
absent ou refusé ne fait donc rien perdre, mais l'index grossit : l'erreur est dans le journal du serveur.

- Il doit être dans `bin`, `bin/scripts`, `etc/system/bin` ou `etc/apps/<app>/bin`. Un interprète peut
  le précéder : `"/usr/bin/python3" "$SPLUNK_HOME/bin/archiver.py"`. Un `.py` seul se lance avec le
  Python du système.
- **Copier tout le dossier du bucket** : les scripts écrits pour Splunk qui ne gardent que `rawdata`
  ne conviennent pas. Une copie entière se restaure dans `thawedPath`, puis au redémarrage.
- Le même bucket peut être confié deux fois, par exemple après un arrêt : écraser la copie précédente.
- Trois programmes tournent ensemble au plus ; les buckets suivants attendent.
- Il se règle dans le fichier, pas par l'API, comme sur Splunk.

## 6. Entrées : `inputs.conf`

Fichiers, ports et jetons se règlent aussi par l'API `data/inputs`
([api.md](api.md)) ou l'onglet « Administration », sans redémarrage. Un fichier `.conf`
modifié à la main demande un redémarrage.

Le serveur et le forwarder lisent les mêmes entrées. Aucune n'est ouverte par défaut.
`index`, `sourcetype`, `source`, `host` et `disabled` valent pour toutes.

```
[monitor:///var/log/nginx/*.log]
index = web
sourcetype = access_combined

[tcp://5140]
acceptFrom = 10.0.0.0/8
sourcetype = app

[udp://514]
sourcetype = syslog

[script://./bin/charge.sh]
interval = 60
```

Une clé non prise en charge est signalée au démarrage, une entrée invalide est écartée
sans arrêter les autres.

### Fichiers : `[monitor://<chemin>]` et `[batch://<chemin>]`

Le chemin est un fichier, un répertoire, ou un motif avec `*` et `...`.

| Clé | Défaut | Effet |
|---|---|---|
| `whitelist`, `blacklist` | — | expressions appliquées au chemin ; `blacklist` l'emporte |
| `recursive`, `followSymlink` | `true` | parcours des sous-répertoires et des liens |
| `ignoreOlderThan` | — | écarte un fichier trop ancien, jusqu'au prochain démarrage |
| `followTail` | `false` | commence à la fin des fichiers encore inconnus |
| `initCrcLength` | 256 | octets de tête qui reconnaissent un fichier |
| `crcSalt` | — | ajouté à cette empreinte ; `<SOURCE>` distingue deux copies |
| `host_segment`, `host_regex` | — | `host` tiré du chemin ; `host_segment` l'emporte |
| `time_before_close` | 3 | secondes sans écriture avant de prendre une dernière ligne sans fin |

- La position lue est gardée dans `fishbucket`, sous le répertoire des données. Elle
  n'avance qu'une fois les événements écrits sur le disque, ou acceptés par l'indexeur :
  après un arrêt brutal, la fin d'un fichier peut être relue, jamais sautée.
- Un fichier renommé, ou compressé en `.gz` par une rotation, n'est pas relu. Un fichier
  tronqué ou réécrit l'est.
- Un `.gz` est lu une fois écrit. Les autres archives ne sont pas ouvertes.
- Un fichier qui contient des octets nuls est ignoré, sauf `NO_BINARY_CHECK = 1` ou un
  `CHARSET` UTF-16 dans `props.conf`.
- **`[batch://]` supprime les fichiers lus.** Il exige `move_policy = sinkhole`, ne suit
  pas les liens, et n'efface un fichier qu'une fois livré en entier et inchangé pendant
  `time_before_close`. Le serveur attend aussi que l'index soit enregistré sur le disque.

### Réseau : `[tcp://[<émetteur>]:<port>]` et `[udp://[<émetteur>]:<port>]`

| Clé | Défaut | Effet |
|---|---|---|
| `acceptFrom` | `*` | adresses, réseaux, noms avec `*`, `!` pour exclure ; la première règle qui convient décide |
| `connection_host` | `dns` en TCP, `ip` en UDP | origine de `host` : `ip`, `dns`, ou `none` pour celui de la stanza |
| `listenOnIPv6` | `no` | `yes`, ou `only` |
| `rawTcpDoneTimeout` | 10 | secondes de silence qui terminent un événement |
| `queueSize` | `500KB` | file d'attente UDP ; au-delà, les messages perdus sont comptés dans les traces |
| `_rcvbuf` | 1572864 | tampon de réception UDP |
| `no_priority_stripping` | `false` | garde la priorité `<34>` d'un message UDP |
| `no_appending_timestamp` | `false` | n'ajoute pas la date et l'émetteur à un message UDP qui n'en porte pas |

L'écoute se fait sur toutes les adresses de la machine. `SPLUNK_BINDIP` n'en garde
qu'une, et l'emporte alors sur `listenOnIPv6`. Il s'écrit dans `etc/splunk-launch.conf`, un
fichier sans stanza, ou à défaut dans l'environnement :

```
SPLUNK_BINDIP=127.0.0.1
```

Une adresse illisible laisse les ports TCP et UDP fermés. Le port de gestion et la
collecte HTTP suivent `mgmtHostPort`, pas ce réglage. `acceptFrom` et le pare-feu
restreignent les émetteurs. Un port accepte 256 connexions TCP à la fois. UDP n'accuse pas réception : ce
qui arrive pendant un arrêt est perdu. Une file d'attente sur disque
évite les autres pertes.

### File d'attente sur disque : `persistentQueueSize`

```ini
[udp://514]
sourcetype = syslog
persistentQueueSize = 200MB
```

Pour `[tcp://]`, `[tcp-ssl:]`, `[udp://]` et `[script://]`. Quand l'indexeur ne répond
plus, les données attendent sur le disque au lieu d'être perdues (UDP) ou de bloquer
l'émetteur (TCP). La taille s'écrit en `KB`, `MB`, `GB` ou `TB` et doit dépasser
`queueSize` (500 Ko par défaut).

- Chaque entrée a sa file, dans `persistentqueue` sous le répertoire des données.
- Au contraire de Splunk, qui remplit d'abord sa file en mémoire et la perd lors d'un arrêt
  brutal, tout passe par le disque. Un redémarrage reprend où la livraison en était ; après
  un arrêt brutal, la dernière seconde peut être livrée deux fois.
- Une file pleine fait attendre un émetteur TCP ou un script ; les datagrammes en trop sont
  perdus et comptés dans les traces.
- Une coupure de courant peut faire perdre ce que le système n'avait pas encore écrit.
- Les fichiers surveillés et les événements Windows n'en ont pas besoin : leur position
  suffit. La collecte HTTP n'en a pas.

### TCP chiffré : `[tcp-ssl:<port>]`

```ini
[SSL]
serverCert = $SPLUNK_HOME/etc/auth/syslog.pem

[tcp-ssl:6514]
sourcetype = syslog
```

Les clés de `[tcp://]` s'appliquent, et celles-ci. `[SSL]` les donne pour tous les ports ;
la stanza l'emporte.

| Clé | Défaut | Effet |
|---|---|---|
| `serverCert` | celui de `server.conf` | certificat, clé privée et intermédiaires, en PEM |
| `sslVersions` | TLS 1.2 et 1.3 | `tls1.2`, `tls1.3`, `*`, `-tls1.2` pour retirer |
| `requireClientCert` | `false` | refuse un client sans certificat signé par `sslRootCAPath` |
| `sslRootCAPath` | celui de `server.conf` | autorité des clients |
| `sslCommonNameToCheck`, `sslAltNameToCheck` | — | noms de clients acceptés ; demandent `requireClientCert` |

- Sans aucun `serverCert`, le certificat créé au premier démarrage sert : les émetteurs
  doivent alors connaître `etc/auth/cacert.pem`.
- Un réglage TLS invalide laisse le port fermé, avec une erreur dans les traces.
- La clé privée doit être en clair (`sslPassword` n'est pas pris en charge).
  `cipherSuite`, `ecdhCurves` et `dhFile` sont ignorés avec un avertissement : seules les
  suites de TLS 1.2 et 1.3 jugées sûres par rustls sont proposées.

### Forwarders de Splunk : `[splunktcp://<port>]`

```ini
[splunktcp://9997]

[splunktcp-ssl:9998]

[splunktcptoken://parc]
token = 11111111-2222-3333-4444-555555555555
```

Un forwarder universel ou un Splunk complet envoie ici comme à un indexeur Splunk ;
`urbex-forwarder` aussi, par `[tcpout]`.

- Le texte des fichiers est découpé et daté ici, avec `props.conf`. Une date sans fuseau est
  à l'heure du forwarder, sauf `TZ`. Un événement déjà traité par le forwarder (heavy
  forwarder, `INDEXED_EXTRACTIONS`) garde ses champs et sa date : `TRANSFORMS` et `SEDCMD`
  ne s'y appliquent plus.
- Avec `useACK = true` côté forwarder, un envoi n'est accusé qu'une fois sur le disque.
- Dès qu'une stanza `[splunktcptoken://]` est active, tous ces ports exigent un de ses jetons.
- `[splunktcp-ssl:]` prend les clés de `[tcp-ssl:]` et de `[SSL]`, `[splunktcp]` donne celles de
  tous les ports. `connection_host` et `persistentQueueSize` n'ont pas d'effet : le nom vient du
  forwarder, qui garde lui-même ce qui attend.
- Un événement pour un index inconnu est perdu, avec un avertissement par index. Les
  journaux propres au forwarder vont dans `_internal`.
- 2048 connexions par port. Un forwarder muet depuis 10 minutes est déconnecté.

Toutes les 30 s, chaque connexion écrit dans `_internal` la ligne
`group=tcpin_connections` de Splunk. Relevé avec un forwarder universel 10.9 : le protocole
actuel et l'ancien (`enableOldS2SProtocol`), en clair, compressé ou chiffré. Un forwarder réglé sur
`s2sAuthMode = strict` refuse d'envoyer : cette authentification n'est pas prise en charge.

### Scripts : `[script://<commande>]`

- Le programme est dans `$SPLUNK_HOME/bin/scripts`, `etc/system/bin` ou
  `etc/apps/<app>/bin`, liens résolus. Ailleurs, l'entrée est refusée.
- Il est lancé sans shell : ni tube, ni redirection, ni variable. Un `.py` est confié à
  `python3` (`python` sous Windows). Les fichiers `.path` ne sont pas pris en charge.
- `interval` : des secondes (60 par défaut), une expression cron, `0` pour relancer dès
  la fin, `-1` pour une seule fois.
- Le script s'arrête avec urbex. Ses erreurs vont dans les traces.

### Événements Windows : `[WinEventLog://<journal>]`

```ini
[WinEventLog]
index = windows

[WinEventLog://System]

[WinEventLog://Security]
whitelist = 4624,4625,4700-4799
blacklist = EventCode=%^4624$% Message=%Logon Type:\s+3%

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
renderXml = true
```

Sous Windows seulement ; ailleurs, la stanza est ignorée avec un avertissement.
`[WinEventLog]` donne les réglages communs à tous les journaux. Le journal `Security`
demande un compte administrateur ou membre du groupe « Lecteurs des journaux
d'événements ».

| Clé | Défaut | Effet |
|---|---|---|
| `renderXml` | `false` | garde le XML de Windows au lieu de la forme `Clé=valeur` |
| `current_only` | `false` | seulement ce qui arrive après le démarrage |
| `whitelist`, `blacklist`, et `1` à `9` | — | numéros d'événements (`4,100-200`), ou `clé=%regex%` ; sur une ligne, tout doit convenir ; entre lignes, une suffit ; `blacklist` l'emporte |
| `evt_resolve_ad_obj` | `false` | donne le nom du compte à la place de `NOT_TRANSLATED` |
| `evt_exclude_fields` | — | lignes à omettre, séparées par des virgules ; sans effet avec `renderXml` |
| `suppress_text`, `suppress_type`, `suppress_task`, `suppress_opcode`, `suppress_keywords`, `suppress_sourcename` | `false` | omet la ligne correspondante |
| `host = WinEventLogForwardHost` | — | `host` est la machine d'origine, pour `ForwardedEvents` |

- Le sourcetype est `WinEventLog` ou `XmlWinEventLog`, la source
  `WinEventLog:<journal>` ou `XmlWinEventLog:<journal>`.
- La position est gardée dans `modinputs/WinEventLog`, sous le répertoire des données.
  Elle n'avance qu'une fois les événements à l'abri : après un arrêt brutal, quelques-uns
  peuvent être relus, aucun n'est sauté.
- Les événements partent déjà découpés, avec leur instant exact : le fuseau de l'indexeur
  n'y change rien.
- Les textes sont dans la langue de Windows. Comme dans Splunk, un nom de champ accentué
  garde ses espaces : `'ID de sécurité'`.
- `start_from = newest` est lu du plus ancien au plus récent. `suppress_checkpoint`,
  `wec_event_format`, `evt_dc_name` et `evt_dns_name` ne sont pas pris en charge.

### Collecte HTTP

La collecte a son propre port. Elle est fermée tant que `disabled = 0` n'est pas
écrit, et exige toujours un jeton.

```
[http]
disabled = 0
port = 8088

[http://mon-appli]
token = 11111111-2222-3333-4444-555555555555
index = web
indexes = web,main
sourcetype = app
```

`indexes` limite les index permis. `source` et `host` sont aussi acceptés, ainsi
que `disabled` par jeton.

`useACK = true` sur un jeton active les accusés de réception, décrits dans
[api.md](api.md). Dans `[http]`, `ackIdleCleanup = true` oublie les canaux muets depuis
`maxIdleTime` secondes (600) ; par défaut ils restent.

## 7. `props.conf` et `transforms.conf`

Les stanzas sont `[<sourcetype>]`, `[host::<motif>]` et `[source::<motif>]` ; en
cas de conflit, `source::` l'emporte sur `host::`, qui l'emporte sur le sourcetype.

Entre deux motifs, `priority` décide, puis l'ordre ASCII.

**À l'indexation**, dans cet ordre :

| `props.conf` | Effet |
|---|---|
| `CHARSET`, `NO_BINARY_CHECK` | lecture des fichiers, par l'entrée ou le forwarder ; `AUTO` vaut UTF-8 |
| `INDEXED_EXTRACTIONS` | `csv`, `tsv`, `psv`, `w3c` ou `json` : un événement par enregistrement, champs indexés |
| `FIELD_DELIMITER`, `HEADER_FIELD_DELIMITER`, `FIELD_QUOTE`, `FIELD_NAMES`, `HEADER_FIELD_LINE_NUMBER`, `FIELD_HEADER_REGEX`, `PREAMBLE_REGEX`, `MISSING_VALUE_REGEX`, `TIMESTAMP_FIELDS` | lecture de ces colonnes |
| `LINE_BREAKER`, `TRUNCATE` | découpage en lignes |
| `SHOULD_LINEMERGE`, `BREAK_ONLY_BEFORE`, `BREAK_ONLY_BEFORE_DATE`, `MUST_BREAK_AFTER`, `MUST_NOT_BREAK_AFTER`, `MAX_EVENTS` | fusion des lignes en événements |
| `TIME_PREFIX`, `TIME_FORMAT`, `MAX_TIMESTAMP_LOOKAHEAD`, `MAX_DAYS_AGO`, `MAX_DAYS_HENCE`, `TZ`, `TZ_ALIAS`, `DATETIME_CONFIG` (`CURRENT`, `NONE`) | horodatage |
| `SEDCMD-<n>` | réécriture du texte : `s/…/…/g`, `s/…/…/2`, `y/…/…/` |
| `TRANSFORMS-<n>`, puis `RULESET-<n>` | stanzas de `transforms.conf`, classes par ordre alphabétique |

- Un événement sans date prend celle du précédent dans le même fichier, sinon la date du
  fichier, sinon l'heure de réception.
- Une date sans fuseau est lue dans `TZ` de `props.conf`, sinon dans le **fuseau de la machine**
  qui découpe les événements, comme dans Splunk. La variable d'environnement `TZ`
  (`TZ=Europe/Paris`) remplace celui du système ; un conteneur est en général en UTC.
  Les événements déjà indexés gardent leur date.
- Un compte peut avoir son fuseau : `[general] tz = Europe/Paris` dans
  `users/<compte>/user-prefs/local/user-prefs.conf`, ou le paramètre `tz` de
  `/services/authentication/users/<compte>`. Dans `apps/user-prefs/local`, il vaut pour tous. Il
  règle les recherches du compte et les messages de ses alertes, jamais l'indexation ni l'heure
  des planifications.
- Le forwarder ne transmet pas son fuseau, au contraire de celui de Splunk : si l'indexeur est dans
  un autre fuseau, donner `TZ` à la source dans le `props.conf` de l'indexeur.
- Un envoi (requête HTTP, lot du forwarder) est complet : un événement ne continue pas
  dans le suivant.
- `DATETIME_CONFIG` ne lit pas de fichier `datetime.xml`.

| `transforms.conf` | Effet |
|---|---|
| `REGEX`, `FORMAT`, `SOURCE_KEY`, `DEST_KEY`, `WRITE_META`, `REPEAT_MATCH`, `LOOKAHEAD`, `DEFAULT_VALUE` | routage, masquage, champs indexés |
| `INGEST_EVAL` | calculs, avec les fonctions d'`eval` ; `=` ajoute une valeur, `:=` la remplace |
| `CLONE_SOURCETYPE` | copie l'événement sous un autre sourcetype |
| `STOP_PROCESSING_IF` | saute la suite de la classe |

`DEST_KEY` vaut `_raw`, `_meta`, `_time`, `queue`, `_MetaData:Index`, `MetaData:Host`,
`MetaData:Source` ou `MetaData:Sourcetype`. `queue` avec `nullQueue` écarte l'événement,
et `indexQueue` le rappelle plus loin.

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

### `macros.conf`

```
[erreurs(1)]
args = seuil
definition = sourcetype=access_combined status>=$seuil$
validation = isnum(seuil)
errormsg = seuil doit être un nombre
```

La recherche l'appelle par `` `erreurs(500)` ``. `iseval = 1` calcule la définition au lieu
de la recopier. Les macros privées d'un compte, dans `etc/users`, sont lues.

## 9. Data models

Un modèle est un fichier JSON de Splunk, `data/models/<Nom>.json` : objets
`BaseEvent` et `BaseSearch`, héritage, contraintes, champs, calculs `Eval`, `Rex`
et `Lookup`. Les objets `BaseTransaction` sont refusés.

### Accélération

```ini
# datamodels.conf
[Web]
acceleration = true
acceleration.earliest_time = -1mon
```

urbex tient alors, dans chaque bucket, un résumé des objets `BaseEvent` du modèle :
leurs champs en colonnes, sans `_raw`. `tstats … from datamodel=` lit ces résumés, et les
événements eux-mêmes là où il n'y en a pas encore. **Le résultat est toujours complet** ;
le résumé ne change que la vitesse.

- Un bucket fermé est résumé en entier. Un bucket ouvert l'est par tranches de 20 000
  nouveaux événements. Le passage a lieu toutes les 30 secondes et occupe au plus un
  quart des cœurs. Les réglages `cron_schedule`, `max_time`, `max_concurrent` et
  `backfill_time` sont sans effet.
- Changer le modèle, `props.conf`, `transforms.conf`, les tags ou les types d'événements
  périme les résumés : ils ne sont plus lus, puis ils sont refaits.
- Une table de lookup est lue à la construction du résumé, comme dans Splunk : la changer
  ensuite ne change pas les événements déjà résumés.
- `summariesonly=t` ne compte que ce qui est résumé, donc rien sans accélération. Si les
  résumés ne savent pas répondre à la recherche, les événements sont lus.
- Ne sont pas résumés : les objets `BaseSearch`, et un objet dont la contrainte contient une
  sous-recherche, une période, un index fédéré ou des commandes, ou dont un calcul
  dépend de `now()`, `time()` ou `random()`, `EVAL-` de `props.conf` compris. `summary.last_error` en donne la raison.
- Lisent toujours les événements : `first`, `last`, `list`, et un rôle dont `srchFilter`
  porte sur autre chose que `host`, `source`, `sourcetype` ou `index`.
- Un champ calculé avec `strftime`, `strptime` ou `relative_time` est résumé à l'heure du
  serveur : un compte réglé sur un autre fuseau lit les événements.

Avec des indexeurs distants (cluster ou `distsearch.conf`), **seul le search head a besoin
du modèle**. Il confie à chaque indexeur ses modèles accélérés, ses extractions, tags, types
d'événements et macros, et les tables de lookup dont ils dépendent, jusqu'à 32 Mio chacune.
Aucun mot de passe n'en fait partie. Chaque indexeur tient alors ses résumés, et rend au
search head des groupes déjà filtrés et comptés.

- Un indexeur garde ces consignes après un redémarrage. Il les oublie si le search head
  cesse d'accélérer, ou reste muet sept jours.
- Les résumés ne sont pas copiés d'un pair à l'autre : si un pair tombe, les événements de
  ses copies sont lus, puis résumés par le pair qui prend le relais.
- `summary.complete` réunit tous les indexeurs ; `summary.last_error` nomme ceux qui ne
  répondent pas.

L'état se lit sur `/services/admin/summarization/tstats:DM_<application>_<modèle>`.

### Bases de données externes

Les fichiers sont ceux de DB Connect. urbex ouvre aujourd'hui PostgreSQL, SQL
Server, Oracle et ClickHouse.

```
# db_connections.conf
[boutique]
connection_type = postgres    # ou generic_mssql, mssql, oracle, oracle_service, clickhouse
identity = lecteur
host = db.exemple.fr
port = 5432                   # facultatif
database = boutique
jdbcUseSSL = true
timezone = Europe/Paris       # fuseau des dates de la base ; celui du serveur par défaut
localTimezoneConversionEnabled = false

# identities.conf
[lecteur]
username = lecteur
password = secret
```

- Tout se règle aussi dans l'onglet « Bases » d'urbex-front, ou par l'API (plus bas). Un fichier
  modifié à la main n'est relu qu'au démarrage, ou au prochain changement fait par l'API.
- Au démarrage suivant, urbex remplace le mot de passe par sa forme chiffrée `$7$…`. La
  clé est `etc/auth/splunk.secret`, créé s'il manque. Un mot de passe chiffré par un autre
  serveur est à ressaisir, sauf si ce fichier est copié avec lui.
- `jdbcUseSSL = true` contrôle le certificat de la base, avec les autorités publiques et
  `sslRootCAPath`. Sans lui, la liaison est en clair ; SQL Server chiffre quand même le mot
  de passe, sans contrôler le certificat.
- SQL Server : compte SQL seulement, pas de compte Windows ni d'instance nommée ; donner le
  port de l'instance.
- Oracle, de 12.1 à 26ai, sans client à installer. `database` est le nom de service avec
  `oracle_service`, le SID avec `oracle` ; si aucun SID ne porte ce nom, urbex essaie le service. Port 1521, ou
  2484 avec `jdbcUseSSL`. Sans TLS, le mot de passe est protégé, les données passent en clair ; le chiffrement
  propre à Oracle (`SQLNET.ENCRYPTION_SERVER = REQUIRED`) n'est pas pris en charge.
  - Les noms de colonnes sont ceux qu'Oracle garde, en majuscules le plus souvent :
    `search VILLE=paris`. Dans `federated.conf`, une table s'écrit sans guillemets.
  - Un texte vide y est nul. Un `DATE` porte toujours une heure : urbex l'écrit `2026-01-05 00:00:00`, et
    `localTimezoneConversionEnabled` le décale aussi.
  - Un `CLOB` se lit et s'écrit, un `JSON` et un `BLOB` se lisent. `XMLTYPE`, `VECTOR` et les types objet sont refusés : les
    convertir en texte dans la requête.
  - Une requête qui porte son propre PL/SQL (`WITH FUNCTION`) est refusée. La transaction est en lecture seule, ce
    qu'Oracle n'applique ni au compte `SYS`, ni à une fonction de la base écrite en transaction autonome :
    prendre un compte sans droit d'écriture.
  - Le pilote est celui d'Oracle, encore en bêta : sa version est figée.
- ClickHouse : par son interface HTTP, port 8123, ou 8443 avec `jdbcUseSSL`. Lecture seule :
  `dbxoutput` est refusé. urbex demande `readonly=2`, mais donnez-lui un compte sans droit
  d'écriture ni fonctions de table (`url`, `file`). Ses dates et heures sont des instants :
  `timezone` ne sert qu'aux colonnes `Date`.
- `disabled = 1` ferme une connexion.
- `timezone` donne le fuseau des dates qui n'en portent pas (`timestamp`, `datetime`…). Il sert à dater
  les événements d'une entrée. Une colonne qui porte son fuseau (`timestamptz`, `datetimeoffset`) l'ignore.
- `localTimezoneConversionEnabled = true` rend en plus ces dates à l'heure du serveur dans `dbxquery`,
  `dbxlookup` et le texte des événements. Les conditions et les calculs sur ces colonnes se font alors
  dans urbex, sur les lignes lues : filtrer une grande table dans le texte de la requête, à l'heure de la base.
  Une telle colonne ne peut pas servir de clé à `dbxlookup`.
- `dbxoutput` écrit `_time` et `_indextime` à l'heure de la base. DB Connect ne documente pas ce point ; il
  dit aussi convertir les dates et les heures seules, ce qu'urbex ne fait pas : une date de naissance
  changerait de jour.
- `dbxquery` et `dbxlookup` ne peuvent rien écrire. Seul `dbxoutput` écrit, dans la table
  que désigne une sortie ; `readonly = true` l'interdit sur une connexion.
- Donner au compte de la base les seuls droits utiles : c'est lui qui limite ce que les
  recherches peuvent voir et changer.
- Sous Windows, écrire `127.0.0.1` plutôt que `localhost`, qui coûte 2 s par connexion.

Les rôles `admin`, `db_connect_admin` et `db_connect_user` se servent de toutes les
connexions. `metadata/local.meta` d'une application en décide autrement ; il faut pouvoir
lire la connexion **et** son identité :

```
[db_connections/boutique]
access = read : [ compta ], write : [ admin ]
[identities/lecteur]
access = read : [ compta ], write : [ admin ]
```

Une sortie sert à `dbxoutput`, une correspondance à `dbxlookup lookup=` :

```
# db_outputs.conf
[commandes]
connection = boutique
table_name = "public"."commandes"
customized_mappings = client:client_id:4,total:montant:3    # champ:colonne:type
using_upsert = true           # remplace la ligne de même clé
unique_key = client_id        # une colonne
batch_size = 1000             # lignes par transaction ; 0 par défaut : toutes
query_timeout = 30            # secondes ; 0 : sans limite

# db_lookups.conf
[clients]
connection = boutique
lookupSQL = SELECT * FROM clients
input_column_map = [{"name":"client","alias":"id"}]         # champ, colonne
output_column_map = [{"name":"nom","alias":"nom_client"}]   # colonne, champ
```

- `table_name` s'écrit comme dans la base, guillemets compris. Le type est sans effet : urbex
  le demande à la base.
- **Qui peut lire une sortie peut écrire dans sa table.** Par défaut, ce sont les trois rôles
  ci-dessus, comme dans DB Connect. `[db_outputs/commandes]` et `[db_lookups/clients]` de
  `local.meta` le restreignent.
- `scheduled`, `interval` et `search` sont sans effet : une sortie planifiée est une recherche
  planifiée qui finit par `dbxoutput`.

#### Lire une base à heures fixes

Une entrée de `db_inputs.conf` joue une requête et range chaque ligne dans un index :

```
# db_inputs.conf
[commandes]
connection = boutique
mode = rising                 # ou batch : toute la requête à chaque fois
query = SELECT * FROM commandes WHERE id > ? ORDER BY id
tail_rising_column_name = id
tail_rising_column_init_ckpt_value = {"value": "0"}
interval = 60                 # secondes, ou une expression cron
index = ventes
sourcetype = boutique:commandes
index_time_mode = dbColumn    # current par défaut : l'heure de lecture
input_timestamp_column_name = cree_le
```

- En mode `rising`, `?` reçoit la dernière valeur lue. La requête doit la comparer avec `>` et
  trier la colonne en croissant. **Choisir une colonne qui ne fait que croître, comme un
  identifiant** : une ligne validée après coup avec une valeur plus petite, ou une date égale à
  la dernière lue, ne serait jamais prise.
- La position est notée au plus tous les 10 000 lignes, une fois les événements à l'abri. Un
  arrêt brutal peut faire relire ces lignes, jamais en sauter. Elle est dans
  `modinputs/server/splunk_app_db_connect/<entrée>`, sous le dossier des données ; supprimer ce
  fichier, urbex arrêté, relit tout.
- Un événement s'écrit `2026-12-28 10:00:00.000, id="1", client="Léa"`. Une valeur nulle est omise.
- Une date sans fuseau est lue dans celui de la connexion, `timezone`, sinon du serveur. Une colonne de texte demande `input_timestamp_format`, écrit
  comme en Java (`yyyy-MM-dd HH:mm:ss`). Une date illisible vaut l'heure de lecture.
- `max_rows` borne chaque exécution, `query_timeout` vaut 30 s. En mode `batch`, tout le résultat
  passe en mémoire. Au redémarrage, une entrée attend la fin de son intervalle.
- Une requête ne peut rien écrire dans la base. Une erreur est écrite dans le journal du serveur, et
  l'entrée réessaie au tour suivant.
- `input_type = metric` et `mode = advanced` sont refusés.
- Le forwarder lit aussi ce fichier. Dans un cluster de recherche, ne le placer que sur un nœud :
  chacun lirait les mêmes lignes.
- Les clés suivent la documentation de DB Connect 4.4. Nous n'y avons trouvé ni la forme des événements,
  ni celle du fichier de position : urbex suit ses propres règles, non comparées à DB Connect.
- Les entrées ont été essayées sur PostgreSQL 16 et SQL Server 2022.

##### Compteurs cumulés : `delta_columns`

Une vue de gestion compte depuis le démarrage du serveur. urbex peut n'indexer que ce qu'elle a
gagné depuis la lecture d'avant. Ces deux clés sont propres à urbex ; DB Connect ne les a pas.

```
[attentes]
connection = production
mode = batch
query = SELECT (SELECT sqlserver_start_time FROM sys.dm_os_sys_info) AS started, \
    wait_type, wait_time_ms FROM sys.dm_os_wait_stats
delta_key = started, wait_type      # ce qui désigne un compteur
delta_columns = wait_time_ms        # ce qui compte
interval = 5
index = mssql
sourcetype = mssql:wait
```

- `delta_seconds` est ajouté : la durée exacte entre les deux lectures. Un débit est
  `wait_time_ms / delta_seconds`. Une ligne qui n'a pas bougé n'est pas indexée.
- Si un compteur recule, il a été remis à zéro : l'écart est alors ce qu'il a compté depuis. Un
  compteur nouveau vaut sa valeur entière.
- **La requête doit rendre tous ses compteurs à chaque fois** : un compteur absent puis revenu
  passerait pour nouveau. `max_rows` et `mode = rising` sont refusés pour cette raison.
- La première lecture après le démarrage d'urbex sert de repère et n'indexe rien, sauf avec
  `delta_first_read = index` : ses lignes gardent alors leur valeur entière, sans `delta_seconds`.
- Pour n'indexer chaque objet qu'une fois, un plan d'exécution par exemple, compter une constante :
  `SELECT …, 1 AS seen`, `delta_columns = seen` et `delta_first_read = index`.
- Une lecture ou une
  livraison manquée est rattrapée par l'écart suivant.
- Toutes les lignes d'une lecture en mode `batch` ont la même heure.

En dessous d'une minute d'intervalle, une entrée garde sa connexion ouverte entre deux lectures, et
SQL Server ne redécrit pas une requête inchangée. L'application `urbex_sqlserver`, dans les exemples
d'urbex-front, s'en sert pour relever un SQL Server chaque seconde.

#### Configurer les bases par l'API

Les routes `configs/conf-*` de Splunk servent pour trois fichiers : `conf-db_connections`,
`conf-identities` et `conf-db_inputs`. Un changement vaut aussitôt, sans redémarrage.

```
A=https://localhost:8089/servicesNS/nobody/splunk_app_db_connect
curl -k -u admin $A/configs/conf-identities -d name=lecteur -d username=bob -d password=secret
curl -k -u admin $A/configs/conf-db_connections/boutique -d disabled=1
curl -k -u admin -X DELETE $A/configs/conf-db_inputs/commandes
curl -k -u admin $A/db_connect/dbxproxy/connections/boutique/status    # ouvre la connexion
curl -k -u admin $A/db_connect/dbxproxy/inputs/commandes/status        # dernière exécution
```

- Un nouvel objet va dans `etc/apps/splunk_app_db_connect/local`, un objet existant reste dans son
  application.
- Créer et modifier demande `admin` ou `db_connect_admin`, sinon le droit `write` de
  `metadata/*.meta`. Il faut aussi pouvoir lire l'identité ou la connexion que l'on nomme.
- Le mot de passe est chiffré avant d'être écrit, et l'API ne rend que `********`.
- Une identité ou une connexion qui sert encore ne se supprime pas.
- Changer la connexion, le mode, la colonne croissante ou sa valeur de départ efface la position :
  la lecture repart de la valeur de départ. Supprimer l'entrée l'efface aussi.
- Ce n'est pas l'API de DB Connect, qui a ses propres routes et du JSON. Seul le chemin
  `…/connections/<nom>/status` lui ressemble ; la réponse est celle d'urbex.

### Adresses IP : `limits.conf`

`iplocation` lit une base de géolocalisation au format MMDB. Urbex n'en livre aucune : en
télécharger une (DB-IP City Lite, GeoLite2 City…) et respecter sa licence.

```
# limits.conf
[iplocation]
db_path = /opt/bases/ville.mmdb
```

Comme chez Splunk, `db_path` est un chemin absolu, sans variable. Sans lui, urbex lit
`$SPLUNK_HOME/share/dbip-city-lite.mmdb`. La base est chargée en mémoire au premier
`iplocation` et y reste ; la remplacer demande un redémarrage. Si elle manque, la commande
échoue et le message donne le chemin attendu.

## 10. Recherches et tableaux de bord

`savedsearches.conf` porte les recherches et les alertes : `search`,
`dispatch.earliest_time`, `dispatch.latest_time`, `enableSched`, `cron_schedule`,
`counttype`, `relation`, `quantity`, `alert_condition`, `alert.track`, `alert.severity`,
`alert.expires`, `alert.digest_mode`, `alert.suppress*`, `max_concurrent`, `dispatch.ttl`,
`action.*`, `disabled`. Les tableaux de bord sont les fichiers
`data/ui/views/*.xml`. L'API écrit dans `etc/users/<compte>/<app>/local`.

Partager une vue déplace son fichier dans `etc/apps/<app>/local` et écrit ses droits dans
`metadata/local.meta` :

```
[views/ventes]
access = read : [ * ], write : [ admin, power ]
export = system      # visible depuis toutes les applications ; none : la sienne seulement
owner = alice
```

`local.meta` passe avant `default.meta`, et une vue sans réglage suit `[views]`, puis `[]`.
Sans rien, tous les rôles lisent et `admin` écrit, avec `power` dans l'application `search`.
Le propriétaire garde l'écriture. Partager demande d'écrire dans l'application (`[]`).
Redevenue privée, une vue garde ses droits dans `etc/users/<compte>/<app>/metadata/local.meta`
pour le partage suivant.

### Application coupée

`[install] state = disabled`, dans le `app.conf` de l'application, la coupe comme sur Splunk : aucun de
ses fichiers n'est lu, ni ses vues, ni ses entrées, ni `appserver/static`. L'API et l'onglet
« Administration » d'urbex-front l'écrivent dans son `local/`.

### Menu et accueil d'une application

`data/ui/nav/default.xml` est le menu d'une application, au format de Splunk. urbex-front en fait un
onglet, avec ses pages. `metadata` (`[nav/default]`, puis `[]`) dit qui le voit.

`[general] default_namespace = mon_app`, dans `user-prefs.conf`, ouvre cette application à la connexion :
dans `apps/user-prefs/local` pour tous, ou pour un compte par `defaultApp` de
`/services/authentication/users/<compte>`. Absente ou coupée, c'est la recherche.

### Fichiers d'une app : `appserver/static`

`etc/apps/<app>/appserver/static/` contient le CSS, les images et les pages que citent les
tableaux de l'app. Ils se lisent à l'adresse de Splunk Web, sur le port de l'API :
`/static/app/<app>/<fichier>` ou `/en-US/static/app/<app>/<fichier>`. Comme sur Splunk,
**aucune session n'est demandée** : n'y mettre rien de secret. Un fichier modifié sert au
chargement suivant, sans redémarrage.

### 10.1 Actions des alertes

`alert_actions.conf` porte les réglages communs ; une recherche les remplace par
`action.<action>.<réglage>`.

```
# etc/system/local/alert_actions.conf
[email]
mailserver = smtp.exemple.org:587
use_tls = 1
auth_username = urbex
auth_password = secret
from = urbex@exemple.org
allowedDomainList = exemple.org
hostname = https://urbex.exemple.org
```

| Action | Réglages |
|---|---|
| `email` | `to`, `cc`, `bcc`, `subject`, `message.alert`, `message.report`, `sendresults`, `inline`, `format` (`table`, `raw`, `csv`), `sendcsv`, `content_type`, `priority`, `include.*`, `footer.text` |
| `webhook` | `param.url` ; `enable_allowlist` et `allowlist.<nom>` (expression régulière) limitent les adresses |
| `script` | `filename`, dans `bin/scripts` ou `etc/apps/<app>/bin/scripts` ; neuf arguments, aussi en `SPLUNK_ARG_0` à `SPLUNK_ARG_8` |
| `lookup` | `filename`, `append` |
| `populate_lookup` | `dest` |
| `summary_index` | `_name` (`summary` par défaut) ; les autres clés deviennent des champs |
| `logevent` | `param.event`, `param.index`, `param.host`, `param.source`, `param.sourcetype` |

- `auth_password` est chiffré au démarrage suivant. Ce compte ne sert qu'avec le
  `mailserver` de `alert_actions.conf`, pas avec celui qu'une recherche choisirait.
- `use_tls` passe par STARTTLS, `use_ssl` ouvre directement en TLS. urbex contrôle le
  certificat, contrairement à Splunk ; `sslRootCAPath` ajoute une autorité et
  `sslVerifyServerCert = false` retire le contrôle.
- Sans `hostname`, un message ne porte pas de lien.
- Une liste `allowlist` vide n'admet rien, alors que Splunk admet tout.
- Les pièces PDF et PNG, l'action `rss` et les résumés de métriques manquent.

Dans un message ou un paramètre, `$name$`, `$app$`, `$owner$`, `$description$`, `$search$`,
`$trigger_time$`, `$trigger_date$`, `$results_link$`, `$job.resultCount$`, `$job.sid$`,
`$server.serverName$` ou tout réglage de la recherche sont remplacés, ainsi que
`$result.<champ>$` pour le premier résultat. Une variable inconnue devient vide.

Une application déclare sa propre action :

```
# etc/apps/pager/default/alert_actions.conf
[pager]
is_custom = 1
payload_format = json
param.ton = bas
```

Le programme `etc/apps/pager/bin/pager.py` (ou `.sh`, `.bat`, `.exe`, ou celui
d'`alert.execute.cmd`) reçoit `--execute` et lit la description de l'alerte sur son entrée :
`search_name`, `sid`, `results_file`, `results_link`, `server_uri`, `session_key`,
`configuration`, `result`. Un code de sortie non nul est un échec ; au bout de `maxtime`
(5 min) le programme est arrêté. La forme XML, employée sans `payload_format`, n'a pas été
comparée à celle de Splunk.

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
sslRootCAPath = $SPLUNK_HOME/etc/auth/cacert.pem
```

| Clé | Effet |
|---|---|
| `uri` | indexeurs, servis tour à tour, 30 s chacun ; celui qui ne répond pas est écarté 30 s |
| `sslRootCAPath`, `sslVerifyServerCert` | autorité de l'indexeur et vérification ; à défaut, ceux de `server.conf` |
| `batchSize` | octets par envoi, 65536 par défaut |
| `batchTimeout` | attente d'un lot incomplet, 30 s par défaut |

Les entrées sont celles du § 6. Le forwarder n'avance dans un fichier qu'après l'accord
d'un indexeur : une panne ne perd rien. Un indexeur qui accepte un lot sans pouvoir
répondre le reçoit deux fois. Pour les ports et les scripts, seule la mémoire attend.

### Par le port des forwarders : `[tcpout]`

```
[tcpout]
defaultGroup = principal

[tcpout:principal]
server = idx1:9997, idx2:9997
useACK = true
```

L'indexeur est un Splunk ou un urbex qui ouvre `[splunktcp://9997]`. `[httpout]` l'emporte si
les deux sont là.

| Clé | Effet |
|---|---|
| `server` | indexeurs `hote:port`, servis tour à tour |
| `defaultGroup` | groupes servis ; chacun reçoit tout. Facultatif s'il n'y en a qu'un |
| `useACK` | `false` par défaut, comme Splunk. Avec `true`, la position d'un fichier attend l'accusé, et ce qui n'est pas accusé est renvoyé |
| `autoLBFrequency` | secondes passées sur un indexeur, 30 par défaut |
| `token` | jeton de `[splunktcptoken://]` |
| `useSSL`, `sslRootCAPath`, `sslVerifyServerCert`, `clientCert` | chiffrement ; la clé de `clientCert` n'est pas chiffrée. À défaut, la vérification est celle de `server.conf`, active : Splunk ne vérifie pas |

Sans `useACK`, une coupure peut perdre ce qui était en route. Un groupe en panne arrête tous
les autres. `compressed` est ignoré, `indexerDiscovery` refusé. Donner un `sourcetype` à chaque
entrée : Splunk range le reste sous `unknown`. Un événement Windows ou une ligne de base part
déjà découpé : les `TRANSFORMS` de l'indexeur ne s'y appliquent pas.

### Recevoir sa configuration : `deploymentclient.conf`

```
[deployment-client]

[target-broker:deploymentServer]
targetUri = serveur:8089
```

`urbex-forwarder` va chercher ses applications sur un serveur de déploiement, urbex ou Splunk, et
les pose dans `etc/apps`. Ce fichier suffit au premier démarrage : entrées et sorties peuvent
arriver ensuite. Seules les applications venues du serveur sont mises à jour ou retirées.

| Clé de `[deployment-client]` | Effet |
|---|---|
| `clientName` | nom présenté au serveur ; à défaut, le GUID |
| `phoneHomeIntervalInSecs` | secondes entre deux appels, 60 par défaut |
| `sslRootCAPath`, `sslVerifyServerCert` | autorité du serveur et vérification ; à défaut, ceux de `server.conf` |
| `disabled` | `1` : n'appelle pas |

Un serveur Splunk 10 exige une signature qu'`urbex-forwarder` ne sait pas faire. Il faut y poser, dans
`restmap.conf`, `requireAuthentication = false` sous `[broker:broker]` et `[streams:deployment]` :
toute machine qui joint le port peut alors lire les applications.

### Distribuer : `serverclass.conf`

```
[global]
disabled = 0

[serverClass:web]
whitelist.0 = web-*
blacklist.0 = web-test*
machineTypesFilter = linux-*

[serverClass:web:app:nginx]
restartSplunkd = true
```

Les applications sont des dossiers de `etc/deployment-apps`. Les clients sont des forwarders de Splunk
ou `urbex-forwarder`. Sans classe, le serveur ne répond à aucun client.

| Clé | Effet |
|---|---|
| `whitelist.<n>`, `blacklist.<n>` | nom de client, adresse, nom DNS, nom d'hôte ou GUID ; `*` remplace n'importe quel texte. Aussi `.from_pathname` |
| `machineTypesFilter` | systèmes, comme `linux-x86_64` ou `windows-*` |
| `restartSplunkd` | redémarre le forwarder après un changement ; `false` par défaut |
| `stateOnClient` | `enabled`, `disabled` ou `noop` |
| `excludeFromUpdate` | chemins laissés tels quels à une mise à jour : `$app_root$/local` |
| `repositoryLocation` | autre dossier que `etc/deployment-apps` |

Une clé se donne dans `[global]`, dans la classe ou pour l'application ; la plus précise gagne. Le
fichier et les applications se relisent sans redémarrer : `POST /services/deployment/server/config/_reload`.
Un fichier refusé laisse l'ancien en place. `appFile` est refusé.

## 12. Ligne de commande

```bash
urbex                       # sans installation, voir operations.md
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
| `curl` refuse le certificat | `--cacert $SPLUNK_HOME/etc/auth/cacert.pem` |
| Un nœud ou un forwarder refuse le certificat | même `cacert.pem` des deux côtés, nom présent dans `server.pem` |
| La collecte ne répond pas | `[http] disabled = 0`, port 8088 |
| Un champ manque | `urbex btool props list <sourcetype>`, puis redémarrer |
| Mauvais découpage ou mauvaise date | `props.conf` **de l'indexeur**, puis recharger les données |
| Une machine n'apparaît pas dans les clients | une classe existe, `targetUri` vise le port de gestion, et le journal du forwarder |
| Une application distribuée reste sans effet | `restartSplunkd` ; et une autre application du forwarder qui donne la même clé dans `local` |
| Le forwarder semble lent | `batchTimeout` : un petit lot attend 30 s |
