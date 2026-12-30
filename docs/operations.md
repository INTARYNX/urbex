# Exploitation et déploiement

## 1. Les rôles

| Rôle | Ce qu'il fait | Ce qu'il ne fait pas |
|---|---|---|
| **Forwarder** | lit des fichiers, envoie le texte brut | ni découpage, ni date, ni champs |
| **Indexeur** | découpe, horodate, stocke, réplique, rend les événements cherchés | n'extrait pas de champs à l'indexation |
| **Search head** | connaît champs, tags, modèles, alertes ; interroge les indexeurs et calcule | ne reçoit pas de données |
| **Manager** | suit les pairs et décide des copies | ne détient aucune donnée |

`urbex` joue les trois derniers rôles selon `server.conf` ; `urbex-forwarder` est à
part. Un nœud seul (`mode = disabled`) est à la fois indexeur et search head.

```
 forwarders ──HEC──▶ indexeurs (pairs) ◀──recherches── search head ◀── utilisateurs
                          │   ▲                            │
                 annonces │   │ consignes                  │ liste des pairs
                          ▼   │                            ▼
                         manager ◀─────────────────────────┘
```

## 2. Un nœud seul

```bash
export SPLUNK_HOME=/opt/urbex SPLUNK_DB=/opt/urbex/var/lib/splunk
mkdir -p $SPLUNK_HOME/etc/system/local && cp -r etc $SPLUNK_HOME/
cat > $SPLUNK_HOME/etc/system/local/user-seed.conf <<'CONF'
[user_info]
USERNAME = admin
PASSWORD = un-mot-de-passe
CONF
urbex start
```

Le premier démarrage crée une autorité et un certificat dans `etc/auth` : l'API est en
HTTPS. Pour écouter ailleurs que sur `127.0.0.1`, changer `mgmtHostPort`, supprimer
`server.pem` s'il existe déjà et redémarrer : il est refait avec la nouvelle adresse.
Donner `cacert.pem` aux clients, jamais `ca.pem`.

### Sans installation : `urbex portable`

C'est aussi ce que fait `urbex` sans argument, donc un double-clic. Il faut un programme
construit avec le front (voir le [README](../README.md)).

```bash
urbex portable --dir /chemin/du/dossier --no-browser
```

- Tout est dans `urbex-data`, à côté du programme, ou dans `--dir` : `etc` et
  `var/lib/splunk`. Le dossier se copie sur une autre machine, urbex arrêté.
- Le navigateur s'ouvre connecté en administrateur, par un lien valable une minute et une
  fois. Relancer le programme rouvre la page sans démarrer un second urbex. La session
  dure sept jours sans usage, ou jusqu'à l'arrêt d'urbex.
- Le mot de passe du compte `admin` est tiré au hasard et n'est écrit nulle part. Pour se
  connecter autrement, en choisir un dans Administration, Comptes.
- Qui peut lire le dossier peut ouvrir une session : `var/run/urbex/portable.json`
  contient la clé des liens.
- Front et API n'écoutent que sur ce poste. Si 8000 ou 8089 est pris, urbex prend le port
  libre suivant ; un redémarrage demandé depuis Administration garde les mêmes.
- `etc/system/default` est réécrit à chaque version ; ses propres réglages vont dans
  `local`.
- Fermer la fenêtre ou Ctrl+C arrête urbex. Avec `--no-browser`, il démarre sans ouvrir de
  page.

## 3. Recherche distribuée sans cluster

Sur le search head :

```
# distsearch.conf
[distributedSearch]
servers = https://idx1:8089, https://idx2:8089
```

Search head et indexeurs partagent `[clustering] pass4SymmKey` dans `server.conf`.
Splunk utilise ici un échange de clés, qu'urbex n'a pas.

Les nœuds vérifient leurs certificats entre eux : copier `etc/auth/ca.pem` et
`cacert.pem` du premier nœud sur les autres avant leur premier démarrage. Le même
réglage vaut pour un cluster.

Le search head calcule tout : les indexeurs rendent les événements de la période, des
index et des mots cherchés. Un indexeur muet n'arrête pas la recherche ; le job porte
un avertissement et son résultat est partiel.

## 4. Cluster d'indexeurs

```
# manager
[clustering]
mode = manager
replication_factor = 3
search_factor = 2
pass4SymmKey = secret

# chaque indexeur
[clustering]
mode = peer
manager_uri = https://manager:8089
pass4SymmKey = secret

# search head
[clustering]
mode = searchhead
manager_uri = https://manager:8089
pass4SymmKey = secret
```

- `replication_factor` compte toutes les copies d'un bucket, original compris. Il faut
  au moins autant de pairs.
- Chaque pair annonce ses buckets au manager toutes les `heartbeat_period` secondes et
  reçoit les copies à faire. Après `heartbeat_timeout` secondes de silence, il est
  réputé absent et ses copies sont refaites ailleurs.
- Une seule copie de chaque bucket répond aux recherches, les autres attendent.
- `register_search_address` donne l'adresse à annoncer si `mgmtHostPort` écoute
  partout.
- Les anciens noms `master`, `slave` et `master_uri` sont acceptés.

Limites :

- **Un bucket hot n'est pas copié** : Splunk réplique au fil de l'eau, urbex à la
  fermeture du bucket. Perdre un pair perd son bucket hot. Un pair ferme les siens à
  chaque démarrage ; `roll-hot-buckets` le fait à la demande.
- `search_factor` est lu mais toute copie est cherchable.
- Juste après un redémarrage du manager, des événements peuvent compter deux fois, le
  temps que tous les pairs se soient annoncés.
- Il n'y a qu'un manager. Sans lui, les recherches continuent sur les derniers pairs
  connus.

État : `GET /services/cluster/manager/peers` sur le manager,
`GET /services/search/distributed/peers` sur le search head.

## 5. Forwarder

```bash
SPLUNK_HOME=/opt/urbexforwarder urbex-forwarder start
```

Il envoie vers la collecte HTTP d'urbex **ou de Splunk**. La position de lecture de
chaque fichier est gardée dans `$SPLUNK_HOME/var/lib/splunk/fishbucket` et n'avance
qu'après l'accord de l'indexeur : une panne ne perd rien, mais un arrêt entre l'accord
et l'écriture de la position peut renvoyer un lot. Les fichiers eux-mêmes servent de
file d'attente ; un fichier supprimé avant d'être lu est perdu. Une rotation par
renommage est suivie. Les ports et les scripts n'ont pas cette réserve : pendant une
panne, un émetteur TCP ou un script attend, et les messages UDP en trop sont perdus.

Un serveur urbex lit les mêmes entrées. Là, une position avance dès que l'événement est
dans la file de l'indexeur : un arrêt brutal, avant l'enregistrement suivant de l'index
(une fois par minute), peut perdre les derniers événements lus. Un arrêt normal n'en perd pas.

Le forwarder vérifie le certificat de l'indexeur : copier son `etc/auth/cacert.pem` et
le donner dans `sslRootCAPath`.

### Voir les forwarders

Toutes les 30 s, chaque `urbex-forwarder` envoie dans `_internal` la ligne que Splunk écrit pour ses
propres forwarders. La même recherche les montre sur urbex et sur Splunk, tous ensemble :

```
search index=_internal group=tcpin_connections fwdType=* | stats latest(_time) latest(sourceIp) latest(version) sum(kb) by hostname
```

- `hostname` est le `serverName` de `server.conf` ; `guid`, tiré au premier démarrage, est gardé dans
  `etc/instance.cfg`. Copier une installation sans effacer ce fichier fait passer deux machines pour une.
- `kb` compte ce que l'indexeur a accepté ; `connectionType=http` distingue ces lignes de celles de Splunk.
- `sourceIp` est l'adresse que la machine se connaît : derrière une traduction d'adresses, c'est la privée.
- Un jeton limité à certains index doit permettre aussi `_internal`. Sinon les données passent, mais la
  machine reste invisible, et son journal le dit une fois.

Urbex-front montre cette liste, et prépare les fichiers d'une nouvelle machine.

### Distribuer la configuration

Un serveur urbex donne leurs applications aux forwarders, ceux de Splunk comme `urbex-forwarder` :

1. Sur le serveur, poser l'application dans `etc/deployment-apps` et créer une classe
   ([configuration.md](configuration.md#distribuer--serverclassconf)), à la main ou dans Urbex-front.
2. Sur la machine, écrire `deploymentclient.conf`
   ([configuration.md](configuration.md#recevoir-sa-configuration--deploymentclientconf)), puis redémarrer.
3. Suivre l'installation : `GET /services/deployment/server/clients`, ou Urbex-front.

- **Le protocole n'a pas de compte.** Qui joint le port de gestion peut se donner le nom d'une machine et
  lire ses applications, jetons compris. Limiter ce port par le pare-feu. Urbex ne vérifie pas la
  signature de Splunk 10 : si `pass4SymmKey` est posé dans `[deployment]` de `server.conf`, il ne distribue rien.
- Une application peut contenir des scripts : le droit `edit_deployment_server` permet d'exécuter un
  programme sur toutes les machines.
- Supprimer une classe, ou en retirer une machine, retire ses applications de la machine.
- La liste des machines est gardée dans `$SPLUNK_DB`, sous `deployment/clients.json`.

## 6. Alertes

Le search head joue les recherches planifiées une fois par minute au plus, avec les
droits de leur propriétaire. Un cron manqué pendant un arrêt n'est pas rattrapé, et une
recherche est sautée si la précédente tourne encore (`max_concurrent`). Voir
[api.md](api.md) pour la création et les conditions,
[configuration.md](configuration.md#101-actions-des-alertes) pour les actions.

Chaque action laisse une trace, avec l'erreur en cas d'échec :

```
search index=_audit action=alert_action info=failed | table _time ss_name alert_action error
```

## 7. Audit et supervision

Connexions, recherches et refus sont des événements de l'index `_audit`, réservé par
défaut au rôle `admin` :

```
search index=_audit action=search | stats count by user
search index=_audit info=denied | table _time user capability
```

`GET /services/data/indexes` donne la taille et le nombre d'événements de chaque index.
Les traces du serveur vont sur stderr ; `_internal`, gardé 30 jours, ne
reçoit que les nouvelles des forwarders.

## 8. Serveur MCP

`urbex-mcp` donne à un assistant un accès en lecture aux index locaux. Il lit les mêmes
fichiers que le serveur et n'applique pas les rôles : qui peut le lancer peut tout lire.
Voir [crates/urbex-mcp/README.md](../crates/urbex-mcp/README.md).

## 9. Bonnes pratiques

- Sauvegarder `etc` (certificats, comptes, recherches, tableaux de bord) et `$SPLUNK_DB`.
- Poser `coldToFrozenDir` si les données gelées doivent être gardées.
- Un bucket gelé remis dans `thaweddb` redevient cherchable au redémarrage.
- Borner les recherches dans le temps : tout ce qui n'est pas réduit au fil de la lecture
  se limite à 500 000 lignes, avec un avertissement (voir [langage.md](langage.md)).
