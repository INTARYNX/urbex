# Urbex

[![CI](https://github.com/INTARYNX/urbex/actions/workflows/ci.yml/badge.svg)](https://github.com/INTARYNX/urbex/actions/workflows/ci.yml)

**Explore everything. Understand anything.**

Clone de Splunk Enterprise ecrit en Rust, avec **Tantivy** comme moteur d'index.

Objectif : reproduire les comportements observables de Splunk — ingestion
pipelinee avec contre-pression, index inverse par tokens, schema determine a la
recherche, langage de requete en tubes, execution distribuee, controle d'acces par
roles, journal d'audit — sans reutiliser ni le code ni les formats binaires de
l'original.

## Etat du projet

Urbex reprend les fichiers et les routes de Splunk Enterprise 10, et son langage,
UPL, est compatible avec le SPL. Les comportements sont releves sur un vrai Splunk,
puis testes (285 tests).

| Domaine | Etat |
|---|---|
| Langage UPL | 2 200 recherches identiques a Splunk sur 2 217 |
| Bases de donnees externes | `dbxquery`, traduit en SQL, `dbxlookup` et `dbxoutput` ; PostgreSQL, SQL Server, Oracle |
| Fichiers `.conf`, tags, eventtypes, data models | formats de Splunk |
| API REST, jobs, alertes, collecte HEC | routes et reponses de Splunk, sous-ensemble |
| Comptes et roles, index et filtres par role, audit dans `_audit` | fait |
| Entrees | fichiers, `batch`, TCP, UDP, scripts, HEC avec accuses de reception |
| Forwarder | memes entrees, envoie en HEC vers urbex ou Splunk |
| Recherche distribuee, cluster manager / pairs / search head | fait, protocole propre a urbex |
| Serveur MCP | en plus de Splunk |
| Interface web | autre depot, logeable dans le programme |

## Architecture

Les roles sont ceux de Splunk :

| Role | Travail |
|---|---|
| forwarder | lit des fichiers et envoie le texte brut |
| indexeur | decoupe, horodate, stocke, replique |
| search head | extrait les champs, applique tags et modeles, calcule, alerte |
| manager | coordonne les pairs, sans detenir de donnees |

```
crates/urbex-core/           bibliotheque
  src/ingest.rs              indexation : decoupage, horodatage, routage
  src/index.rs               buckets Tantivy, cycle hot/warm/cold/frozen
  src/cluster.rs             battements, placement et copie des buckets
  src/connaissances.rs       props, transforms, eventtypes, tags, modeles
  src/datamodel.rs           data models de Splunk
  src/config.rs              lecture des .conf et precedence
  src/auth.rs, audit.rs      comptes, roles, journal
  src/langage/               moteur UPL

crates/urbex/                indexeur, search head ou manager
  src/main.rs                ligne de commande
  src/rest.rs, api.rs        forme des reponses, routes d'administration
  src/recherche.rs, jobs.rs  recherches et resultats
  src/objets.rs, alertes.rs  recherches sauvegardees, vues, planificateur
  src/hec.rs                 collecte HTTP
  src/noeud.rs               recherche distribuee et cluster

crates/urbex-forwarder/      forwarder
crates/urbex-mcp/            serveur MCP (JSON-RPC 2.0 sur stdio)
```

### Modele d'index

Un index Splunk = un repertoire de buckets. Chaque bucket est un index Tantivy
complet (donc un repertoire autonome), ce qui permet de le router, le
compresser ou le deplacer independamment.

| Etat | Repertoire | Interrogeable |
|---|---|---|
| hot | `db/hot_v1_N` | oui (ecriture active) |
| warm | `db/<debut>_<fin>_<guid>` | oui |
| cold | `colddb/…` | oui |
| frozen | `coldToFrozenDir`, sinon supprime | non |

Schema tantivy :

| Champ | Type | Role |
|---|---|---|
| `_time` | i64 (fast + stored) | horodatage, filtre temporel |
| `host`, `source`, `sourcetype` | texte entier (fast + stored) | metadonnees indexees exactement |
| `_all` | texte | les mots de l'evenement |
| `_raw` | texte stored | evenement brut, relecture au post-filtrage |
| `_fields` | texte stored (JSON) | champs indexes (HEC, `WRITE_META`) |
| `_valeurs` | texte entier | valeurs que le texte n'ecrit pas ainsi |

La recherche construit un predicat « lispy » : AND des tokens de la requete,
puis relecture des evenements et filtrage fin sur l'evenement brut. Elle les lit
par pages, du plus recent au plus ancien, et calcule `stats` ou `timechart` au fil
de la lecture, sur tous les coeurs.

## Langage UPL

UPL (Urbex Pipeline Language) enchaine des commandes separees par `|`. Il est
compatible avec le SPL de Splunk : sur un corpus de 2 217 recherches
jouees sur un vrai Splunk 10.9, 2 200 reponses sont identiques. Les commandes, les ecarts connus et la methode de mesure sont dans
[docs/langage.md](docs/langage.md).

## Sans installation

**Telecharger** : [versions publiees](https://github.com/INTARYNX/urbex/releases), pour Windows, Linux et
macOS. Elles ne sont pas encore signees : voir [Code signing policy](docs/code-signing.md).

Un seul programme : on le lance, le navigateur s'ouvre deja connecte. On y depose un
journal, un CSV ou un JSON, et on cherche. Reglages et donnees vont dans `urbex-data`,
a cote ; supprimer ce dossier efface tout. Les ports pris sont remplaces. Pour le construire :

```bash
(cd ../urbex-front/web && npm ci && npm run build)
URBEX_FRONT=$(realpath ../urbex-front/web/dist) cargo build --release -p urbex
./target/release/urbex          # ou un double-clic
```

Sous Git Bash, `URBEX_FRONT` s'ecrit avec le lecteur : `D:/git/urbex-front/web/dist`.
Le reste s'ajoute par des applications : `examples/urbex_sqlserver` d'urbex-front
surveille SQL Server. Details dans [operations.md](docs/operations.md).

## Demarrer

Aucun compte n'est livre : `user-seed.conf` cree le premier.

```bash
cargo build --release
export SPLUNK_HOME=$PWD/essai SPLUNK_DB=$PWD/essai/var/lib/splunk
mkdir -p essai/etc/system/local && cp -r etc essai/
printf '[user_info]\nUSERNAME = admin\nPASSWORD = motdepasse\n' \
  > essai/etc/system/local/user-seed.conf

./target/release/urbex add oneshot tests/data/access.log -sourcetype access_combined
./target/release/urbex search 'index=main | stats count by status'
./target/release/urbex start
```

L'API ecoute en HTTPS sur `127.0.0.1:8089`, avec un certificat cree au premier
demarrage :

```bash
curl --cacert essai/etc/auth/cacert.pem -u admin:motdepasse \
  https://127.0.0.1:8089/services/search/jobs/export \
  -d output_mode=json --data-urlencode 'search=search index=main | stats count'
```

La collecte HTTP (port 8088) s'ouvre dans `inputs.conf`.

## Forwarder

`inputs.conf` dit quoi lire, `outputs.conf` ou envoyer :

```
[monitor:///var/log/nginx/*.log]
sourcetype = access_combined

[httpout]
httpEventCollectorToken = <jeton>
uri = https://indexeur:8088
sslRootCAPath = $SPLUNK_HOME/etc/auth/cacert.pem
```

`urbex-forwarder start` n'avance dans un fichier qu'apres l'accord de l'indexeur.
`cacert.pem` est celui de l'indexeur, a copier. `[tcpout]` envoie au port des forwarders
d'un Splunk ou d'un urbex, et urbex recoit les forwarders de Splunk (`[splunktcp://9997]`).

Un serveur urbex distribue aussi leur configuration aux forwarders, ceux de Splunk compris :
voir [docs/operations.md](docs/operations.md#distribuer-la-configuration).

## Serveur MCP

```bash
./target/release/urbex-mcp --data ./essai/var/lib/splunk --etc ./essai/etc
```

Il donne a un assistant la recherche, les index, les champs, les tags, les data models
et les recherches sauvegardees, en lecture. Detail :
[crates/urbex-mcp/README.md](crates/urbex-mcp/README.md).

## Divergences

- Les echanges entre noeuds sont propres a urbex : pas de cluster mixte avec Splunk.
- Un bucket hot n'est copie aux autres pairs qu'une fois ferme.
- `sslVerifyServerCert` vaut `true` par defaut, `false` chez Splunk.
- `rest` interroge le search head seul, pas ses indexeurs.

La liste complete est dans [docs/etat-du-projet.md](docs/etat-du-projet.md).

## Documentation

- [docs/configuration.md](docs/configuration.md) — les fichiers et les cles appliquees
- [docs/api.md](docs/api.md) — l'API REST et la collecte HTTP
- [docs/operations.md](docs/operations.md) — roles, cluster, forwarder, audit
- [docs/langage.md](docs/langage.md) — le langage UPL : commandes, mesure contre Splunk, ecarts
- [docs/architecture.md](docs/architecture.md) — index, indexation, recherche, cluster
- [docs/etat-du-projet.md](docs/etat-du-projet.md) — ce qui manque, reprise en local

## Licences et propriete intellectuelle

Le code de ce depot est distribue sous **licence MIT** (voir [LICENSE](LICENSE)).

Le code de ce depot est propre : il n'utilise ni le code ni les formats
binaires de Splunk. Les brevets de Splunk (plus de 1000 revendiques) couvrent
notamment la generation d'index inverse pilotee par la requete ; l'index
inverse employe ici est une implementation generique, a verifier avec un
conseil PI avant toute exploitation. « Splunk » et « SPL » restent des
marques de leur proprietaire : ce projet n'y est pas lie, et son langage s'appelle
UPL.
