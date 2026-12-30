# UPL, le langage de requête

UPL (*Urbex Pipeline Language*) enchaîne des commandes séparées par `|` : chacune
reçoit les lignes de la précédente. Il est compatible avec le SPL, le langage de
Splunk, et n'y ajoute rien.

Toutes les recherches passent par le
module `urbex-core/src/langage/` : API, recherches planifiées, ligne de
commande et serveur MCP. Il vise les réponses de Splunk : mêmes lignes, mêmes
colonnes dans le même ordre, mêmes arrondis, mêmes refus.

## Comment c'est mesuré

Le dossier `compat/` contient :

| Fichier | Contenu |
|---|---|
| `donnees.jsonl` | 240 événements synthétiques, sur une journée |
| `corpus.txt` | 2 217 recherches |
| `reference.json` | la réponse de Splunk 10.9.0.3 à chacune ; **hors du dépôt**, à produire localement |
| `ecarts.txt` | les 17 recherches dont l'écart est connu, avec la raison |
| `enregistrer.mjs` | rejoue le corpus sur un Splunk et met `reference.json` à jour |

`cargo test -p urbex-core --test comparaison_splunk` rejoue le corpus sans
Splunk, à partir de `reference.json`. Si ce fichier manque, le test passe sans
rien comparer. Sinon il échoue si une recherche hors de `ecarts.txt` diffère, ou si un écart
listé a disparu. `COMPAT_RAPPORT=rapport.txt` écrit le détail.

2 200 réponses sur 2 217 sont identiques. Ce score est obtenu après correction :
sur des recherches que le moteur n'avait jamais vues, le premier passage a
donné 283 sur 316, puis 135 sur 141 après une première série de corrections.
Une recherche courante a donc de bonnes chances d'être exacte, sans garantie.

Pour produire `reference.json` la première fois, il faut un Splunk et son jeton
HEC : `SPLUNK_PASSWORD=... SPLUNK_HEC_TOKEN=... node compat/enregistrer.mjs
--charger`. L'option crée l'index `splcompat` et y charge les données.

Pour ajouter un cas, l'écrire dans `corpus.txt` puis lancer
`SPLUNK_PASSWORD=... node compat/enregistrer.mjs` : seules les recherches
nouvelles sont jouées.

Les différences suivantes ne sont pas comptées comme des écarts :

- les champs internes de Splunk (`_cd`, `_bkt`, `punct`, `splunk_server`…) ;
- le texte des messages d'erreur : seul le refus est comparé ;
- les moyennes et écarts-types, comparés à 10⁻⁹ près ;
- les champs extraits d'une recherche d'événements : Splunk ne rend que ceux
  que la recherche cite, urbex les rend tous.

## Commandes

Prises en charge : `abstract` `accum` `addcoltotals` `addinfo` `addtotals`
`anomalydetection` `append` `appendcols` `appendpipe` `autoregress` `bin` (`bucket`,
`discretize`) `chart` `cluster` `collect` `contingency` `convert` `correlate` `datamodel`
`dbinspect` `dbxlookup` `dbxoutput` `dbxquery` `dedup`
`delta` `eval` `eventcount` `eventstats` `extract` (`kv`) `fieldformat`
`fields` `fieldsummary` `filldown` `fillnull` `foreach` `format` `gentimes` `geostats`
`head` `highlight` `iconify` `inputlookup` `iplocation` `join` `kmeans` `loadjob` `lookup`
`makecontinuous` `makemv` `makeresults` `map` `mcatalog` `metadata` `mstats` `multikv`
`multisearch` `mvcombine` `mvexpand` `nomv` `outlier` `outputlookup` `pivot` `predict`
`rangemap` `rare` `regex` `rename`
`replace` `rest` `return` `reverse` `rex` `savedsearch` `search` `selfjoin` `set` `sort` `spath`
`stats` `strcat` `streamstats` `table` `tags` `tail` `timechart` `timewrap`
`top` `transaction` `transpose` `trendline` `tstats` `union` `untable` `where`
`xmlkv` `xpath` `xyseries`.

Vérifiées par des tests locaux, et non contre Splunk : `lookup`,
`inputlookup`, `outputlookup`. De `collect`, seul le texte écrit est comparé, en
`testmode=true`. Écrites d'après la documentation,
sans cas dans le corpus : `xmlkv`, `highlight`, `abstract`.

Particularités :

- `sistats`, `sichart`, `sitimechart`, `sitop`, `sirare` et `tstats
  prestats=t` laissent passer les événements. La commande finale donne le bon
  résultat, mais les champs intermédiaires `psrsvd_*` n'existent pas.
- `tstats` et `metadata` lisent des comptes dans l'index quand le résultat ne dépend que
  des métadonnées et du temps, sinon les événements ; jamais de résumés. `stats`, `chart`,
  `timechart`, `top` et `rare` font de même juste après la recherche.
- `predict` offre `LL`, `LLT`, `LLP` et `LLP5` (par défaut), avec toutes les options. Comme
  chez Splunk, une option vaut pour les champs qui la précèdent, pas pour les suivants.
  `LLB` et `BiLL` sont refusés : leur calcul n'a pas pu être retrouvé. La recherche du
  paramètre dépend du dernier chiffre des nombres : sur 180 séries tirées au hasard, 174
  sont identiques sous Windows, et les autres s'écartent de 10⁻⁷ à 10⁻⁴ en relatif.
- Dans une fonction, les guillemets d'un champ ne vont pas dans le nom de la colonne :
  `dc("mon champ")` et `dc(mon champ)` donnent `dc(mon champ)`. Des apostrophes font partie du nom.
- `highlight`, `iconify` et `abstract` ne changent rien aux données.
- `datamodel`, `from datamodel:` et `tstats … from datamodel=` lisent les modèles de
  Splunk et nomment les champs `Racine.Fils.champ`. Leur comportement a été relevé
  sur Splunk avec deux modèles d'essai, hors du corpus. L'accélération est décrite dans
  [configuration.md](configuration.md#accélération).
- `dbinspect` décrit les buckets d'urbex, un par indexeur et par copie de cluster ; ils
  sont numérotés à partir de 1. Sans `index=`, il lit `main` ; `index=*` couvre aussi les
  index internes. Un index interdit au rôle n'apparaît pas, mais `srchFilter` ne
  s'applique pas aux nombres rendus. `rawSize` manque, car urbex ne garde pas la taille
  brute ; `tsidxState` vaut toujours `full` ; `corruptReason` n'est rempli que par
  `corruptonly=t`, qui vérifie les sommes de contrôle. Avec `span=`, comme chez Splunk,
  seul le premier index est montré. Au-delà de 50000 tranches, urbex refuse.
- `pivot` est traduit en `stats`, `chart` ou `timechart`, comme chez Splunk, défauts
  compris : `SORT` ne trie plus rien après un `SPLITCOL`, et `LIMIT` s'applique avant
  les champs calculés du modèle. Relevé hors du corpus, sur une heure de `_audit` et le
  modèle `internal_audit_logs` : 273 pivots identiques sur 279, refus compris. Les
  écarts viennent des dates, qu'urbex garde à la milliseconde, de l'ordre dans lequel
  Splunk rend ses événements, et des filtres à décimales (`FILTER duree > 0.1`), que
  Splunk compare comme du texte. Les champs de type `ipv4` sont traités comme du texte
  et les objets `BaseSearch` sont acceptés, sans vérification sur Splunk.
- `mstats` et `mcatalog` lisent les index de métriques (`datatype = metric`), que les
  autres recherches ignorent, sauf `eventcount` et `dbinspect`. Ils demandent un
  `index=`, sauf si le rôle a un index de métriques par défaut. Comme chez Splunk, la
  casse compte dans leur `where`, et `!=` y garde les mesures sans le champ, sauf
  devant un nombre. Relevé hors du corpus sur dix minutes de `_metrics` : 205 recherches
  sur 215 identiques, refus compris. Les limites :
  - `rate_avg` et `rate_sum` sont refusés ;
  - `chart=t` calcule aussi `rate`, alors que Splunk ne rend alors aucune ligne ;
  - `prestats=t` rend les mesures, sans champs `psrsvd_*` ; la commande finale donne le
    bon résultat ;
  - un même calcul demandé deux fois garde ses deux colonnes, alors que Splunk vide la
    première ;
  - `earliest` et `latest` peuvent choisir une autre valeur que Splunk quand plusieurs
    séries ont une mesure à la même heure ;
  - `search` sur un index de métriques ne rend rien, sans le message de Splunk ;
  - les mesures ne viennent que du HEC : ni statsd, ni collectd, ni conversion de
    journaux, ni cumuls (`rollup`).
- `tags` et les champs `tag`, `tag::<champ>` et `eventtype` suivent aussi des relevés
  hors du corpus.
- `iplocation` lit une base MMDB qu'urbex ne livre pas
  ([configuration.md](configuration.md)). Comparée à Splunk hors du corpus, avec la même
  base. Une adresse inconnue, invalide ou multivaluée ne reçoit aucun champ ; les colonnes
  restées vides n'apparaissent que si l'ordre des colonnes est déjà fixé, par exemple après
  `table`, alors que Splunk les montre toujours. `userdb=` n'existe pas dans Splunk 10.9 :
  il le prend pour le nom du champ, et urbex aussi.
- `geostats` reproduit deux singularités de Splunk : `locallimit` est sans effet, et
  `OTHER` contient la valeur de la dernière série écartée, pas leur total. Avec `by`, un
  alias qui n'est pas un nom de fonction peut être refusé (`count as total by x`). Les clés
  `[geostats]` de `limits.conf` ne sont pas lues.
- `kmeans` tire ses centres de départ au hasard, comme Splunk, mais toujours les mêmes :
  le numéro des groupes ne correspond donc pas à celui de Splunk, et sans `reps` élevé la
  partition peut différer aussi. La comparaison porte sur les groupes, pas sur leur numéro.
- `xpath` refuse l'axe `namespace`.
- `anomalydetection` traite toutes les lignes reçues, alors que Splunk s'arrête aux
  50 000 premières.

Absentes, avec une erreur explicite : `erex`, `sendemail`, `mpreview`, `mcollect`, et les
autres commandes rares.

`erex` reste absente à dessein. Splunk choisit l'expression parmi des candidates selon des
règles qu'il ne documente pas, et celle qu'il retient n'extrait pas toujours l'exemple
donné : une expression différente rendrait d'autres valeurs sans prévenir. `rex` la
remplace.

## Macros et recherches réutilisées

- `` `nom` `` et `` `nom(a, b)` `` sont remplacés par la définition de `macros.conf`
  avant l'analyse : arguments `$x$`, `validation`, `iseval`, macros imbriquées jusqu'à
  100 niveaux. Une macro se crée aussi par l'API (`data/macros`).
- `savedsearch <nom> [champ=valeur]` joue une recherche sauvegardée et remplace ses
  `$champ$`. Sa période (`dispatch.*`) sert quand la recherche appelante n'en donne pas.
- `loadjob <sid>` relit un job présent ; `loadjob savedsearch="compte:app:nom"` relit la
  dernière exécution **planifiée**, comme chez Splunk.
- `rest <route>` lit l'API avec les droits du compte, sur le search head seul : ses
  indexeurs ne sont pas interrogés. `rest … search="title=…"` filtre, alors que Splunk
  ne rend rien.

Le serveur MCP et la ligne de commande développent les macros. `rest` et `loadjob`
demandent le serveur, et `savedsearch` n'existe pas dans le serveur MCP.

## À savoir

- Un commentaire entre triples accents graves peut se placer partout, sauf dans une chaîne,
  où les accents graves restent du texte. Un commentaire non fermé est refusé.
- Sans `index=`, la recherche se limite aux index par défaut du rôle
  (`srchIndexesDefault`). `index=*` exclut les index internes.
- `srchFilter` restreint toutes les lectures du rôle, sauf `eventcount`, comme chez
  Splunk.
- L'API exige la commande : `search index=main`. La ligne de commande, les recherches
  sauvegardées et le serveur MCP ajoutent `search` quand il manque.
- L'extraction automatique respecte les blocs : `[a=1, b=2]` donne `b=2`, et
  `k=[x y]` donne `k=[x y]`.
- Les dates sont calculées dans le fuseau du compte, sinon du serveur (variable `TZ`, puis système) :
  `strftime`, `strptime`, bornes écrites, `@d`, tranches d'un jour ou plus. Un jour de changement
  d'heure dure 23 ou 25 h ; `-1d` garde l'heure murale, `-24h` compte 24 heures. Les tranches en
  heures, minutes et secondes partent de 1970 en UTC. `_time` porte son décalage
  (`2026-10-26T08:33:20.000+01:00`).
- Les tranches de plusieurs jours, d'une semaine ou de plusieurs mois partent du jour (ou du mois)
  où commence la recherche ; sans début, de 1970, donc d'un jeudi pour les semaines. `span=1w@w1`
  les cale sur le lundi. Un jour qui manque déborde : le 30 mars moins un mois est le 2 mars.
- Ces règles sont relevées sur Splunk 10.9, avec un compte à l'heure de Paris. Reste un écart :
  `-1d` qui tombe dans l'heure doublée d'octobre y perd les minutes.
- En recherche distribuée, le fuseau est celui du search head.
- `stats`, `chart`, `timechart`, `geostats`, `top`, `rare`, `tstats`, `head`, `tail`, `dedup` et `sort`
  juste après la recherche, ou après des commandes qui traitent une ligne à la fois,
  n'ont pas de limite de volume. Les autres (`eventstats`, `transaction`, `join`,
  `sort 0`…) reçoivent au plus les 500 000 lignes les plus récentes ; au-delà, le job
  porte un message `WARN` et son résultat est partiel. Un data model a la même limite.
- En recherche distribuée, le search head demande aux indexeurs leurs événements pour la
  période, les index et les mots cherchés, puis calcule.

## Index fédérés

`index=federated:<nom>` lit une table SQL (PostgreSQL, SQL Server, Oracle, ClickHouse), des index
OpenSearch et Elasticsearch, une collection MongoDB, ou l'index d'un autre Splunk ou urbex, comme un index : la recherche s'écrit en UPL, avec les commandes habituelles.

```ini
# federated.conf
[provider://boutique]
type = db
connection = ventes_pg          # stanza de db_connections.conf

# indexes.conf
[federated:commandes]
federated.provider = boutique
federated.dataset = table:public.commandes
federated.timefield = passee    # date des evenements
```

`federated.rawfield`, `federated.hostfield` et `federated.sourcetypefield` désignent les
colonnes de `_raw`, `host` et `sourcetype`. Sans la première, `_raw` est la ligne en JSON.

Ce qui suit, jusqu'à la section sur les moteurs de texte, vaut pour les tables SQL.

- Il faut deux droits : l'index, et la connexion avec son identité.
- La base filtre ce qu'elle sait juger comme urbex, période comprise, et calcule `stats`,
  `top`, `rare`, `chart` et `timechart` quand elle a tout filtré. Le job porte le SQL envoyé.
- urbex calcule lui-même, sur les **100 000 lignes les plus récentes** au plus, avec un
  avertissement : les mots seuls, et tout ce qui suit un `eval` ou un `where`.
- La base filtre et regroupe aussi par `host`, `source` et `sourcetype`, sauf si la
  colonne désignée n'est pas du texte. Un filtre qui retiendrait les lignes sans valeur
  (`host!=web1`) se juge dans urbex, et les calculs avec lui.
- Les calculs dans le temps restent dans urbex si les dates sont sans fuseau dans un
  fuseau nommé (`Europe/Paris`), ou si la table a sa propre colonne `_time` à côté de la
  date.
- Sur les dates sans fuseau d'un fuseau nommé, ou de type `date`, la période est élargie
  dans la requête puis appliquée par urbex : les calculs ne partent alors pas quand une
  période est donnée.
- Une recherche lit un seul index fédéré ; `append` en réunit plusieurs. `index=*` ne les
  comprend pas. Un nom inconnu ou interdit ne rend rien.
- `tstats`, `metadata` et les data models ne sont pas prévus sur ces index.

### OpenSearch et Elasticsearch

```ini
# federated.conf
[provider://journaux]
type = opensearch               # ou elasticsearch
hostPort = search.interne:9200
identity = lecture_journaux     # stanza d'identities.conf ; sans elle, pas de compte
# useSSL = false                # HTTPS par défaut
# sslRootCAPath = D:/ca.pem     # autorité du certificat de la source

# indexes.conf
[federated:prod_logs]
federated.provider = journaux
federated.dataset = index:logs-*
federated.timefield = @timestamp
federated.rawfield = message
```

- Un document devient un événement : ses champs s'appellent par leur chemin (`http.verbe`),
  un tableau donne un champ multivaleur, et `_raw` est le champ désigné, sinon le document en
  JSON. `source` vaut le motif lu, `host` le champ désigné (sinon `host`, sinon le fournisseur).
- Il faut deux droits : l'index fédéré, et l'identité du fournisseur, comme pour une base
  (`admin`, `db_connect_admin` et `db_connect_user` sans réglage dans `metadata`). **Une source
  sans identité n'est protégée que par le droit sur l'index.** Donner à urbex un compte qui ne
  fait que lire.
- La source filtre par la période et par les champs de sa correspondance ; urbex refiltre
  ce qu'elle rend. Les négations (`!=`, `NOT`), les réseaux (`10.0.0.0/8`) et les champs
  recalculés par `props.conf` se jugent dans urbex.
- **Les mots seuls emploient la recherche de texte de la source**, et le job le signale.
  Elle ne découpe pas les mots comme Splunk : `bar` peut manquer `foo_bar`, et une partie
  d'une adresse ou d'un nom composé peut manquer de même.
- **La source calcule `stats`, `top`, `rare`, `chart` et `timechart`** sur tous ses
  documents quand elle répond comme urbex (agrégations `composite`, lues page à page). Le
  job porte la requête envoyée. Sinon urbex lit les **100 000 événements les plus récents**
  au plus et calcule lui-même, avec un avertissement si ce n'est pas tout.

| La source calcule si… | Conditions |
|---|---|
| recherche | rien, `champ=valeur` sur un mot clé (texte non numérique, `*` sans `ignore_above`), un booléen ou un champ entier (`=`, `<`, `>=`…), et leurs `AND`, `OR`, `NOT` ; pas de mot seul |
| regroupement | mot clé (ou sous-champ `keyword` d'un texte), entier, booléen, `_time`, `source` ; `host` et `sourcetype` si l'index décrit le champ qui les porte |
| agrégats | `count`, `count(champ)`, `dc` (exact, jusqu'à 5 millions de couples groupe et valeur) ; `sum`, `avg`, `min`, `max`, `range`, `per_*` sur les seuls champs entiers |
| période | `federated.timefield` de type `date` |

- `dc` sur beaucoup de valeurs est plus lent : la source rend chaque couple de groupe et de
  valeur. Dans `timechart` par jour ou plus, ce sont des couples par heure, réunis ensuite
  selon le calendrier.
- urbex vérifie avant chaque calcul que l'index dit la même chose que les documents. Il lit
  les événements si un champ utilisé a plusieurs valeurs dans un document, ou des valeurs
  trop longues pour l'index (`ignore_above`). Un champ avec `normalizer`, `null_value` ou
  `copy_to` n'est pas confié à la source.
- Deux écarts restent possibles, que l'index ne permet pas de voir. Un **champ entier** à
  qui l'on envoie `1.9` ou `"007"` indexe 1 et 7 : le job le rappelle quand un tel champ
  sert. Un tableau qui **répète** une même valeur (`["a","a"]`) la compte une fois.
- Jamais confiés à la source : `sumsq`, `var`, les centiles, les calculs sur les
  flottants, `bin` sur un nombre.
- Essayé sur OpenSearch 2.19 et Elasticsearch 8.17.

### MongoDB

```ini
# federated.conf
[provider://carnet]
type = mongodb
hostPort = mongo.interne:27017  # plusieurs séparés par des virgules, avec replicaSet
identity = lecture_mongo        # stanza d'identities.conf ; sans elle, pas de compte
# replicaSet = rs0              # sans lui, urbex ne parle qu'au serveur désigné
# authDatabase = admin          # base où le compte est déclaré
# useSSL = false                # TLS par défaut
# sslRootCAPath = D:/ca.pem

# indexes.conf
[federated:journal]
federated.provider = carnet
federated.dataset = collection:application.journal
federated.timefield = date      # une date, ou un nombre de secondes
federated.rawfield = message
```

- Un document devient un événement, comme avec OpenSearch. Dans son texte, une date s'écrit en
  ISO 8601, un `ObjectId` en hexadécimal, et `200.0` s'écrit `200`. `source` vaut
  `application.journal`.
- Les droits sont ceux d'une source OpenSearch : l'index fédéré, et l'identité du fournisseur.
- **MongoDB filtre** par la période et par les champs, et urbex refiltre ce qu'il rend : un champ
  peut changer de type d'un document à l'autre, `code=200` retient aussi le texte `"200.0"`. Les
  négations (`NOT`) se jugent dans urbex.
- Les mots seuls sont cherchés dans le champ `federated.rawfield`, sans rien manquer. Sans ce
  champ, ils se jugent dans urbex, sur les événements lus.
- **MongoDB calcule `stats`, `top`, `rare`, `chart` et `timechart`** sur tous ses documents
  (`$group`). Il juge et additionne ce qui est sûr, regroupe les autres valeurs telles quelles,
  et urbex les juge avec ses propres règles : un champ qui change de type est donc bien compté.
  Le job porte la requête envoyée. Sinon urbex lit les **100 000 événements les plus récents** au
  plus et calcule lui-même, avec un avertissement s'il en restait.

| MongoDB calcule si… | Conditions |
|---|---|
| recherche | conditions sur des champs connus, `NOT` et `!=` compris ; mots seuls si `federated.rawfield` est réglé |
| regroupement | champ connu, `_time`, `index`, `host`, `source`, `sourcetype` |
| agrégats | `count`, `sum`, `avg`, `min`, `max`, `range`, `per_*`, `dc`, `values`, `mode`, `median`, `perc*`, et `count(eval(…))` |
| volume | jusqu'à 5 millions de groupes ; un `dc`, un `median` ou un filtre à juger dans urbex fait un groupe par valeur distincte |

- Jamais confiés à MongoDB : `first`, `last`, `list`, `earliest`, `latest`, `var`, `stdev`,
  `sumsq`, `sparkline`, les champs que `props.conf` recalcule, `chart` avec `bins=` ou `span=` sur
  un nombre, et tout ce qui suit un `eval` ou un `where`.
- urbex connaît les champs par les 500 premiers et les 500 derniers documents. Une condition sur
  un champ qu'aucun d'eux ne porte se juge dans urbex.
- Un index MongoDB sur le champ de date est nécessaire dès que la collection est grande.
- Une condition ou un calcul peut manquer un document dont la valeur est dans un tableau de
  tableaux, ou dont un nom de champ contient un point. Si l'échantillon montre un tel champ, urbex
  ne confie aucun calcul dessus.
- Avec `replicaSet`, une seule adresse de `hostPort` suffit pour trouver les autres. urbex lit le
  primaire, et un secondaire quand il n'y en a plus : les recherches continuent pendant une
  élection, ou sans majorité. Un secondaire peut avoir un peu de retard.
- urbex rejoint les membres par les noms que donne `rs.conf()` : ils doivent se résoudre depuis
  urbex, et figurer dans leurs certificats.
- Les recherches partagent leurs connexions, fermées après 5 minutes sans usage. Les droits se
  vérifient à chaque recherche ; un mot de passe ou un certificat changé en ouvre de nouvelles.
- Un serveur injoignable se dit après 10 s, avec la cause.
- Pas encore : les adresses `mongodb+srv://`, un certificat client, et une date gardée en texte.
- Essayé sur MongoDB 8.0, seul et en replica set de trois membres, sans chiffrement et en TLS.

### Un autre Splunk, ou un autre urbex

Les clés sont celles de la recherche fédérée de Splunk, en mode standard :

```ini
# federated.conf
[provider://siege]
type = splunk                   # valeur par défaut, comme chez Splunk
hostPort = splunk.siege:8089
serviceAccount = lecture_urbex
password = …                    # chiffré au premier démarrage
appContext = search
# sslVerifyServerCert = false   # le certificat livré avec Splunk est auto-signé
# sslRootCAPath = D:/ca.pem
# useSSL = false                # HTTPS par défaut

# indexes.conf
[federated:siege_web]
federated.provider = siege
federated.dataset = index:web
```

`sslVerifyServerCert`, `sslRootCAPath` et `useSSL` sur un fournisseur sont des ajouts d'urbex.
Sans le premier, celui de `server.conf` vaut.

- **Le serveur distant exécute le début de la recherche**, avec ses propres extractions, champs
  calculés, eventtypes et tags ; ceux d'urbex n'y touchent pas. Seul le résultat voyage. Le job
  porte la recherche envoyée.
- Lui sont confiés, tant qu'ils se suivent : `search` `where` `eval` `regex` `rex` `spath`
  `strcat` `makemv` `mvexpand` `rangemap` `fields` `table` `rename` `replace` `fillnull` `convert`
  `bin` `stats` `chart` `timechart` `top` `rare` `eventstats` `streamstats` `transaction` `dedup`
  `head` `tail` `reverse` `sort`. urbex calcule tout ce qui suit la première autre commande :
  `lookup` lit donc les tables d'urbex, et une sous-recherche les index d'urbex.
- urbex reçoit au plus **100 000 lignes**, avec un avertissement s'il en restait. Un `stats` placé
  avant une commande d'urbex porte, lui, sur tous les événements.
- Les jours et les heures sont ceux du compte d'urbex : son fuseau part avec la recherche. S'il
  change d'heure sans règle fixe (Casablanca), urbex fait lui-même les calculs de date.
- Comme chez Splunk, `index` garde le nom de l'index distant, et `splunk_federated_provider` nomme
  le fournisseur.
- Le droit sur l'index fédéré suffit : le compte de service lit pour tous. Lui donner un rôle qui
  ne lit que les index utiles.
- Une panne ou un compte refusé fait échouer la recherche, là où Splunk rend un résultat vide avec
  une erreur dans les messages.
- Non pris en charge : le mode transparent, et les jeux de données `savedsearch:`, `datamodel:`,
  `lastjob:` et `metricindex:`.
- Essayé sur Splunk 10.9.

## Bases de données : `dbxquery`, `dbxlookup` et `dbxoutput`

Ce sont les commandes de Splunk DB Connect, écrites d'après sa documentation et non
comparées à lui. Les connexions se déclarent dans `db_connections.conf`
([configuration.md](configuration.md)).

```
| dbxquery connection=boutique query="SELECT * FROM ventes"
| where jour>="2026-01-01" AND ville="Paris"
| stats sum(montant) as total by client
```

**urbex traduit en SQL les commandes qui suivent `dbxquery`**, et la base ne rend que le
résultat. Ici, elle reçoit un seul `SELECT … WHERE … GROUP BY`. Le job porte le SQL envoyé,
dans un message `INFO`.

| Traduit | Conditions |
|---|---|
| `search` | `=`, `!=`, `<`…, `*`, `IN`, AND, OR, NOT ; pas les mots seuls ni les valeurs accentuées |
| `where` | comparaison d'un champ à une valeur, `in`, `isnull`, `isnotnull`, AND, OR, NOT |
| `head` | un nombre |
| `stats`, `top`, `rare`, `chart`, `timechart` | `count`, `dc`, `sum`, `avg`, `min`, `max`, `range`, `sumsq`, `per_*` ; `timechart` veut une colonne `_time` en secondes |

- À la première commande non traduite, urbex lit les lignes et calcule le reste. Une
  condition partiellement traduisible réduit quand même ce qui est lu.
- Une traduction n'a lieu que si elle donne la réponse qu'urbex calculerait sur les lignes.
  Seule exception : au-delà de 2⁵³, la base compare les entiers exactement, urbex non.
- `where ville="Paris"` respecte la casse et peut se servir d'un index de la base ;
  `search ville=paris` ne la respecte pas, et parcourt la table.
- ClickHouse : `sum`, `min`, `max`, `range` d'un flottant, et le regroupement par une valeur
  d'un type composé se font dans urbex.
- `var` et `stdev` se calculent dans urbex, quelle que soit la base : réunir les résultats de
  plusieurs groupes en change le dernier chiffre.
- SQL Server : `sum`, `min`, `max`, `range` d'un `float`, tout calcul sur un `real` et les
  conditions sur un `uniqueidentifier` se font dans urbex. Une requête terminée par
  `ORDER BY` ne reçoit que les calculs et `head` ; mettre les conditions dans son texte.
- Oracle : `sum`, `min`, `max`, `range` d'un `BINARY_DOUBLE`, tout calcul sur un `BINARY_FLOAT` et les
  conditions sur un `CLOB`, un `RAW` ou un intervalle se font dans urbex. `ORDER BY` : comme SQL Server.
- Sans `maxrows`, urbex lit au plus 100 000 lignes et le signale. Un calcul traduit porte sur
  toutes ; DB Connect, lui, n'en compterait que 100 000. Avec `maxrows`, les deux se limitent à ce nombre.
- `timeout` vaut 600 s ; `params="a,b"` remplace les `?` de la requête. `fetchsize`, `wrap` et
  `output` sont acceptés sans effet. `procedure=` et `shortnames=false` sont refusés.

`dbxlookup` complète des événements par une requête :
`… | dbxlookup connection=boutique query="SELECT * FROM clients" id AS client_id OUTPUT nom`.
`… | dbxlookup lookup=clients` prend la connexion, la requête et les champs dans
`db_lookups.conf`.

`… | dbxoutput output=commandes` écrit les lignes dans la table que décrit
`db_outputs.conf` ; elles continuent ensuite dans la recherche.

- Une ligne sans aucun des champs de la sortie n'est pas écrite, et le job le signale. Un
  champ absent ou vide devient `NULL` ; les valeurs multiples sont jointes par un saut de ligne.
- `_time` et `_indextime` deviennent des dates si la colonne en est une, à l'heure de la connexion
  (`timezone`), sinon du serveur.
- Tout est écrit, ou rien. Avec `batch_size`, chaque lot a sa transaction : en cas d'erreur,
  les lots précédents restent, et le message dit combien de lignes.
- Avec `using_upsert`, urbex remplace les lignes dont la colonne `unique_key` a la même
  valeur et ajoute les autres. La table n'a pas besoin d'index unique, mais sans index chaque
  ligne la parcourt. Sur PostgreSQL et Oracle, deux recherches simultanées peuvent ajouter la même clé
  si aucun index unique ne l'interdit.
- La documentation de DB Connect ne dit pas ce que deviennent les champs absents, les erreurs et
  les lignes après `dbxoutput` : ces règles sont celles d'urbex.

`cargo test -p urbex-core --lib bases` joue environ 2 390 recherches traduites puis non
traduites, et exige la même réponse. Les serveurs se donnent dans `URBEX_TEST_POSTGRES`,
`URBEX_TEST_SQLSERVER`, `URBEX_TEST_ORACLE` (la base est le nom de service) et `URBEX_TEST_CLICKHOUSE` (port HTTP), sous la forme `hôte:port:compte:mot_de_passe:base` ; sans elles, ces
tests ne font rien. Sur PostgreSQL et ClickHouse, le test crée sa propre base ; sur SQL Server et Oracle, des tables
dans la base donnée. Il les supprime. La CI joue à chaque poussée ces comparaisons
sur PostgreSQL, SQL Server, Oracle, ClickHouse, OpenSearch, Elasticsearch et MongoDB (`URBEX_TEST_MONGODB`), dans des containers.
