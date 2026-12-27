# Référence du dialecte SPL

Urbex implémente un dialecte de SPL : une requête est un **pipeline** de
commandes séparées par des barres verticales. Chaque commande reçoit le flux
de la précédente et renvoie un nouveau flux.

Les exemples s'appuient sur le jeu de test `tests/data/access.log` (4
lignes), ingéré ainsi :

```bash
urbex ingest --file tests/data/access.log --index main --host web01 \
  --sourcetype access_combined
```

Les champs extraits sont alors `client_ip`, `ts`, `method`, `uri`, `status`
et `bytes` (règle `EXTRACT-1` du sourcetype `access_combined`). Les requêtes
sont exécutées avec `urbex query '<requête>'` (`--data` et `--etc` valent
`./data` et `./etc` par défaut).

> **Deux moteurs.** Ce document décrit le dialecte historique, celui de
> `urbex query`, de l'interface intégrée et des routes `/services/search/jobs`.
> Les clients écrits pour Splunk passent par `/services/search/v2/jobs` et les
> recherches planifiées de `/servicesNS` : ils parlent le SPL de Splunk, décrit
> dans [spl-splunk.md](spl-splunk.md).

## 1. Forme générale

```
search <termes> | commande | commande
```

- Le pipeline **commence** par `search`, sauf s'il est réduit à une seule
  commande : `| stats count` est accepté et interroge alors tous les index.
- Un tube peut figurer en tête de pipeline : `| head 10`.
- Une commande inconnue est une erreur explicite :
  `erreur SPL à la position N : commande inconnue « frobnicate »`.
- Les commandes s'appliquent dans l'ordre, de gauche à droite.
- Une requête qui commence par `SELECT` est lue comme la **forme SQL de
  SPL2** puis traduite en pipeline interne (voir section 7).

## 2. Les termes de recherche

| Forme | Effet |
|---|---|
| `champ=valeur` | Égalité sur un champ extrait, ou sur une métadonnée indexée |
| `champ!=valeur` | Différence (négation indexée sur les métadonnées) |
| `champ>valeur`, `>=`, `<`, `<=` | Comparaison numérique |
| `terme` | Recherche plein texte dans le texte brut de l'événement |
| `"expression"` | Terme entre guillemets (les espaces sont conservés) |
| `terme*`, `*terme`, `t?rme` | Joker : `*` remplace une suite de caractères, `?` un seul |
| `terme OR terme2` | Alternative entre deux groupes |
| `terme AND terme2` | Équivalent à deux termes dans le même groupe |
| `earliest=<date>` | Borne inférieure sur `_time` |
| `latest=<date>` | Borne supérieure sur `_time` |

### 2.1 Les métadonnées indexées

Quatre champs sont indexés au niveau du moteur : `index`, `host`, `source`,
`sourcetype`.

- `index=main` **sélectionne les index à interroger** : ce n'est pas un champ
  filtré. Sans `index=`, la recherche porte sur tous les index.
- `host=web01`, `source=access.log`, `sourcetype=access_combined` sont des
  filtres indexés : la comparaison est **exacte et sensible à la casse**.
- `host!=web01` est traduit en exclusion au niveau de l'index.
- `(index=a OR index=b)` selectionne plusieurs index. Seule cette liste
  s'ecrit entre parentheses.
- Les champs d'un evenement qui est un objet JSON sont extraits a
  l'ingestion.

Tout autre `champ=valeur` (`status=200`, `bytes>500`) est un **post-filtre** :
la valeur est comparée sur l'événement reconstruit, après la lecture de
l'index. Un champ absent ne correspond jamais ; `champ!=valeur` est en
revanche vrai quand le champ est absent.

### 2.2 Les groupes (OR / AND)

Les termes plein texte sont regroupés : **dans un groupe** les termes sont
cumulés (ET), **entre groupes** ils sont cumulés (OU). `AND` lie plus fort
que `OR`, donc `search alpha OR beta gamma` équivaut à
`(alpha) OR (beta AND gamma)`.

Conséquence : `OR` ne porte que sur les termes plein texte. Comme `index=`
est une sélection et non un terme, `search index=main OR erreur` ne veut pas
dire « l'index main ou une erreur » : le terme `erreur` devient la seule
contrainte de la requête, qui peut donc ne rien retourner. Écrivez plutôt
deux requêtes, ou filtrez avec `where`.

### 2.3 Les jokers

Les termes de recherche acceptent deux jokers :

- `*` remplace une suite de caracteres (eventuellement vide) ;
- `?` remplace exactement un caractere.

```bash
urbex query 'search index=main host=web*'
urbex query 'search index=main err*'
urbex query 'search index=main uri=/admin/*'
```

Un joker porte sur **un mot** de l'evenement, comme la recherche plein
texte : `err*` trouve les evenements dont un mot commence par « err ». La
comparaison est **insensible a la casse** pour le texte plein et
**sensible** pour les champs extraits et les metadonnees, comme le reste
du moteur.

Les jokers fonctionnent aussi sur le nom d'index (`index=web*` designe
plusieurs index) et sur les valeurs de champs extraits
(`status=2*`).

### 2.4 Les bornes temporelles

`earliest` et `latest` acceptent :

| Format | Exemple |
|---|---|
| Epoch en millisecondes | `earliest=1466784665000` |
| Epoch en secondes | `earliest=1466784665` |
| RFC 3339 | `earliest="2016-06-24T16:11:05Z"` |
| ISO 8601 | `earliest="2016-06-24 16:11:05"` |
| Apache | `earliest="24/Jun/2016:18:11:03 +0200"` |

Les bornes **relatives** de Splunk sont aussi comprises :

| Forme | Sens |
|---|---|
| `now` | l'instant présent |
| `-1h`, `-24h`, `-7d` | une durée avant l'instant présent |
| `+30m` | une durée après l'instant présent |
| `now-1h` | l'instant présent décalé |
| `now-1h@h` | l'instant présent décalé, puis arrondi sur l'heure |
| `@d`, `@h`, `@m`, `@w`, `@mon`, `@y` | le début de la période en cours |
| `@d+1h` | le début de la période, décalé |

Les valeurs contenant `:` doivent être **entre guillemets**, sinon
l'analyse lexicale échoue sur le caractère `:`.

## 3. Les commandes

### `search` — filtrer

Tête de pipeline : sélectionne les événements.
Exemple : `urbex query 'search index=main status=200'` → 2 événements sur 4
(`/index.html` et `/health`).

En milieu de pipeline : filtre les événements **déjà produits**, sans
relancer de recherche ni changer d'index — l'index des événements du flux
courant ne peut pas être modifié.
Exemple : `urbex query 'search index=main | search status=404 | stats count by uri'`
→ le compte des 404 du flux courant.

Les bornes `earliest`/`latest` d'un `search` intermédiaire restreignent la
fenêtre de temps du flux courant.

### `where` — filtrer sur une expression

Filtre le flux courant avec une expression booléenne.
Exemple : `urbex query 'search index=main | where status >= 400 | table uri, status'`
→ `/admin` (403) et `/api/login` (401).

La comparaison est numérique quand les deux operands peuvent être convertis :
`"403"` est une chaîne mais `as_f64()` la convertit, donc `status >= 400`
fonctionne.

### `fields` — ne garder (ou retirer) que certains champs

`fields champ1, champ2` ne conserve que les champs **extraits** listés ; les
métadonnées (`_time`, `_raw`, `host`, `source`, `sourcetype`, `index`) restent
toujours disponibles.
Exemple : `urbex query 'search index=main | eval taille = bytes * 2 | fields taille, uri'`.

`fields - champ1, champ2` fait l'inverse : les champs listés sont **retirés**
du résultat. Les métadonnées ne peuvent pas être retirées : elles font
partie de l'événement.

Les champs peuvent se suivre sans virgule : `fields uri status`.

### `rename` — renommer un champ

`rename ancien AS nouveau` (plusieurs paires séparées par des virgules).
Exemple : `urbex query 'search index=main | rename uri AS chemin | fields chemin'`
→ un champ `chemin` reprend la valeur de `uri`.

### `eval` — calculer un champ

`eval nom = expression[, nom2 = expression2]`.

Opérateurs : `+`, `-`, `*`, `/`, `%`, `=`, `==`, `!=`, `<`, `>`, `<=`, `>=`,
`AND`, `OR`, `XOR`, `NOT`, `LIKE`, `NOT LIKE`, parenthèses, littéraux
`true`, `false`, `null`. `champ LIKE "a%"` équivaut à
`like(champ, "a%")` : `%` remplace une suite de caractères et `_` un seul
caractère ; `NOT LIKE` est la négation. `XOR` est vrai si un seul des deux
opérandes l'est.

Prédicats supplémentaires : `champ IN (v1, v2, ...)` (liste de valeurs
scalaires, pas de sous-requête), `NOT IN`, `BETWEEN a AND b`,
`NOT BETWEEN`, `IS NULL`, `IS NOT NULL`, et l'expression conditionnelle
`CASE [expr] WHEN ... THEN ... [ELSE ...] END` (formes recherchée et simple,
traduite en appels `if` imbriqués). `IN` équivaut à une suite de `OR` sur
l'égalité et `BETWEEN` à `>= a AND <= b`. Ces prédicats s'utilisent dans
`where`, `eval` et dans `WHERE` / `HAVING` de la forme SQL SPL2.

```bash
urbex query 'search index=main | eval a = 1 + 2 * 3, b = (1+2)*3, c = 7 % 3 | fields a, b, c'
```

→ `a = 7.0`, `b = 9.0`, `c = 1.0`. Division ou modulo par zéro ne
provoquent pas d'erreur : le champ vaut `null`.

#### Les fonctions disponibles

| Fonction | Rôle | Exemple |
|---|---|---|
| `len(x)` | Nombre de caractères | `len("/admin")` → 6 |
| `lower(x)` | Minuscules | `lower("GET")` → `"get"` |
| `upper(x)` | Majuscules | `upper("get")` → `"GET"` |
| `trim(x)` | Espaces de début et de fin retirés | `trim("  x  ")` → `"x"` |
| `tostring(x)` | Rendu textuel | `tostring(200)` → `"200"` |
| `tonumber(x)` | Conversion numérique | `tonumber("200")` → `200` |
| `abs(x)` | Valeur absolue | `abs(-3)` → `3` |
| `round(x[, d])` | Arrondi, `d` décimales | `round(1.234, 2)` → `1.23` |
| `coalesce(a, b, …)` | Première valeur non nulle | `coalesce(missing, "defaut")` |
| `if(c, a, b)` | Conditionnelle | `if(status=200,"ok","ko")` |
| `isnull(x)` | Le champ est absent ou nul | |
| `isnotnull(x)` | Le champ est présent et non nul | |
| `contains(x, y)` | Sous-chaîne | `contains(uri, "admin")` |
| `startswith(x, y)` | Préfixe | `startswith(uri, "/api")` |
| `endswith(x, y)` | Suffixe | `endswith(uri, ".html")` |
| `match(x, "motif")` | Expression régulière | `match(uri, "^/a.*")` |
| `replace(x, "de", "par")` | Remplacement littéral | `replace(uri, "/", "-")` |
| `split(x, sep)` | Découpe en champ multi-valeur | `split(uri, "/")` |
| `mvappend(a, b, …)` | Concatène des valeurs en champ multi-valeur | `mvappend(tags, "nouveau")` |
| `mvcount(x)` | Nombre de valeurs (0 si vide, 1 si valeur simple) | `mvcount(split(uri, "/"))` |
| `mvindex(x, début[, fin])` | Valeur(s) par indice ; indices négatifs depuis la fin | `mvindex(mv, -1)` |
| `mvjoin(x, sep)` | Joint les valeurs par un séparateur | `mvjoin(mv, ", ")` |
| `mvdedup(x)` | Supprime les doublons en gardant l'ordre | |
| `mvfind(x, "motif")` | Indice de la première valeur qui correspond | `mvfind(mv, "^/api")` |
| `substr(x, début[, longueur])` | Sous-chaîne | `substr("/admin", 0, 4)` → `"/adm"` |
| `floor(x)` | Partie entière inférieure | `floor(1.9)` → `1` |
| `ceil(x)`, `ceiling(x)` | Partie entière supérieure | `ceil(1.1)` → `2` |
| `sqrt(x)` | Racine carrée | `sqrt(9)` → `3` |
| `exp(x)`, `ln(x)`, `log10(x)` | Fonctions logarithmes et exponentielle | |
| `pow(x, y)`, `power(x, y)` | Puissance | `pow(2, 10)` → `1024` |
| `like(x, "motif")` | Motif à jokers : `%` = suite, `_` = un caractère | `like(uri, "/admin/%")` |
| `case(c1, v1, c2, v2, …[, défaut])` | Première condition vraie | `case(s>100, "haut", "bas")` |
| `isnum(x)`, `isint(x)`, `isstr(x)` | Test du type de la valeur | |
| `strftime(temps, "format")` | Date formatée (spécificateurs de `strftime`) | `strftime(_time, "%Y-%m-%d")` |
| `strptime("format", texte)` | Texte de date en instant (ms) | `strptime("%Y-%m-%d", "2020-03-04")` |
| `relative_time(instant, "decalage")` | Instant décalé | `relative_time(now(), "-1h")` |
| `nullif(a, b)` | `a` si `a` ≠ `b`, sinon nul | |
| `exact(x)` | La valeur sans conversion de type | |
| `tointeger(x)` | Partie entière | `tointeger(12.5)` → `12` |
| `pi()` | Le nombre π | |
| `sha256(x)` | Empreinte SHA-256 en hexadécimal | |
| `printf("format", …)` | Mise en forme (`%s`, `%d`, `%f`, `%%`) | `printf("%s=%d", uri, status)` |
| `now()` | Horodatage courant en ms | |
| `true()`, `false()` | Valeurs booléennes | |

**Fonctions absentes**, souvent utilisées ailleurs : `md5`, `sha1`,
`random`, `uuid`, `mvfilter`. Une fonction inconnue ne provoque
pas d'erreur : l'expression vaut `null`.

Un champ multi-valeur est une liste (`FieldValue::Multi`) : son rendu
textuel sépare les valeurs par des lignes, le JSON produit un tableau, et un
terme `champ=valeur` correspond si **au moins une** valeur convient
(`champ!=valeur` exige qu'aucune ne convienne).

Exemple : `urbex query 'search index=main | eval etat = if(status >= 400, "erreur", "ok") | fields etat, status'`.

### `convert` — convertir des valeurs de champs

`convert [timeformat="..."] (<fonction>(<champ>) [AS <champ>])...`

| Fonction | Effet |
|---|---|
| `auto(champ)` | Nombre si la valeur est convertible, sinon inchangé |
| `num(champ)` | Nombre si convertible, sinon `null` |
| `rmcomma(champ)` | Retire les virgules |
| `rmunit(champ)` | Nombre au début de la valeur, texte final retiré |
| `memk(champ)` | Taille (`k`, `m`, `g` ; sans lettre = Ko) en Ko |
| `dur2sec(champ)` | Durée `[D+]HH:MM:SS` en secondes |
| `mstime(champ)` | Durée `[MM:]SS` en secondes |
| `ctime(champ)` | Instant (ms) formaté par `timeformat` |
| `mktime(champ)` | Date `timeformat` en instant (ms) |
| `none(champ)` | Inchangé |

Sans `AS`, le champ est remplacé ; avec `AS`, la nouvelle valeur est
ajoutée. Les conversions s'appliquent dans l'ordre. Contrairement à Splunk,
les instants sont en **millisecondes** (comme `_time`) et `timeformat`
suit les spécificateurs de `strftime` (`%m/%d/%Y %H:%M:%S` par défaut,
en UTC). Le joker `*` n'est pas pris en charge.

Exemple : `urbex query 'search index=main | convert rmcomma(bytes) AS taille | table uri, taille'`.

### `stats` — agréger

`stats <agrégations> [BY champ1, champ2]`.

| Agrégation | Résultat |
|---|---|
| `count` | Nombre d'événements du groupe |
| `sum <champ>` | Somme des valeurs numériques |
| `avg <champ>` | Moyenne (champ vide si aucune valeur numérique) |
| `min <champ>` | Minimum |
| `max <champ>` | Maximum |
| `values <champ>` | Valeurs distinctes, en champ multi-valeur |
| `distinct <champ>` | Nombre de valeurs distinctes |
| `dc <champ>` | Idem `distinct` |

Le champ d'une agrégation peut être donné **avec ou sans parenthèses** :
`stats sum bytes` et `stats sum(bytes)` sont acceptés — la seconde forme est
celle de Splunk. Un alias peut être donné avec `AS` ; par défaut le nom du
champ de résultat est celui de la fonction.

`count` compte tous les événements du groupe ; `count(champ)` ne compte que
ceux dont le champ est renseigné.

```bash
urbex query 'search index=main | stats count by status'
```

→ `200 → 2.0`, `403 → 1.0`, `401 → 1.0` (les nombres sont des flottants).
Variante : `stats sum bytes AS total, dc uri AS pages by status`.

Une clause **`WHERE`** restreint les événements qui alimentent
l'agrégation ; elle peut se placer avant ou après le regroupement.

```bash
urbex query 'search index=main | stats count WHERE status>=400'
```

→ `2.0` (les deux événements en erreur).

### `top` / `rare` — classer les valeurs les plus frequentes

`top <champ> [by <champ2>] [limit N]` compte les occurrences d'un champ et
classe les valeurs par ordre decroissant. `rare` fait l'inverse : les
valeurs les moins frequentes d'abord. La limite par defaut est 10 ; elle
s'ecrit `limit=N` et peut aussi preceder le champ (`top limit=5 status`).

```bash
urbex query 'search index=main | top status limit=3'
```

→ `200 → 2.0`, `403 → 1.0`, `401 → 1.0`.

### `chart` — histogramme

`chart [<agreg>(<champ>)] [by <champ>]`. Le rendu graphique n'est pas dans le
perimetre : `chart` produit les memes lignes que `stats`.

```bash
urbex query 'search index=main | chart status'
```

→ une ligne par valeur de `status`, avec le nombre d'evenements.

### `xyseries` — tableau croisé

`xyseries [grouped=bool] <x> <y> <donnée>[,<donnée>…] [sep=":"]`
pivote les résultats : une ligne par valeur de `<x>`, une colonne par valeur
de `<y>` (nommée par la valeur de `<y>`, ou `<valeur><sep><donnée>` quand
plusieurs champs de données sont donnés). La cellule contient la valeur du
champ `<donnée>` (la dernière en cas de doublon) ; une combinaison absente
vaut `0`. Les lignes suivent l'ordre d'apparition des valeurs de `<x>`
(`grouped=` est accepté sans effet, `format=` est accepté et ignoré).

Exemple : `urbex query 'search index=main | stats count by host, status | xyseries host status count'`.

### `crosstab` — tableau de contingence

`crosstab <champ_ligne> <champ_colonne>` compte les événements pour chaque
paire de valeurs et produit une ligne par valeur du premier champ (triées),
avec une colonne par valeur du second (triées, `0` si absent).

Exemple : `urbex query 'search index=main | crosstab host status'`.

### `bin` — découper un champ en intervalles

`bin <champ> span=<pas>` remplace la valeur du champ par le **début de
l'intervalle** qui la contient. Le pas peut preceder le champ :
`bin span=1h _time`.

- Sur `_time`, le pas est une **durée** (`1h`, `30m`, `1d`) ; à défaut de
  durée lisible, un nombre de millisecondes.
- Sur un champ ordinaire, le pas est un **nombre** (`100`, `10k`). Les
  intervalles sont alignés sur zéro : `250` avec `span=100` devient `200`.

```bash
urbex query 'search index=main | bin _time span=1h | stats count by _time'
```

Un champ absent ou non numérique est une **erreur** : la découpe n'a pas de
sens sur du texte.

### `timechart` — histogramme temporel

`timechart [span=<duree> | bins=<n>] [<agreg>(<champ>)] [by <champ>]`. Sans
`span`, le pas est choisi d'apres la periode pour produire au plus `bins`
seaux (100 par defaut). Comme `chart`, mais
les evenements sont regroupes par **seaux de temps**.

Comme chez Splunk, toutes les combinaisons *seau x serie* sont produites :
une serie absente d'un seau y vaut **zero**.

```bash
urbex query 'search index=main | timechart span=1h count by host'
```

→ une ligne par seau et par hote, avec le nombre d'evenements.

Le nom de la colonne reprend celui de Splunk (`count`, `sum(bytes)`, ...) ;
un alias explicite (`AS total`) prime. `limit=N` conserve les N series les
plus peuplees ; sans `limit`, toutes les series sont conservees — Splunk en
garde dix par defaut.

La sortie est bornee : au-dela de 10 000 seaux ou de 100 000 lignes, la
commande est refusee plutot que de saturer la memoire.

### `gentimes` — serie de temps synthetique

`gentimes [start=<instant>] [end=<instant>] [span=<duree>]` produit une serie
de temps synthetique : un evenement par seau, avec `_time` egale au debut du
seau. `increment=` est accepte comme synonyme de `span=`.

Comme chez Splunk, c'est une **commande generatrice** : le flux courant est
remplace par la serie produite.

```bash
urbex query 'search index=main | gentimes start=1466784665 end=1466788265 span=1h'
```

→ un evenement par heure entre les deux bornes.

Les bornes par defaut sont le premier et le dernier instant du flux courant.
Elles acceptent les memes formes que `earliest=` et `latest=` : epoch
(secondes ou millisecondes), ISO 8601, ou relatives (`-1h`, `@d`).

Les seaux sont cales sur la grille du pas : la serie a les memes frontieres
qu'un `timechart span=1h`. La sortie est bornee a 10 000 seaux.

### `makeresults` — generer des evenements

`makeresults [count=N] [<champ>=<valeur> ...]` produit `N` evenements
synthetiques (1 par defaut) portant les champs fournis. La valeur est un
nombre, une chaine entre guillemets ou un identifiant ; `_time` vaut
l'instant courant. Comme `gentimes`, la commande remplace le flux courant
et les metadonnees (`index`, `host`, `source`, `sourcetype`) sont vides.

```bash
urbex query 'search index=main | makeresults count=3 statut=ok'
```

→ trois evenements avec `statut = ok`.

### `rex` — extraire des champs par expression reguliere

`rex [field=<champ> | <champ>] "<motif>"` (sans champ : `_raw`) extrait les **groupes nommes** d'une expression
reguliere (`(?<nom>...)`) dans des champs du meme nom. Les evenements qui ne
correspondent pas sont conserves, sans champ extrait.

```bash
urbex query 'search index=main | rex _raw "(?<chemin>/[^ ]*)" | table chemin'
```

### `metadata` — hotes, sources et sourcetypes connus

`| metadata type=hosts index=*` (ou `sources`, `sourcetypes`) rend une ligne
par valeur, avec `totalCount`, `firstTime` et `lastTime`.

### `append`, `union`, `multisearch` — les sous-recherches

Une sous-recherche s'écrit **entre crochets** et commence par `search`, comme
chez Splunk :

```bash
urbex query 'search index=main | append [search index=autre | stats count by host]'
```

| Commande | Effet |
|---|---|
| `append [sous-recherche]` | Ajoute les résultats de la sous-recherche au flux courant |
| `union [sous-recherche]…` | Remplace le flux courant par l'union des sous-recherches, **champs communs seuls** |
| `multisearch [sous-recherche]…` | Remplace le flux courant par la réunion des sous-recherches, tous champs conservés |

Une sous-recherche qui ne commence pas par `search`, ou dont le crochet
fermant manque, est refusée par l'analyseur.

### `join` — joindre deux jeux

`join type=inner <champ> [sous-recherche]` ne conserve que les événements dont
la valeur du champ apparaît dans la sous-recherche (jointure interne). Les
champs de la sous-recherche sont ajoutés à l'événement ; **ceux de gauche
l'emportent** en cas de conflit. `type=inner` est accepté pour la
compatibilité, seul le type interne existe.

```bash
urbex query 'search index=main | join host [search index=autre | stats count by host]'
```

### `selfjoin` — joindre les résultats entre eux

`selfjoin [overwrite=bool] [max=N] [keepsingle=bool] champ1 [champ2 …]`
joint chaque résultat avec les autres résultats du même flux qui partagent
les mêmes valeurs de champ (sans se joindre à lui-même). Chaque paire
produit un résultat : le résultat principal sert de base, les champs de
« l'autre » le complètent — `overwrite=true` (défaut) les fait gagner en
cas de conflit, `overwrite=false` garde ceux du résultat principal.
`max=1` par défaut borne le nombre d'autres résultats joints (`max=0` :
sans limite). Un résultat sans équivalent est écarté, sauf avec
`keepsingle=true` qui le conserve tel quel.

```bash
urbex query 'search index=main | selfjoin keepsingle=true host'
```

### `map` — rejouer la recherche pour chaque valeur

`map <champ> over [sous-recherche]` rejoue la recherche de tête une fois par
valeur du champ. La sous-recherche fournit les valeurs : elle doit renvoyer
le champ sous le même nom.

```bash
urbex query 'search index=main | map host over [search index=main | stats count by host] | stats count by host'
```

→ une ligne par hôte, avec le nombre d'événements de cet hôte.

Le champ peut être indexé (`host`, `source`, `sourcetype`, `index`) :
le filtre est alors poussé dans l'index. Sinon il est appliqué après coup,
sur les événements ramenés.

**`map` doit suivre directement la recherche** : le placer plus loin est
refusé. Limite : 1 000 valeurs maximum, issues de la sous-recherche.

### `spath` — extraire les segments d'un chemin

`spath <champ>` découpe la valeur du champ en segments et les place dans des
champs numérotés : `uri1`, `uri2`, … Le schéma, l'autorité, la chaîne de
requête et l'ancre sont retirés.

```bash
urbex query 'search index=main | spath uri | table uri1, uri2'
```

### `transaction` — regrouper des événements

`transaction <champ>=<valeur> [<champ>=<valeur> …] [maxspan=<durée>]` regroupe
les événements qui portent les valeurs indiquées. Chaque groupe devient un
événement : il porte les champs de regroupement, les champs du premier
événement et le nombre d'événements regroupés dans `eventcount`.

```bash
urbex query 'search index=main | transaction utilisateur=alice'
```

`maxspan` borne la durée d'une transaction : au-delà, le groupe est découpé
en plusieurs transactions.

### `sort` — trier

`sort [asc|desc] [-] <champ> [,...] [limit N]`. Le signe `-` devant un
champ demande un tri **décroissant**, comme chez Splunk : `sort -count`
equivaut à `sort count desc`.

Les champs peuvent se suivre sans virgule : `sort host source`.

`sort champ [asc|desc] [limit N]`. Plusieurs critères sont séparés par des
virgules. La variante `sort by champ` est acceptée. Le tri est numérique
quand les valeurs se convertissent, alphabétique sinon.
Exemple : `urbex query 'search index=main | sort status desc | head 3'`.

### `head` / `tail` — tronquer

`head N` garde les N premiers événements, `tail N` les N derniers, dans
l'ordre du flux (les plus récents d'abord).
Exemple : `urbex query 'search index=main | tail 2 | table uri'`.

### `regex` — filtrer par expression régulière

`regex <champ>="<motif>"` ne garde que les événements dont le champ correspond
au motif.

```bash
urbex query 'search index=main | regex uri="/(index|health)"'
```

→ 2 événements (`/index.html` et `/health`).

La forme `regex <champ> max "<motif>"` est aussi acceptée, ainsi que
l'option `max=N` de Splunk : elle n'a pas d'effet ici, `regex` filtrant les
événements au lieu d'extraire les correspondances.

### `dedup` — dédoublonner

`dedup [keep_last|keep_first] champ1 [champ2 …]`. Par défaut la **première**
occurrence est conservée ; `keep_last` conserve la dernière.
Exemple : `urbex query 'search index=main | dedup status | table uri, status'`
→ 3 événements (les deux `200` sont fusionnés).

### `mvexpand` — développer un champ multi-valeur

`mvexpand [limit=N] <champ>` (le `limit=` peut précéder ou suivre le
champ). Un événement est produit pour chaque valeur du champ, les autres
champs restant inchangés. Un champ absent ou nul écarte l'événement ; un
champ simple passe tel quel. `limit=0` (défaut) développe toutes les
valeurs ; les valeurs au-delà de la limite sont abandonnées.

```bash
urbex query 'search index=main | eval tags=split(uri, "/") | mvexpand tags | table tags'
```

### `format` — condenser les résultats en une condition

`format [mvsep="OR"] [maxresults=N] [préfixe_ligne préfixe_colonne séparateur_colonne fin_colonne séparateur_ligne fin_ligne] [emptystr="..."]`
transforme le flux en **un seul** événement portant le champ `search`,
utilisable dans une sous-recherche. Chaque résultat devient une ligne
`( champ="valeur" AND … )` ; les lignes sont jointes par `OR` et encadrées
par les préfixes/suffixes (défauts : `(` `(` `AND` `)` `OR` `)`, espacés).
Un champ multi-valeur donne une condition par valeur, jointes par `mvsep`.
`maxresults=0` (défaut) garde tous les résultats ; sans résultat, `search`
vaut `emptystr` (vide par défaut).

```bash
urbex query 'search index=main | fields host | format'
# search = ( ( host="web01" ) OR ( host="web02" ) )
```

### `table` — ne montrer que des colonnes

Syntaxe identique à `fields` ; `table` est l'alias utilisé pour un résultat
destiné à l'affichage.

### `fillnull` — remplacer les valeurs manquantes

`fillnull value=<expression> champ1 [champ2 …]`.
Exemple : `urbex query 'search index=main | fillnull value=0 bytes | table uri, bytes'`.

### `lookup` — enrichir avec une table de correspondance

`lookup <table> <champ> [AS] <sortie>`. La table vient du KV store
(`data/kvstore/<table>.csv`) : la première ligne nomme les colonnes, la
colonne dont le nom est passé à la commande est la clé, la colonne `value`
sinon la première colonne restante est la valeur. Si la clé n'est pas
trouvée, le champ de sortie **n'est pas créé**. Comme chez Splunk, la
table peut être désignée par le nom de son fichier (`urls.csv`).

Avec la table `data/kvstore/urls.csv` :

```
uri,nom
/index.html,Accueil
/api/login,Connexion
```

Exemple : `urbex query 'search index=main | lookup urls uri AS page | fields uri, page'`
→ `/index.html` reçoit `page = "Accueil"`, `/api/login` reçoit
`page = "Connexion"` ; `/admin` et `/health` n'ont pas de champ `page`.

### `inputlookup` — lire une table

`inputlookup <table>` produit un événement par ligne de la table.
Exemple : `urbex query 'inputlookup sites'` → pour la table `uri,nom,zone` :
`/page1 Accueil public` et `/page2 Contact public`.

### `outputlookup` — écrire une table

`outputlookup <table> [champ]` écrit le flux courant dans le KV store et ne
renvoie rien. Le fichier produit est `data/kvstore/<table>.csv`.
Exemple : `urbex query 'search index=main | outputlookup mon_resultat uri'`.

### `collect` — écrire dans un index de résumé

`collect index=<index>` ajoute les résultats courants à l'index indiqué (créé
s'il n'existe pas encore) et laisse le flux traverser la commande inchangé.
Chaque événement conserve son horodatage, ses métadonnées et ses champs
(y compris les champs multi-valeurs) ; un résultat d'agrégation sans brut
reçoit un texte `nom=valeur …` pour la recherche plein texte. Un nom
d'index invalide (contenant `/` ou `..`) est refusé.

```bash
urbex query 'search index=main | stats count BY host | collect index=resume'
urbex query 'search index=resume | table host, count'
```

### `datamodel` — restreindre à un data model

`datamodel <Nom>` ne conserve que les événements qui portent **tous** les
champs déclarés par le modèle, et ajoute le champ `datamodel`.
Exemple : `urbex query 'search index=main | datamodel Web | fields datamodel, uri'`.

### `tags` — poser les tags

`tags` ajoute le champ `tags` : la liste des étiquettes de l'événement,
séparées par des virgules.
Exemple : `urbex query 'search index=main | tags | fields tags'`
→ `server_error,web,web_access` (tag `web` par sourcetype, `web_access` et
`server_error` par champs présents).

### `eventstats` et `streamstats` — statistiques le long du flux

`eventstats` calcule une statistique sur **l'ensemble** du resultat et la
reporte sur chaque evenement ; `streamstats` calcule une statistique
**cumulée** le long du flux.

```bash
urbex query 'search index=main | eventstats avg(bytes)'
urbex query 'search index=main | streamstats count by host'
```

`streamstats` accepte une **fenetre glissante** :

- `window=N` : la fenetre porte sur les N derniers evenements ;
- `time_window=<duree>` : la fenetre porte sur la derniere duree.

```bash
urbex query 'search index=main | streamstats window=5 count by host'
```

La fenetre **se termine sur l'evenement courant** : elle le contient, avec
les N-1 evenements qui le precedent (pour `window=N`) ou ceux de la
duree ecoulee (pour `time_window`). Splunk exclut l'evenement courant par
defaut et attend `current=1` pour l'inclure : ici, il est toujours
inclus. Chaque groupe de `by` a sa propre fenetre ; une fenetre est
limitee a 10 000 evenements.

## 4. `tstats` — statistiques temporelles

```
tstats <agrégations> FROM datamodel=<Nom> [WHERE <termes>] [BY <champs>] [span=<durée>]
```

- Les **agrégations** sont celles de `stats` (sans parenthèses).
- `FROM datamodel=X` : le data model porte sa propre recherche, exécutée
  comme une tête de pipeline. C'est le seul `FROM` accepté.
- `WHERE` : filtrage supplémentaire sur les événements issus du modèle.
- `BY` : regroupement.
- `span=<durée>` : découpe le temps en seaux ; le début du seau est exposé
  dans le champ `_time`.

Les durées acceptées :

| Unité | Exemple | Durée |
|---|---|---|
| secondes (`s`) | `30s` | 30 s |
| minutes (`m`) | `5m` | 5 min |
| heures (`h`) | `1h` | 1 h |
| jours (`d`) | `2d` | 48 h |
| semaines (`w`) | `1w` | 7 j |

Les formes longues sont acceptées (`sec`, `seconds`, `min`, `minutes`,
`hour`, `hours`, `day`, `days`, `week`, `weeks`). Une durée nulle ou une
unité inconnue est refusée : `durée « 10x » invalide`.

```bash
urbex query 'search index=main | tstats count FROM datamodel=Web BY status span=1h'
```

→ 3 lignes, `_time = 1466784000000` (début de l'heure, soit
2016-06-24T16:00:00Z), avec `count` = 2, 1 et 1.

Le résultat d'une requête `tstats` **sur un data model** est mémorisé : une
requête répétée — le cas typique d'un tableau de bord — ne relit pas l'index.
La durée de validité du résumé se règle dans `server.conf` :
`[datamodel] summaryTTL = 300` (secondes). Splunk, lui, maintient un index
de résumé par le processus d'accélération.

## 5. Les limites connues

Cette section est volontairement exacte : elle décrit ce que le moteur **ne
fait pas**.

- **Pas d'accumulation par fenêtre** au-delà de `streamstats` : ni
  `current=`, ni `reset_on_change=`.
- **Pas de sous-requête par `sid`** : une sous-recherche s'écrit entre
  crochets et ne peut pas référencer une autre recherche par son `sid`.
- **Les jokers portent sur un mot**, pas sur une phrase : `err*` trouve
  les événements dont un mot commence par « err ». Comme la recherche
  plein texte, ils ignorent la casse.
- **Les jokers ne sont pas poussés tels quels dans l'index** : le moteur
  d'index applique un motif large pour réduire les candidats, puis la
  correspondance exacte est vérifiée sur l'événement. Une negation par
  joker (`host!=web0*`) n'est donc pas accélérée par l'index.
- **Pas de recherche floue**, pas de synonymes, pas de stemming.
- **La casse** : l'index est en minuscules, donc la recherche plein texte est
  **insensible à la casse**, là où Splunk est sensible. Les métadonnées
  (`host`, `source`, `sourcetype`) restent sensibles à la casse.
- **Pas d'extraction à la recherche** : les champs sont figés à l'indexation
  (sauf ceux fournis par l'expéditeur via HEC). `rex` extrait des groupes
  nommés d'une expression régulière, `spath` découpe un chemin, mais aucun
  changement ne modifie l'index.
- **Pas de `stats` sur une fenêtre temporelle** ; seul `tstats` sait
  découper le temps.
- **Pas de lookup « inline » dans une requête** : une table se désigne par
  son nom dans le KV store (`data/kvstore/<table>.csv`) ou par son nom de
  fichier (`urls.csv`) ; elle ne peut pas être définie dans la commande
  elle-même.
- **Les agrégations ignorent les valeurs non numériques** : `sum` et `avg`
  ne retenent que les champs convertibles en `f64`.
- **Les jobs sont en mémoire** : les résultats d'une recherche disparaisent au
  redémarrage du serveur.
- **Le nombre de résultats est plafonné** : par `--max` (CLI, 100 par
  défaut), `max_count` (API, 10 000 par défaut) ou 10 000 (serveur MCP).
- **Une commande inconnue est une erreur**, mais un **champ** inconnu n'en est
  pas une : il vaut `null` et les filtres correspondants ne sélectionnent
  rien.
- **Un `search` en milieu de pipeline ne change pas d'index** : il filtre
  les événements déjà produits. Le choix de l'index ne se fait qu'en tête
  de recherche.
- **`map` rejoue la recherche de tête**, pas les commandes qui précèdent :
  il doit suivre directement la recherche, sinon la commande est refusée.
- **`gentimes` remplace le flux courant**, comme toute commande
  génératrice : le flux produit ne porte que `_time`.
- **Les champs multi-valeurs viennent du pipeline** (`split`,
  `mvappend`, `stats values`, …) : ils ne sont pas extraits à l'indexation.
  `mvfilter` n'est pas implémenté. `collect` n'accepte que `index=`
  (pas de `output_format=hec` ni de `marker=`).
- **SPL2** : seule la forme SQL `SELECT ... FROM ...` est reconnue (voir
  section 7), avec un sous-ensemble de clauses ; les définitions `let`,
  `import`, `function`, les jointures, les sous-requêtes et les types
  explicites de SPL2 ne sont pas implémentés.

## 6. Exemples complets

### 6.1 Tableau de bord des erreurs

```bash
urbex query 'search index=main status>=400 | eval ko = if(status=500, "serveur", "client") | stats sum bytes AS volume by ko'
```

→ `ko = client`, `volume = 599.0` (512 + 87 octets).

### 6.2 Enrichissement puis filtrage

```bash
urbex query 'search index=main | lookup urls uri AS page | where isnotnull(page) | fields uri, page'
```

→ 2 événements (`/index.html` et `/api/login`), les deux autres étant écartés
faute de correspondance.

### 6.3 Fenêtre temporelle et comptage

```bash
urbex query 'search index=main earliest="2016-06-24T16:11:05Z" latest="2016-06-24T16:11:07Z" | stats dc uri AS pages'
```

→ `pages = 2.0` (`/admin` et `/health`).

### 6.4 Texte libre

`urbex query 'search index=main health'`

`index=main` est une sélection d'index, pas un terme : la seule contrainte
est le mot `health`, qui ne figure que dans une ligne du fichier (`/health`).
Pour une alternative entre deux mots, utilisez `OR` entre termes plein texte :
`search GET OR POST`.

## 7. SPL2 — la forme SQL (`SELECT ... FROM ...`)

Splunk SPL2 est bimodal : il accepte la forme SPL en tubes et une forme SQL.
Urbex sait lire la forme SQL et la traduit en pipeline interne. Les mots-clés
sont insensibles à la casse ; les chaînes peuvent être entre `'...'` ou
`"..."`.

```
SELECT [DISTINCT] <élément> [, <élément> ...]
FROM <index>
[WHERE <expression>]
[GROUP BY <champ> [, ...] | GROUPBY ... | BY ...]
[HAVING <expression>]
[ORDER BY <champ> [ASC|DESC] [, ...] | ORDERBY ...]
[LIMIT <n>] [OFFSET <m>]
```

- **FROM** : un seul index (nom nu, `index=nom` accepté). La requête
  commence par une recherche sur cet index.
- **WHERE** : expression SPL ou SQL (`=`, `!=`, `<>`, comparaisons, `AND`,
  `OR`, `XOR`, `NOT`, `LIKE`, `NOT LIKE`, `IN (…)`, `NOT IN (…)`,
  `BETWEEN … AND …`, `NOT BETWEEN … AND …`, `IS NULL`, `IS NOT NULL`,
  `CASE [expr] WHEN … THEN … [ELSE …] END`, fonctions d'eval telles que
  `IF`).
- **SELECT** : noms de champs, `*`, expressions calculées (`expr AS alias`,
  alias obligatoire, y compris `CASE` et les expressions d'agrégats comme
  `sum(taille) / count(*) AS moyenne`) ou agrégations (`count(*)`,
  `count(champ)`, `count(DISTINCT champ)`, `sum`, `avg`, `min`, `max`,
  `values`, `distinct`, `dc`). Sans `AS`, le nom de colonne est le nom de
  la fonction, comme pour `stats`.
- **GROUP BY** : champs simples (regroupement `stats ... by ...`) ou
  `SPAN(champ, <durée>)` / `SPAN champ, <durée>` (découpage par `bin` avant
  l'agrégation). Avec un `GROUP BY`, les champs libres des éléments non
  agrégés de `SELECT` doivent appartenir au `GROUP BY` ; les alias de champs
  groupés sont calculés par `eval`, y compris pour les métadonnées.
- **HAVING** : filtre appliqué **après** l'agrégation (`where` après
  `stats`). Il peut citer les alias de sortie, les champs du `GROUP BY` et
  les agrégations (`count(*)`, `sum(bytes)`, …), même absentes de `SELECT` :
  celles-ci sont alors calculées dans une colonne cachée `_agg_N`, retirée
  du résultat final. Pour filtrer sur `count(DISTINCT champ)`, sélectionner
  la colonne avec un alias puis filtrer sur cet alias.
- **ORDER BY** : noms de champs ou d'alias de sortie, ou position `1..n`
  dans la liste `SELECT` (ex. `ORDER BY 2 DESC`), avec `ASC` (défaut) ou
  `DESC` ; traduit en `sort`.
- **LIMIT / OFFSET** : `limit` / `offset` sur le flux trié, dans l'ordre ou
  l'autre ; traduit en `head` avec décalage.
- **Mélange** : un tube SPL peut prolonger la requête :
  `SELECT host, status FROM main WHERE status >= 400 | stats count by status`.

Exemples :

```sql
SELECT host, count(*) AS n
FROM main
WHERE status = '404' OR status = '500'
GROUP BY host
ORDER BY n DESC
LIMIT 5
```

```sql
SELECT DISTINCT host FROM main ORDER BY host LIMIT 10 OFFSET 20
```

```sql
SELECT taille, count(*) AS n
FROM main
GROUP BY SPAN(taille, 100)
ORDER BY taille
```

```sql
SELECT uri, host AS machine
FROM main
WHERE uri LIKE '/admin/%' AND host NOT LIKE 'web%'
ORDER BY uri
```

```sql
SELECT host, count(*) AS n, sum(taille) / count(*) AS moyenne
FROM main
WHERE status IN ('200', '404') AND taille BETWEEN 10 AND 300
GROUP BY host
HAVING count(*) >= 2
ORDER BY 2 DESC
LIMIT 5
```

```sql
SELECT host,
       CASE WHEN status = '200' THEN 'ok'
            WHEN status = '404' THEN 'absent'
            ELSE 'erreur' END AS categorie
FROM main
WHERE uri IS NOT NULL
```

Équivalences internes : `WHERE` donne `where`, `GROUP BY` donne `stats ... by ...`
(précédé de `bin` pour `SPAN`), `ORDER BY` donne `sort`, `LIMIT`/`OFFSET`
donnent `head`, et la liste `SELECT` donne `eval` (alias, expressions) puis
`fields`.

### Limites de la forme SQL

- Une seule source après `FROM` (pas de `JOIN`, de virgule ni de
  sous-requête) ; le `FROM` est un index, pas un data model.
- `IN` n'accepte qu'une liste de valeurs scalaires (pas de `IN (SELECT …)`).
- `HAVING` exige une agrégation dans `SELECT` ou un `GROUP BY` ; ses
  agrégations portent sur un champ simple (ou `count(*)`). Pour
  `count(DISTINCT champ)`, sélectionner la colonne avec un alias puis
  filtrer sur cet alias.
- `ORDER BY` accepte des noms de champs ou d'alias et des positions `1..n`
  (pas d'expression calculée ni de position avec `SELECT *`).
- Les agrégations portent sur un champ simple (`count(DISTINCT champ)` pour
  le comptage distinct) ; les expressions d'agrégats combinent ces
  agrégations (`sum(x) / count(*)`), mais une agrégation sur une expression
  (`sum(x * 2)`) reste refusée.
- `SELECT DISTINCT` n'accepte que des noms de champs (pas de `SELECT DISTINCT *`
  ni d'expression calculée).
- Une expression calculée sans `AS` est refusée.
- `GROUP BY` n'accepte que des champs ou `SPAN`, pas une expression ni un
  alias.
- `CASE` accepte la forme recherchée et la forme simple ; il n'y a pas de
  `CASE` dans `GROUP BY`.
- Les métadonnées (`_time`, `host`, `source`, `sourcetype`, `index`) restent
  présentes dans les événements de sortie, comme avec `fields`.
- Les définitions SPL2 (`let`, `import`, `function`), les types explicites et
  les opérations de conversion `array_*`/`kv_*`/`object_*` ne sont pas
  implémentés.