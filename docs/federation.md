# Sources distantes : conception

État : conception acceptée le 2026-12-29 ; étapes 1 à 6 faites. Ce qui marche est décrit dans
[langage.md](langage.md#index-fédérés) ; ce document garde les choix et la suite.

## 1. But

Interroger en UPL des données qui restent où elles sont (bases SQL, ClickHouse,
OpenSearch, puis d'autres), avec les mêmes commandes que sur un index local :

```
index=federated:prod_logs status>=500 | stats count by host
```

`dbxquery` ne change pas : il envoie une requête écrite dans la langue de la base. Ici,
l'utilisateur n'écrit que de l'UPL.

## 2. Déclarer une source

On reprend les noms de la recherche fédérée de Splunk : un fournisseur dans
`federated.conf`, un index fédéré dans `indexes.conf`. Splunk ne connaît, hors de son cloud, que
`type = splunk` ; les autres types sont ceux d'urbex.

```ini
# federated.conf : ou sont les donnees
[provider://journaux]
type = opensearch
hostPort = search.interne:9200
identity = lecture_journaux      # stanza d'identities.conf

[provider://boutique]
type = db
connection = boutique            # stanza de db_connections.conf, reprise telle quelle

# indexes.conf : ce qu'on y lit
[federated:prod_logs]
federated.provider = journaux
federated.dataset = index:logs-prod-*
federated.timefield = @timestamp
federated.rawfield = message

[federated:ventes]
federated.provider = boutique
federated.dataset = table:public.ventes
federated.timefield = jour
```

`federated.provider`, `federated.dataset`, `federated.timefield` et
`federated.timeformat` sont des clés de Splunk, qui n'emploie les deux dernières que pour
ses fournisseurs autres que Splunk (S3, Security Lake). `rawfield`, `hostfield` et
`sourcetypefield` sont des ajouts d'urbex.

Relevé sur Splunk 10.9 :

- `index=federated:inconnu` ne rend rien, sans message ;
- `index=federated:inconnu OR index=_internal` rend les événements de `_internal` ;
- `| from federated:inconnu` échoue : « Unable to run federated dataset… » ;
- un fournisseur a un nom en lettres, chiffres et `_`.

Non relevé, faute d'index fédéré sur ce Splunk : ce que couvre `index=*`. urbex n'y met
pas les sources distantes : il faut les nommer.

Il faut deux droits : l'index (`federated:prod_logs` dans les index permis du rôle) et,
pour une source SQL, la connexion et son identité, comme avec DB Connect. Les mots de passe sont chiffrés comme ceux de DB Connect. urbex ne fait
que lire.

## 3. Ce que l'utilisateur voit

Chaque ligne ou document devient un événement :

| Champ | Valeur |
|---|---|
| `_time` | le champ `timefield` |
| `_raw` | le champ `rawfield`, sinon la ligne en JSON |
| `index` | `federated:<nom>` |
| `source` | le jeu de données (`logs-prod-*`, `public.ventes`) |
| `host`, `sourcetype` | les champs désignés, sinon le fournisseur et son type |
| autres | les colonnes ou les champs, imbriqués en `a.b` |

- La période de la recherche est toujours transmise à la source. Sans `timefield`, les
  événements n'ont pas de date, la période ne filtre rien et le job le signale.
- Les extractions et correspondances de `props.conf` s'appliquent comme ailleurs.
- Une lecture non agrégée s'arrête aux 100 000 événements les plus récents, avec un
  avertissement, comme `dbxquery`.

## 4. Dans le moteur

Aujourd'hui, la traduction est liée à `dbxquery` et au SQL (`langage/bases.rs`). On la
place derrière un trait, dont le SQL devient une implémentation :

```rust
trait Distante {
    fn champs(&self) -> &[Colonne];
    /// Ajoute ce que la source sait filtrer. Faux : urbex doit refiltrer.
    fn filtrer(&mut self, r: &R, periode: Periode) -> bool;
    /// Une page d'evenements, du plus recent au plus ancien.
    fn page(&mut self, avant: Option<i64>, n: usize) -> Result<Vec<Ligne>>;
    /// Le resultat partiel d'un `stats` ; `None` si la source ne sait pas le donner.
    fn agreger(&mut self, plan: &Plan) -> Result<Option<Reduit>>;
}
```

`Plan` et `Reduit` existent : ce sont eux que `stats`, `chart`, `timechart` et `top`
emploient déjà, en local comme avec `dbxquery`. Le reste de la chaîne (`flux.rs`) ne
change pas, et toute commande marche sur une source distante, qu'elle soit traduite ou non.

En cluster, la tête de recherche interroge la source elle-même.

## 5. Exactitude

La règle actuelle reste : la source calcule seulement si elle répond comme urbex ;
sinon elle filtre plus large, et urbex refiltre. Elle peut rendre trop, jamais trop peu.

Elle tient pour le SQL. Elle pose un problème avec les moteurs de texte :

- **Les mots seuls** (`error`). OpenSearch découpe le texte autrement que Splunk :
  `foo_bar` et `10.0.0.1` y sont des mots entiers. Transmettre `bar` en perdrait. Pour
  rester exact, il faut lire toute la période et filtrer dans urbex, ce qui est
  impraticable sur de gros volumes.
- **La casse.** `search` l'ignore. Les champs `keyword` la respectent : il faut le
  demander à la source (`case_insensitive`, à vérifier sur la version visée).
- **Les agrégats approchés.** Les agrégations `terms` et `cardinality` le sont. On
  emploie `composite`, exact et paginé ; `dc` reste calculé dans urbex, sauf petit nombre
  de valeurs prouvé.

**Choisi le 2026-12-29 : sur un moteur de texte, les mots seuls emploient la
recherche de texte de la source**, et un message du job le dit. On perd la garantie
d'une réponse identique sur ce seul point (`bar` peut manquer `foo_bar`), contre des
recherches utilisables. Les comparaisons de champs et les calculs restent exacts.

## 6. Étapes

1. Relever le comportement de Splunk (§ 2) : fait.
2. Fait, sans le trait, qui viendra avec la deuxième sorte de source. La déclaration et `index=federated:` sur des **tables SQL** (PostgreSQL,
   SQL Server). Les pilotes existent : on éprouve l'interface sans nouvelle source.
3. **ClickHouse** : un pilote HTTP et un dialecte.
4. **OpenSearch / Elasticsearch**, qui couvre aussi les journaux d'ELK, Graylog et Wazuh.
   Fait : la lecture, le filtrage (`sslRootCAPath` et `useSSL` sur le fournisseur) et les
   calculs par la source (`composite` ; conditions dans
   [langage.md](langage.md#opensearch-et-elasticsearch)). PPL a été écarté : il s'appuie
   sur les mêmes agrégations mais n'en rend que 1 000 groupes sans le dire, et
   Elasticsearch ne l'a pas.
5. Fait : **`type = splunk`**, un autre Splunk ou un autre urbex. Il parle la même langue :
   on lui envoie le début de la recherche, écrit en SPL, au lieu de traduire un plan. Relevé
   sur Splunk 10.9, fédéré avec lui-même : `index` garde le nom distant,
   `splunk_federated_provider` s'ajoute, `metadata` est refusé.
6. **MongoDB** : lecture et filtrage faits. Sans schéma, un filtre envoyé doit couvrir tous les
   types qu'un champ peut prendre. Fait aussi : `stats`, `chart`, `timechart` et `top` par
   `$group`. La source ne tranche que ce qui est sûr ; elle regroupe le reste par valeur brute, et
   urbex juge chaque valeur une fois, pour tous les documents qui la portent.
7. Ensuite, selon le besoin : Loki, VictoriaLogs.

Chaque source se teste comme les bases aujourd'hui : les mêmes recherches, traduites puis
non traduites, doivent donner la même réponse.

## 7. Hors de la première version

- `index=main OR index=federated:x` dans une même recherche : refusé avec un message ;
  `append` permet de réunir les deux.
- `tstats`, `metadata`, `eventcount` et les data models sur une source distante.
- L'écriture vers la source (`dbxoutput` reste le moyen pour le SQL).
- Un écran de réglage dans le front : les sources se déclarent dans les fichiers.
