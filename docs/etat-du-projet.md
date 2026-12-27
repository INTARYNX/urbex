# État du projet et reprise en local

Ce document est le point d'entrée de la reprise : il dit où en est le
projet, comment le faire tourner, quels pièges ont été rencontrés et ce qui
reste à faire.

## 1. Où en est le projet

Le socle fonctionnel est complet et testé : **261 tests verts** (210 core,
14 intégration, 25 MCP, 6 forwarder, 6 binaire `urbex` dont 2 CSV), `clippy`
sans avertissement, `fmt` propre ; le workflow CI (`.github/workflows/ci.yml`)
rejoue ces vérifications.

| Domaine | État |
|---|---|
| Ingestion pipelinee, contre-pression, segmentation | fait |
| Index Tantivy par bucket, cycle hot / warm / cold | fait |
| Moteur SPL : recherche, filtres, transformations, agrégations, forme SQL SPL2 | fait |
| API REST `/services/...`, jobs, export direct, collecte HEC | fait |
| RBAC (utilisateurs, rôles, capacités), journal d'audit | fait |
| Cluster d'indexeurs (répartition RF, reprise après redémarrage, recherche distribuée) | fait |
| Transport TLS (serveur, forwarder, webhook, client interne) | fait |
| Data models, tags, `tstats`, KV Store, lookups | fait |
| Recherches sauvegardées, cron, alertes (log, webhook, script) | fait |
| Forwarder léger avec spool sur disque | fait |
| Serveur MCP | fait |
| Interface web | hors périmètre validé |

Le détail des commandes SPL et de leurs limites est dans
[spl.md](spl.md) ; les divergences assumées avec Splunk sont listées dans la
section « Divergences assumées » du [README](../README.md) et dans la section
« limites connues » de [spl.md](spl.md).

## 2. Reprendre en local

### Prérequis

Rust **1.101** suffixe : aucune dépendance système ni service externe n'est
requis (pas de base, pas de serveur web).

```bash
git clone git@github.com:INTARYNX/urbex.git
cd urbex
cargo build --workspace
cargo test --workspace
```

### Premier essai

```bash
# ingestion
./target/debug/urbex --data ./data --etc ./etc ingest \
  --file tests/data/access.log --index main --host web01 --sourcetype access_combined

# recherche
./target/debug/urbex --data ./data --etc ./etc query 'search index=main | stats count by host' --output csv

# serveur
./target/debug/urbex --data ./data --etc ./etc serve --bind 127.0.0.1:8089
```

Le serveur refuse toute connexion tant que `etc/system/default/users.conf`
ne déclare aucun compte : sans compte, `POST /services/auth/login` répond
`401`. Les comptes de démonstration sont `admin` / `admin` et
`analyste` / `analyste` — **à changer avant toute exposition réseau**.

```bash
SESSION=$(curl -s -X POST http://127.0.0.1:8089/services/auth/login \
  -d 'username=admin&password=admin' | jq -r .sessionKey)
curl -s -H "Authorization: Urbex $SESSION" \
  'http://127.0.0.1:8089/services/search/jobs/export?search=search%20index%3Dmain'
```

## 3. Pièges connus

### Rust 1.101

- **Les motifs de garde imbriqués sont expérimentaux** : la forme
  `Some(Tok::Op(ref o) if o == "=")` ne compile pas de façon stable.
  Le parseur utilise un helper `est_egal(index)` : s'y conformer.
- `chrono` n'analyse pas `%Y-%m-%dT%H` : les périodes sont calées par
  troncure d'époque (`rem_euclid`), pas par le parseur de format.
- `Utc.timestamp_millis_opt` renvoie un `LocalResult` (pas un `Try`) :
  utiliser `DateTime::from_timestamp_millis`.
- `Duration::saturating_mul` prend un `u32`.
- `VecDeque::as_slices()` renvoie un tuple : utiliser `make_contiguous()`.

### Tests

- `cargo test -p urbex-core` **ne reconstruit pas** `target/debug/urbex` :
  lancer `cargo build` avant les tests qui pilotent le binaire (CLI).
- Les tests d'intégration démarrent un vrai serveur sur un port libre et
  laissent un répertoire de travail par test sous
  `target/test-integration/`.

### Bac à sable (spécifique à l'environnement de développement précédent)

Ces points ne concernent pas une machine locale, mais ils expliquent les
relances de compilation vues dans l'historique :

- le NAS produit des `rustc interrupted by SIGBUS` intermittents — **relancer
  le build jusqu'à ce qu'il aboutisse**, il se termine correctement ;
- `rm -rf` peut échouer sur `Directory not empty` : recommencer ;
- `pkill -f` tue le shell courant : préférer `pkill -x`.

## 4. Feuille de route

Par ordre de valeur pour un clone Splunk :

1. **Champs multi-valeurs** (fait) : `FieldValue::Multi`, `mvexpand`,
   `collect`, fonctions `mv*`, `split` multi-valeur.
2. **Commandes SPL manquantes** (fait) : `format` (tableau croisé),
   `selfjoin`, `convert`, `xyseries` / `crosstab`.
3. **TLS** (fait) : serveur HTTPS (`[ssl] cert/key`), forwarder, webhook des
   alertes et client interne en HTTPS ; racines webpki, pas de certificat
   client ni de magasin de CA par fichier.
4. **SPL2** (fait, sous-ensemble SQL) : `SELECT [DISTINCT] ... FROM ...
   [WHERE ...] [GROUP BY ... [SPAN(...)]] [HAVING ...] [ORDER BY ...]
   [LIMIT] [OFFSET]`, prédicats `LIKE` / `NOT LIKE` / `IN` / `BETWEEN` /
   `IS NULL` / `CASE WHEN` et `XOR`, expressions d'agrégats, positions dans
   `ORDER BY`, tubes SPL en prolongement ; `JOIN`, sous-requêtes,
   définitions `let`/`import`/`function` et types explicites restent hors
   périmètre.
5. **Cluster** (fait) : répartition automatique des buckets (placement
   stable par hachage FNV-1a, RF copies sur les pairs, repli si un pair est
   absent), rebalancement au démarrage du master et à la reprise d'un pair
   (`POST /services/cluster/rebalance`), arrêt/redémarrage d'un pair sans
   perte de copie (rolling upgrade), secret partagé `pass4SymmKey` ; pas de
   manager dédié ni de consensus.
6. **`tstats`** : cache de résumés en mémoire (TTL 5 min) au lieu d'un
   index de résumé par processus d'accélération.
7. **Interface web** : hors périmètre tant qu'il n'est pas redemandé.

## 5. Règles de travail

- **La langue de travail est le français** : code, commentaires, messages
  d'erreur, documentation. Les commentaires de code sont volontairement en
  ASCII non accentué.
- **Commiter petit et souvent** : un commit par unité de travail cohérente,
  poussé après chaque commit sur `origin/master`. Ne pas empiler puis
  découper après coup.
- **Chaque changement est testé et documenté** : tests unitaires dans le
  crate concerné, mise à jour de `docs/` quand le comportement change.
- **Pas de génération d'images** : réutiliser ou réparer les images
  existantes plutôt que d'en produire.
