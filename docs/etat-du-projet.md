# État du projet

## 1. Où en est le projet

Urbex vise le comportement de Splunk Enterprise 10 : mêmes fichiers, mêmes routes,
langage compatible. Ce qui était propre à urbex a été retiré ou converti.

**162 tests** : 100 dans `urbex-core` et 1 de comparaison à Splunk, 16 unitaires et 14
d'intégration dans `urbex`, 8 pour le forwarder, 23 pour le serveur MCP. La CI
(`.github/workflows/ci.yml`) rejoue tests, `clippy` et `fmt`.

| Domaine | État |
|---|---|
| Langage UPL | 950 recherches identiques à Splunk sur 961 ([langage.md](langage.md)) |
| Fichiers `.conf`, tags, eventtypes, data models | formats de Splunk |
| API REST, HEC, jobs, alertes | routes et réponses de Splunk, sous-ensemble ([api.md](api.md)) |
| Forwarder | lit des fichiers, envoie en HEC vers urbex ou Splunk |
| Cluster, recherche distribuée | rôles de Splunk, protocole propre à urbex |
| Serveur MCP | en plus de Splunk |
| Interface web | dans un autre dépôt ; elle vise urbex et Splunk sans distinction |

## 2. Reprendre en local

```bash
cargo build --workspace
cargo test --workspace

export SPLUNK_HOME=$PWD/essai
mkdir -p essai && cp -r etc essai/ && mkdir -p essai/etc/system/local
printf '[user_info]\nUSERNAME = admin\nPASSWORD = motdepasse\n' > essai/etc/system/local/user-seed.conf
./target/debug/urbex add oneshot tests/data/access.log -sourcetype access_combined
./target/debug/urbex search 'index=main | stats count by status'
./target/debug/urbex start
```

La comparaison à Splunk demande un Splunk et `compat/reference.json`, absent du
dépôt : voir [langage.md](langage.md). Sans lui, son test passe sans rien comparer.

## 3. Ce qui manque

Par rôle :

- **Forwarder** : `[tcpout]` (protocole S2S), entrées `tcp`, `udp`, `script`,
  événements Windows.
- **Indexeur** : copie des buckets hot, `useACK`, volumes, SmartStore.
- **Search head** : objets `BaseTransaction`, accélération, tags et eventtypes propres à un compte, actions
  d'alerte autres que `webhook`, condition `custom`, `alert.suppress`, export au fil
  de l'eau, `rest` sur les indexeurs, commandes listées dans [langage.md](langage.md).
- **Partout** : clé privée chiffrée (`sslPassword`), jetons JWT, LDAP et SAML,
  rechargement sans redémarrage.

Petites différences de forme : pas de colonne vide `tag::<champ>` pour un champ sans
tag, pas de bloc `tags` dans les résultats JSON, et `| datamodel M O` omet les champs
d'aperçu (`objectSearch`, `previewSearch`…).

### Vitesse et volume

Mesure du 2026-12-27, version release, 2 millions d'événements (211 Mo) dans un index,
sur la même machine que Splunk 10.9 (lui dans un container) :

| Opération | urbex | Splunk |
|---|---|---|
| Collecte HEC des 2 millions | 41 s | 9,4 s |
| Mot rare, 10 trouvés | 0,18 s | 0,11 s |
| `stats` par champ, 400 000 lus | 4,7 s | 0,87 s |
| `timechart`, 400 000 lus | 4,6 s | 0,81 s |
| `tstats count`, 2 millions | faux | 0,09 s |
| `champ=valeur`, 393 trouvés | faux | 0,13 s |
| `head 50` | faux | 0,11 s |

**Au-delà de 500 000 événements candidats, la réponse est fausse**, avec un avertissement
« Resultat partiel » dans le job. Les candidats sont ceux de la période, des index et des
mots cherchés ; urbex en garde 500 000 dans l'ordre de l'index, pas les plus récents :
`head 50` ne rend donc pas les derniers. `champ=valeur`, `head` et `tstats count` ne
sont pas traités par l'index, et chaque événement est relu en entier.

## 4. Pièges

- `cargo test -p urbex-core` ne reconstruit pas le binaire `urbex`.
- Sous Windows, un `urbex.exe` en marche bloque sa recompilation.
- Les tests d'intégration démarrent de vrais serveurs sur des ports libres et laissent
  leurs répertoires sous `target/`.

## 5. Règles de travail

- **La langue de travail est le français.** Les commentaires de code sont en ASCII
  non accentué.
- **La référence est un vrai Splunk** : un comportement se relève, il ne se devine pas.
- **Commiter petit et souvent**, avec les tests et la documentation du changement.
- **Pas de génération d'images.**
