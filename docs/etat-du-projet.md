# État du projet

## 1. Où en est le projet

Urbex vise le comportement de Splunk Enterprise 10 : mêmes fichiers, mêmes routes,
même SPL. Ce qui était propre à urbex a été retiré ou converti.

**156 tests** : 96 dans `urbex-core` et 1 de comparaison à Splunk, 16 unitaires et 12
d'intégration dans `urbex`, 8 pour le forwarder, 23 pour le serveur MCP. La CI
(`.github/workflows/ci.yml`) rejoue tests, `clippy` et `fmt`.

| Domaine | État |
|---|---|
| SPL | 950 recherches identiques à Splunk sur 961 ([spl.md](spl.md)) |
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
dépôt : voir [spl.md](spl.md). Sans lui, son test passe sans rien comparer.

## 3. Ce qui manque

Par rôle :

- **Forwarder** : `[tcpout]` (protocole S2S), entrées `tcp`, `udp`, `script`,
  événements Windows.
- **Indexeur** : copie des buckets hot, `useACK`, volumes, SmartStore.
- **Search head** : objets `BaseTransaction`, accélération, `srchFilter`,
  `srchIndexesDisallowed`, tags et eventtypes propres à un compte, macros, actions
  d'alerte autres que `webhook`, condition `custom`, `alert.suppress`, export au fil
  de l'eau, commandes SPL listées dans [spl.md](spl.md).
- **Partout** : certificat créé au premier démarrage, jetons JWT, LDAP et SAML,
  rechargement sans redémarrage.

Petites différences de forme : pas de colonne vide `tag::<champ>` pour un champ sans
tag, pas de bloc `tags` dans les résultats JSON, et `| datamodel M O` omet les champs
d'aperçu (`objectSearch`, `previewSearch`…).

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
