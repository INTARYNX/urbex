# urbex-mcp

Serveur [MCP](https://modelcontextprotocol.io) (Model Context Protocol) pour le
moteur Urbex : il expose les index locaux a un client MCP sous forme d'outils.

Le transport est JSON-RPC 2.0 sur stdio, une requete par ligne. **stdout est
reserve au protocole** : les messages de diagnostic (demarrage, avertissements)
sortent sur stderr.

## Lancement

```sh
cargo run -p urbex-mcp -- --data ./data --etc ./etc --transport stdio
```

| Option | Defaut | Role |
| --- | --- | --- |
| `--data <chemin>` | `./data` | Racine des index (`$SPLUNK_DB`). |
| `--etc <chemin>` | `./etc` | Configuration (`$SPLUNK_HOME/etc`), lue dans les fichiers de Splunk. |
| `--transport <nom>` | `stdio` | Seul `stdio` est implemente ; la valeur est acceptee et ignoree. |

Le serveur ouvre les index au demarrage, puis sert les requetes jusqu'a la
fermeture de stdin. Il ne modifie jamais les donnees : il ne fait que lire.

## Outils

| Outil | Parametres | Resultat |
| --- | --- | --- |
| `urbex_search` | `query` (chaine, obligatoire), `max_count` (entier, 100 par defaut) | Evenements trouves, au format JSON (`_time`, `_raw`, `index`, `host`, `fields`...). |
| `urbex_list_indexes` | aucun | Index ouverts, nombre de buckets et nombre d'evenements. |
| `urbex_server_info` | aucun | Version du moteur, nombre d'index, instant de demarrage. |
| `urbex_fields` | aucun | Champs disponibles : metadonnees indexees et champs extraits. |
| `urbex_datamodels` | aucun | Data models (`data/models/*.json`), leurs objets et leurs champs. |
| `urbex_tags` | aucun | Tags de `tags.conf`, avec leur champ et leur valeur. |
| `urbex_saved_searches` | aucun | Recherches de `savedsearches.conf`, applications et comptes confondus. |

`urbex_search` attend une requete UPL, le langage d'Urbex, compatible avec le SPL de Splunk ;
`search` est ajoute s'il manque. Les macros sont developpees ; `rest`, `loadjob` et
`savedsearch` demandent le serveur.

Le serveur n'applique pas les roles : qui peut le lancer peut tout lire.

## Exemple de configuration d'un client MCP

```json
{
  "mcpServers": {
    "urbex": {
      "command": "urbex-mcp",
      "args": ["--data", "/opt/urbex/data", "--etc", "/opt/urbex/etc", "--transport", "stdio"],
      "env": {}
    }
  }
}
```

## Notes

- Une ligne JSON invalide est signalee par une erreur `-32700` ; le serveur
  continue de repondre aux requetes suivantes.
- Un outil inconnu renvoie une erreur `-32602`, une methode inconnue `-32601`.
- Les notifications (requetes sans `id`) ne produisent aucune reponse.
