# Configuration d'Urbex

Ce repertoire joue le role de `$SPLUNK_HOME/etc` : les fichiers `.conf` y
sont lus au demarrage, avec la meme hierarchie et la meme precedence que
Splunk :

    system/local        priorite la plus forte
    apps/<app>/local
    apps/<app>/default
    system/default      priorite la plus faible

Un meme nom de fichier (`props.conf`, `indexes.conf`, `server.conf`) est
fusionne selon cette precedence : la valeur la plus prioritaire gagne.

Fichiers reconnus :

- `server.conf` : `[splunkd] listen`, `[search] max_concurrent_searches`
- `indexes.conf` : une stanza par index (`homePath`, `coldPath`,
  `maxBucketSize`, `maxAge`, `maxTotalAge`)
- `props.conf` : regles d'extraction index-time (`KV_MODE`,
  `FIELD_DELIMITERS`, `EXTRACT-<n>`)

Le chemin de la configuration se regle avec `--etc`, la base des index avec
`--data`. Sans `--etc`, Urbex demarre avec une configuration par defaut
(index `main`, ecoute sur 127.0.0.1:8089).
