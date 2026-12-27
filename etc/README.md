# Configuration

Ce repertoire est le `$SPLUNK_HOME/etc` de Splunk : memes fichiers, memes cles,
meme precedence (`system/local`, puis `apps/<app>/local`, `apps/<app>/default`,
`system/default`).

`system/default` porte les valeurs livrees : ne pas le modifier. Les reglages
vont dans `system/local` ou dans une application.

Aucun compte n'est livre. Avant le premier demarrage, creer
`system/local/user-seed.conf` :

    [user_info]
    USERNAME = admin
    PASSWORD = <8 caracteres au moins>

urbex en tire `passwd`. Supprimer ensuite `user-seed.conf`.

Le detail des fichiers est dans `docs/configuration.md`.
