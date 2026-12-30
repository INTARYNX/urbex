# Configuration

This directory is Splunk's `$SPLUNK_HOME/etc`: same files, same keys, same precedence
(`system/local`, then `apps/<app>/local`, `apps/<app>/default`, `system/default`).

`system/default` holds the shipped values: do not change it. Settings go to
`system/local` or to an app.

No account is shipped. Before the first start, create `system/local/user-seed.conf`:

    [user_info]
    USERNAME = admin
    PASSWORD = <at least 8 characters>

urbex derives `passwd` from it. Delete `user-seed.conf` afterwards.

The files are described in `docs/configuration.md`.
