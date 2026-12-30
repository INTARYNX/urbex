# Operations and deployment

## 1. Roles

| Role | What it does | What it does not do |
|---|---|---|
| **Forwarder** | reads files, sends the raw text | no line breaking, no date, no fields |
| **Indexer** | splits, timestamps, stores, replicates, returns the searched events | does not extract fields at index time |
| **Search head** | knows fields, tags, models, alerts; queries the indexers and computes | receives no data |
| **Manager** | follows the peers and decides on copies | holds no data |

`urbex` plays the last three roles according to `server.conf`; `urbex-forwarder` is
separate. A single node (`mode = disabled`) is both indexer and search head.

```
 forwarders ──HEC──▶ indexers (peers) ◀───searches──── search head ◀── users
                          │   ▲                            │
                  reports │   │ orders                     │ list of peers
                          ▼   │                            ▼
                         manager ◀─────────────────────────┘
```

## 2. A single node

```bash
export SPLUNK_HOME=/opt/urbex SPLUNK_DB=/opt/urbex/var/lib/splunk
mkdir -p $SPLUNK_HOME/etc/system/local && cp -r etc $SPLUNK_HOME/
cat > $SPLUNK_HOME/etc/system/local/user-seed.conf <<'CONF'
[user_info]
USERNAME = admin
PASSWORD = a-password
CONF
urbex start
```

The first start creates an authority and a certificate in `etc/auth`: the API is HTTPS.
To listen elsewhere than on `127.0.0.1`, change `mgmtHostPort`, delete `server.pem` if
it already exists and restart: it is made again with the new address. Give `cacert.pem`
to clients, never `ca.pem`.

### Without installing: `urbex portable`

This is also what `urbex` without arguments does, hence a double-click. It needs a
program built with the front (see the [README](../README.md)).

```bash
urbex portable --dir /path/to/folder --no-browser
```

- Everything is in `urbex-data`, next to the program, or in `--dir`: `etc` and
  `var/lib/splunk`. The folder can be copied to another machine, with urbex stopped.
- The browser opens signed in as administrator, through a link valid for one minute and
  once. Starting the program again reopens the page without starting a second urbex. The
  session lasts seven days without use, or until urbex stops.
- The password of the `admin` account is drawn at random and written nowhere. To sign in
  another way, choose one in Administration, Accounts.
- Whoever can read the folder can open a session: `var/run/urbex/portable.json` holds the
  key of the links.
- Front and API listen on this computer only. If 8000 or 8089 is taken, urbex takes the
  next free port; a restart asked from Administration keeps the same ones.
- `etc/system/default` is rewritten by each version; your own settings go to `local`.
- Closing the window or Ctrl+C stops urbex. With `--no-browser`, it starts without
  opening a page.

## 3. Distributed search without a cluster

On the search head:

```
# distsearch.conf
[distributedSearch]
servers = https://idx1:8089, https://idx2:8089
```

Search head and indexers share `[clustering] pass4SymmKey` in `server.conf`. Splunk uses
a key exchange here, which urbex does not have.

Nodes check each other's certificates: copy `etc/auth/ca.pem` and `cacert.pem` of the
first node to the others before their first start. The same applies to a cluster.

The search head computes everything: indexers return the events of the time range, the
indexes and the words searched for. A silent indexer does not stop the search; the job
carries a warning and its result is partial.

## 4. Indexer cluster

```
# manager
[clustering]
mode = manager
replication_factor = 3
search_factor = 2
pass4SymmKey = secret

# each indexer
[clustering]
mode = peer
manager_uri = https://manager:8089
pass4SymmKey = secret

# search head
[clustering]
mode = searchhead
manager_uri = https://manager:8089
pass4SymmKey = secret
```

- `replication_factor` counts all the copies of a bucket, original included. At least as
  many peers are needed.
- Each peer reports its buckets to the manager every `heartbeat_period` seconds and
  receives the copies to make. After `heartbeat_timeout` seconds of silence it is
  considered gone and its copies are made again elsewhere.
- A single copy of each bucket answers searches, the others wait.
- `register_search_address` gives the address to announce when `mgmtHostPort` listens on
  all interfaces.
- The old names `master`, `slave` and `master_uri` are accepted.

Limits:

- **A hot bucket is not copied**: Splunk replicates as it goes, urbex when the bucket
  closes. Losing a peer loses its hot bucket. A peer closes its own at each start;
  `roll-hot-buckets` does it on demand.
- `search_factor` is read but every copy is searchable.
- Right after a restart of the manager, events may count twice, until all peers have
  reported.
- There is only one manager. Without it, searches go on with the last known peers.

State: `GET /services/cluster/manager/peers` on the manager,
`GET /services/search/distributed/peers` on the search head.

## 5. Forwarder

```bash
SPLUNK_HOME=/opt/urbexforwarder urbex-forwarder start
```

It sends to the HTTP collection of urbex **or of Splunk**. The read position of each file
is kept in `$SPLUNK_HOME/var/lib/splunk/fishbucket` and only moves forward after the
indexer agrees: a failure loses nothing, but a stop between the agreement and the writing
of the position may send a batch again. The files themselves act as a queue; a file
deleted before being read is lost. Rotation by renaming is followed. Ports and scripts
have no such reserve: during a failure, a TCP sender or a script waits, and excess UDP
messages are lost.

An urbex server reads the same inputs. There, a position moves as soon as the event is in
the indexer's queue: a brutal stop, before the next save of the index (once a minute),
may lose the last events read. A normal stop loses none.

The forwarder checks the indexer's certificate: copy its `etc/auth/cacert.pem` and give
it in `sslRootCAPath`.

### Seeing the forwarders

Every 30 s, each `urbex-forwarder` sends to `_internal` the line Splunk writes for its
own forwarders. The same search shows them on urbex and on Splunk, all together:

```
search index=_internal group=tcpin_connections fwdType=* | stats latest(_time) latest(sourceIp) latest(version) sum(kb) by hostname
```

- `hostname` is the `serverName` of `server.conf`; `guid`, drawn at the first start, is
  kept in `etc/instance.cfg`. Copying an installation without deleting this file makes
  two machines pass for one.
- `kb` counts what the indexer accepted; `connectionType=http` tells these lines from
  Splunk's.
- `sourceIp` is the address the machine knows for itself: behind address translation,
  that is the private one.
- A token limited to some indexes must allow `_internal` too. Otherwise data goes
  through, but the machine stays invisible, and its log says so once.

Urbex-front shows this list, and prepares the files of a new machine.

### Distributing the configuration

An urbex server gives their apps to forwarders, Splunk's as well as `urbex-forwarder`:

1. On the server, put the app in `etc/deployment-apps` and create a server class
   ([configuration.md](configuration.md#distributing-serverclassconf)), by hand or in
   Urbex-front.
2. On the machine, write `deploymentclient.conf`
   ([configuration.md](configuration.md#receiving-its-configuration-deploymentclientconf)),
   then restart.
3. Follow the installation: `GET /services/deployment/server/clients`, or Urbex-front.

- **The protocol has no account.** Whoever reaches the management port can take the name
  of a machine and read its apps, tokens included. Restrict that port with the firewall.
  Urbex does not check Splunk 10's signature: if `pass4SymmKey` is set in `[deployment]`
  of `server.conf`, it distributes nothing.
- An app may hold scripts: the `edit_deployment_server` right allows running a program on
  every machine.
- Deleting a class, or removing a machine from it, removes its apps from the machine.
- The list of machines is kept in `$SPLUNK_DB`, under `deployment/clients.json`.

## 6. Alerts

The search head runs scheduled searches at most once a minute, with the rights of their
owner. A cron missed during a stop is not caught up, and a search is skipped if the
previous one is still running (`max_concurrent`). See [api.md](api.md) for creation and
conditions, [configuration.md](configuration.md#101-alert-actions) for actions.

Each action leaves a trace, with the error in case of failure:

```
search index=_audit action=alert_action info=failed | table _time ss_name alert_action error
```

## 7. Audit and monitoring

Sign-ins, searches and refusals are events of the `_audit` index, reserved by default to
the `admin` role:

```
search index=_audit action=search | stats count by user
search index=_audit info=denied | table _time user capability
```

`GET /services/data/indexes` gives the size and number of events of each index. Server
traces go to stderr; `_internal`, kept 30 days, only receives the news of the forwarders.

## 8. MCP server

`urbex-mcp` gives an assistant read access to the local indexes. It reads the same files
as the server and does not apply roles: whoever can start it can read everything. See
[crates/urbex-mcp/README.md](../crates/urbex-mcp/README.md).

## 9. Good practice

- Back up `etc` (certificates, accounts, searches, dashboards) and `$SPLUNK_DB`.
- Set `coldToFrozenDir` if frozen data must be kept.
- A frozen bucket put back into `thaweddb` becomes searchable again at restart.
- Bound searches in time: whatever is not reduced while reading is limited to 500,000
  rows, with a warning (see [language.md](language.md)).
