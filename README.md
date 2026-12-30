# Urbex

[![CI](https://github.com/INTARYNX/urbex/actions/workflows/ci.yml/badge.svg)](https://github.com/INTARYNX/urbex/actions/workflows/ci.yml)

**Explore everything. Understand anything.**

A clone of Splunk Enterprise written in Rust, with **Tantivy** as its index engine.

The goal is to reproduce the observable behaviour of Splunk (pipelined ingestion with
back-pressure, inverted index by tokens, schema decided at search time, piped query
language, distributed execution, role-based access control, audit log) without reusing
either the code or the binary formats of the original.

## Status

Urbex takes the files and routes of Splunk Enterprise 10, and its language, UPL, is
compatible with SPL. Behaviour is observed on a real Splunk, then tested.

| Area | Status |
|---|---|
| UPL language | 2,200 searches out of 2,217 answer exactly like Splunk |
| External databases | `dbxquery`, translation to SQL, `dbxlookup` and `dbxoutput`; PostgreSQL, SQL Server, Oracle |
| `.conf` files, tags, eventtypes, data models | Splunk formats |
| REST API, jobs, alerts, HEC collection | Splunk routes and answers, a subset |
| Accounts and roles, indexes and filters per role, audit in `_audit` | done |
| Inputs | files, `batch`, TCP, UDP, scripts, HEC with acknowledgements |
| Forwarder | same inputs, sends over HEC to urbex or Splunk |
| Distributed search, cluster manager / peers / search head | done, with urbex's own protocol |
| MCP server | on top of what Splunk has |
| Web interface | separate repository, can be built into the program |

## Architecture

The roles are those of Splunk:

| Role | Work |
|---|---|
| forwarder | reads files and sends the raw text |
| indexer | splits, timestamps, stores, replicates |
| search head | extracts fields, applies tags and models, computes, alerts |
| manager | coordinates the peers, holds no data |

```
crates/urbex-core/           library
  src/ingest.rs              indexing: line breaking, timestamps, routing
  src/index.rs               Tantivy buckets, hot/warm/cold/frozen cycle
  src/cluster.rs             heartbeats, placement and copy of buckets
  src/connaissances.rs       props, transforms, eventtypes, tags, models
  src/datamodel.rs           Splunk data models
  src/config.rs              reading of .conf files and precedence
  src/auth.rs, audit.rs      accounts, roles, log
  src/langage/               UPL engine

crates/urbex/                indexer, search head or manager
  src/main.rs                command line
  src/rest.rs, api.rs        shape of the answers, administration routes
  src/recherche.rs, jobs.rs  searches and results
  src/objets.rs, alertes.rs  saved searches, views, scheduler
  src/hec.rs                 HTTP collection
  src/noeud.rs               distributed search and cluster

crates/urbex-forwarder/      forwarder
crates/urbex-mcp/            MCP server (JSON-RPC 2.0 over stdio)
```

Names inside the code are in French.

### Index model

A Splunk index is a directory of buckets. Each bucket is a complete Tantivy index
(hence a self-contained directory), which can be routed, compressed or moved on its own.

| State | Directory | Searchable |
|---|---|---|
| hot | `db/hot_v1_N` | yes (being written) |
| warm | `db/<start>_<end>_<guid>` | yes |
| cold | `colddb/…` | yes |
| frozen | `coldToFrozenDir`, otherwise deleted | no |

Tantivy schema:

| Field | Type | Role |
|---|---|---|
| `_time` | i64 (fast + stored) | timestamp, time filter |
| `host`, `source`, `sourcetype` | whole text (fast + stored) | metadata indexed exactly |
| `_all` | text | the words of the event |
| `_raw` | stored text | raw event, read again after filtering |
| `_fields` | stored text (JSON) | indexed fields (HEC, `WRITE_META`) |
| `_valeurs` | whole text | values the text does not spell that way |

A search builds a "lispy" predicate (AND of the tokens of the query), then reads the
events back and filters precisely on the raw event. It reads them by pages, newest
first, and computes `stats` or `timechart` while reading, on all cores.

## The UPL language

UPL (Urbex Pipeline Language) chains commands separated by `|`. It is compatible with
Splunk's SPL: on a corpus of 2,217 searches run on a real Splunk 10.9, 2,200 answers
are identical. Commands, known gaps and the method of measure are in
[docs/language.md](docs/language.md).

## Without installing

**Download**: [releases](https://github.com/INTARYNX/urbex/releases), for Windows, Linux
and macOS. They are not signed yet: see [Code signing policy](docs/code-signing.md).

A single program: start it, and the browser opens already signed in. Drop a log, a CSV
or a JSON file there, and search. Settings and data go to `urbex-data`, next to it;
deleting that folder erases everything. Ports already taken are replaced. To build it:

```bash
(cd ../urbex-front/web && npm ci && npm run build)
URBEX_FRONT=$(realpath ../urbex-front/web/dist) cargo build --release -p urbex
./target/release/urbex          # or a double-click
```

Under Git Bash, write `URBEX_FRONT` with the drive: `D:/git/urbex-front/web/dist`.
The rest comes as apps: `examples/urbex_sqlserver` of urbex-front monitors SQL Server.
Details in [operations.md](docs/operations.md).

## Getting started

No account is shipped: `user-seed.conf` creates the first one.

```bash
cargo build --release
export SPLUNK_HOME=$PWD/trial SPLUNK_DB=$PWD/trial/var/lib/splunk
mkdir -p trial/etc/system/local && cp -r etc trial/
printf '[user_info]\nUSERNAME = admin\nPASSWORD = changeme123\n' \
  > trial/etc/system/local/user-seed.conf

./target/release/urbex add oneshot tests/data/access.log -sourcetype access_combined
./target/release/urbex search 'index=main | stats count by status'
./target/release/urbex start
```

The API listens over HTTPS on `127.0.0.1:8089`, with a certificate created at the first
start:

```bash
curl --cacert trial/etc/auth/cacert.pem -u admin:changeme123 \
  https://127.0.0.1:8089/services/search/jobs/export \
  -d output_mode=json --data-urlencode 'search=search index=main | stats count'
```

HTTP collection (port 8088) is opened in `inputs.conf`.

## Forwarder

`inputs.conf` says what to read, `outputs.conf` where to send it:

```
[monitor:///var/log/nginx/*.log]
sourcetype = access_combined

[httpout]
httpEventCollectorToken = <token>
uri = https://indexer:8088
sslRootCAPath = $SPLUNK_HOME/etc/auth/cacert.pem
```

`urbex-forwarder start` only moves forward in a file once the indexer has agreed.
`cacert.pem` is the indexer's, to be copied. `[tcpout]` sends to the forwarder port of a
Splunk or an urbex, and urbex receives Splunk's forwarders (`[splunktcp://9997]`).

An urbex server also distributes their configuration to forwarders, Splunk's included:
see [docs/operations.md](docs/operations.md#distributing-the-configuration).

## MCP server

```bash
./target/release/urbex-mcp --data ./trial/var/lib/splunk --etc ./trial/etc
```

It gives an assistant read access to search, indexes, fields, tags, data models and
saved searches. Details: [crates/urbex-mcp/README.md](crates/urbex-mcp/README.md).

## Differences from Splunk

- Exchanges between nodes are urbex's own: no cluster mixing with Splunk.
- A hot bucket is copied to the other peers only once closed.
- `sslVerifyServerCert` is `true` by default, `false` in Splunk.
- `rest` queries the search head only, not its indexers.

The full list is in [docs/status.md](docs/status.md).

## Documentation

- [docs/configuration.md](docs/configuration.md): files and keys that are applied
- [docs/api.md](docs/api.md): REST API and HTTP collection
- [docs/operations.md](docs/operations.md): roles, cluster, forwarder, audit
- [docs/language.md](docs/language.md): the UPL language, commands, measure against Splunk, gaps
- [docs/architecture.md](docs/architecture.md): index, indexing, search, cluster
- [docs/status.md](docs/status.md): what is missing, working locally

## Licence and intellectual property

The code of this repository is distributed under the **MIT licence** (see
[LICENSE](LICENSE)).

The code of this repository is its own: it uses neither the code nor the binary formats
of Splunk. Splunk's patents (more than 1,000 claimed) cover in particular query-driven
generation of inverted indexes; the inverted index used here is a generic
implementation, to be checked with IP counsel before any commercial use. "Splunk" and
"SPL" remain trademarks of their owner: this project is not affiliated, and its
language is called UPL.
