# Project status

## 1. Where the project stands

Urbex aims at the behaviour of Splunk Enterprise 10: same files, same routes, compatible
language. What was specific to urbex has been removed or converted.

**More than 400 tests**, most of them in `urbex-core`. CI (`.github/workflows/ci.yml`)
runs tests, `clippy` and `fmt`.

| Area | Status |
|---|---|
| UPL language | 2,200 searches out of 2,217 identical to Splunk ([language.md](language.md)) |
| Databases | `dbxquery` translated to SQL, `dbxlookup`, `dbxoutput`, scheduled inputs, configuration through the API without restart; PostgreSQL, SQL Server, Oracle, ClickHouse (reading); tables, OpenSearch or Elasticsearch indexes, MongoDB collections and indexes of another Splunk or urbex read as indexes ([language.md](language.md#federated-indexes)) |
| `.conf` files, tags, eventtypes, data models | Splunk formats; settings and restart through the API ([api.md](api.md#conf-files)) |
| REST API, HEC, jobs, alerts | Splunk routes and answers, a subset ([api.md](api.md)) |
| `inputs.conf` inputs | files, `batch`, TCP, UDP, scripts, HEC; settings through the API without restart ([configuration.md](configuration.md)) |
| Apps | archives installed, updated, turned off and removed through the API, without restart bar exceptions ([api.md](api.md#apps)) |
| Forwarder | same inputs, sends over HEC to urbex or Splunk, visible in `_internal` of both ([operations.md](operations.md#seeing-the-forwarders)) |
| Deployment server | `serverclass.conf`, for Splunk's forwarders and `urbex-forwarder`, itself a client of both ([operations.md](operations.md#distributing-the-configuration)) |
| Cluster, distributed search | Splunk roles, urbex's own protocol |
| MCP server | on top of what Splunk has |
| Web interface | in another repository; it targets urbex and Splunk alike |

## 2. Working locally

```bash
cargo build --workspace
cargo test --workspace

export SPLUNK_HOME=$PWD/trial
mkdir -p trial && cp -r etc trial/ && mkdir -p trial/etc/system/local
printf '[user_info]\nUSERNAME = admin\nPASSWORD = changeme123\n' > trial/etc/system/local/user-seed.conf
./target/debug/urbex add oneshot tests/data/access.log -sourcetype access_combined
./target/debug/urbex search 'index=main | stats count by status'
./target/debug/urbex start
```

The comparison with Splunk needs a Splunk and `compat/reference.json`, which is not in the
repository: see [language.md](language.md). Without it, its test passes without comparing
anything.

## 3. What is missing

By role:

- **Inputs**: on-disk queue of the HTTP collection, archives other than `.gz`.
- **Forwarder**: `indexerDiscovery`, compression and `s2sAuthMode = strict` of `[tcpout]`.
- **Deployment**: signature of Splunk 10 calls, `appFile`, `maxConcurrentDownloads`,
  `cronSchedule`, `syncMode`, renaming a class.
- **Indexer**: copy of hot buckets, SmartStore.
- **Search head**: `BaseTransaction` objects, tags and eventtypes private to an account,
  PDF attachments of alert messages, streaming export, `rest` on the indexers, commands
  listed in [language.md](language.md).
- **Databases**: Oracle's `XMLTYPE`, `VECTOR` and native network encryption.
- **Everywhere**: encrypted private key (`sslPassword`), JWT tokens, reload without
  restart.

Small differences of form: no empty `tag::<field>` column for a field without a tag, no
`tags` block in JSON results, and `| datamodel M O` omits the preview fields
(`objectSearch`, `previewSearch`…).

### Speed and volume

Measured on 2026-12-27, release build, 2 million events (211 MB) in one index, on the same
machine as Splunk 10.9 (the latter in a container). Results are identical, except that
`head 50` also returns the extracted fields of the same events:

| Operation | urbex | Splunk |
|---|---|---|
| HEC collection of the 2 million, until all are found (1) | 11 s | 11 s |
| Rare word, 10 found | 0.08 s | 0.13 s |
| `field=value`, 400 found | 0.10 s | 0.16 s |
| `top` of errors, 400,000 events | 0.11 s | 0.16 s |
| `stats` by field, 400,000 read | 1.0 s | 0.8 s |
| `timechart`, 400,000 read | 0.9 s | 0.8 s |
| `stats` by field, 2 million read | 4.6 s | 3.5 s |
| `head 50` | 0.19 s | 0.10 s |
| `tstats count`, 2 million (1) | 0.09 s | 0.10 s |

(1) Measured on 2026-12-28 for urbex. The sending program makes the events and limits the
measure: with batches ready in advance, urbex takes them in 7.4 s, against 16.8 s before
batched collection. Splunk was not measured that way.

Collection works in batches: parsing and conversion for the index and the journal are
shared between the cores, then the batches are written in their order of arrival. Only a
monitored file is parsed in a single thread, since each piece depends on the previous one.

A search computes only the fields it reads (`langage/utiles.rs`): unused extractions,
computed fields, lookups, eventtypes and tags cost nothing. Measured with 39 installed
apps (88 eventtypes, 544 computed fields), on the same 2 million events, command startup
included:

| Search | Before | After |
|---|---|---|
| `stats count` | 26.2 s | 0.2 s |
| `timechart` by sourcetype | 25.4 s | 0.4 s |
| `stats` by extracted field | 26.4 s | 4.4 s |
| `field=value`, then `stats` | 3.7 s | 1.0 s |
| `stats` by eventtype | 25.2 s | 6.0 s |

The first two read no event: right after a search that bears only on `index`, `host`,
`source`, `sourcetype` and the time range, a count is read in the index
(`langage/comptes.rs`).

A search that returns whole events, without `fields` or `table`, computes everything;
eventtypes are sorted there once per origin (index, sourcetype, source, host).

Computations have no volume limit. Commands that want all the rows at once
(`eventstats`, `transaction`, `join`, `sort 0`…) and data models only keep the 500,000
newest, with a warning in the job.

## 4. Pitfalls

- `cargo test -p urbex-core` does not rebuild the `urbex` binary.
- Under Windows, a running `urbex.exe` blocks its recompilation.
- Integration tests start real servers on free ports and leave their directories under
  `target/`.

## 5. Working rules

- **Documentation and code comments are in English.** Names in the code, test names and
  commit messages are in French.
- **The reference is a real Splunk**: a behaviour is observed, not guessed.
- **Commit small and often**, with the tests and documentation of the change.
- **No image generation.**
