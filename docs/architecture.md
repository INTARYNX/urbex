# Technical architecture

Urbex is an indexing and search engine written in Rust, with Tantivy as its index
engine. This document describes the crates, the buckets, indexing, search and the
cluster.

## 1. The four crates

| Crate | Kind | Role |
|---|---|---|
| `urbex-core` | library | events, Tantivy index, indexing, UPL language, `.conf`, accounts and roles, audit, cluster |
| `urbex` | binary | indexer, search head or manager: REST API, HEC collection, alerts, command line |
| `urbex-forwarder` | binary | reads files and sends them raw to the indexers |
| `urbex-mcp` | binary | read-only MCP server (JSON-RPC 2.0 over stdio) |

`urbex-core` defines the trait `urbex_core::backend::Backend`, what the UPL engine
expects from an event store. `IndexStore` implements it for one node, `noeud::Grappe`
for a node and its indexers, account rights included.

The work is shared as in Splunk:

| Step | Role | Code |
|---|---|---|
| read and send raw text | forwarder | `urbex-forwarder` |
| split, timestamp, route | indexer | `ingest.rs` |
| store, age, copy | indexer | `index.rs`, `cluster.rs` |
| extract fields, tags, eventtypes; compute | search head | `connaissances.rs`, `langage/` |
| follow the peers, decide on copies | manager | `cluster.rs` (`Registre`), `noeud.rs` |

## 2. The index model

An index is a set of *buckets*. Each bucket is a complete Tantivy index, hence a
self-contained directory.

```
$SPLUNK_DB/
└── main/                      ← an index
    ├── db/                    ← hot and warm buckets
    │   ├── hot_v1_1/          ← being written
    │   └── db_1798361916_1798361916_2/
    ├── colddb/                ← cold buckets
    └── thaweddb/              ← restored buckets
```

The name of a closed bucket carries its bounds in **seconds**. On a cluster peer, it also
carries the identifier of the originating peer.

### 2.1 Life cycle

| State | Moves on when |
|---|---|
| `hot` | `maxDataSize` or `maxHotIdleSecs` reached, room needed, all events expired, or `roll-hot-buckets` |
| `warm` | more than `maxWarmDBCount` buckets, or volume full: the oldest goes `cold` |
| `cold` | `frozenTimePeriodInSecs` or `maxTotalDataSizeMB` exceeded, or volume full: frozen |
| `frozen` | copied to `coldToFrozenDir`, **deleted** without that key |
| `thawed` | recognised in `thaweddb` at opening; does not age |

All states but `frozen` are searchable. The size of a hot bucket is estimated: raw text
plus 64 bytes per event.

**Several hot buckets.** An event goes into the one its date stretches the least, within
`maxHotSpanSecs`. If none fits, another opens, up to `maxHotBuckets`. After that, the most
neglected one rolls if it holds 10 MB, if 10,000 events went elsewhere or if it received
nothing for a day. Otherwise the event goes to `hot_quar_v1_<n>`, with no span limit, as
do aberrant dates. Mixed dates therefore do not make a crowd of small buckets.

**Retention** follows the last event, or the last write if it comes first: a future date
does not hold a bucket back. A hot bucket whose events are all expired rolls after a day
without writes, then is frozen. A restored bucket does not count in the size of the index.

**Moves** survive a brutal stop. To another disk, the copy carries a `tmp_` name until it
is complete and on disk; search reads the original until then. A missed freeze or move
leaves the bucket in service, and maintenance tries again a minute later. It alone erases
leftovers, and a duplicate only after checking the other copy.

**An unreadable bucket** stays on disk. The server starts without it, logs it, and
searches of its index show a warning. It comes back as soon as it reads again. A remote
indexer does not pass this warning to the search head yet.

## 3. The indexing chain

Inputs (`entrees/`) read files, ports and scripts in their own threads. The server and
the forwarder share them: one plugs them into its pipeline, the other into the HTTP
collection of the indexers. They cut their sends between two events, and a position only
moves once the send is accepted.

Indexing (`ingest`) parses each send, then writes it. Queues are bounded: a slow write
slows the sender down instead of losing events.

1. **Line breaking**: `LINE_BREAKER`, then `TRUNCATE`; or the records of
   `INDEXED_EXTRACTIONS`.
2. **Merging**: with `SHOULD_LINEMERGE`, a line without a date joins the previous one.
3. **Timestamping**: `TIME_PREFIX`, `TIME_FORMAT`, otherwise the usual forms (epoch,
   ISO 8601, Apache, syslog), otherwise the previous event, the file or the reception.
4. **Transformation**: `SEDCMD-`, then `TRANSFORMS-`.

An event received by `/services/collector/event` is already whole: it skips line breaking
and merging. No field is extracted here, apart from the indexed fields of `WRITE_META`,
`INGEST_EVAL`, `INDEXED_EXTRACTIONS` and HEC.

### 3.1 Segmentation

Each run of letters and digits becomes a word, in lower case; any other character
separates. A word of 40 bytes or more is not indexed, and search does not rely on it.

The index only serves to discard quickly: a search always replays its conditions on the
event read.

### 3.2 Writing and journal

An event goes both to Tantivy and to the journal of its hot bucket, `journal.<n>`, made of
blocks: size (u32), checksum (u32), then one or more events as JSON. A block of several
events is compressed with LZ4, and marked by the high bit of its size; it reads back
entirely or not at all. Tantivy only keeps what is committed; the journal gives back the
rest.

- A commit happens before each search, every 60 seconds, and every 500,000 events. It
  records in the index the number of the next journal, then deletes the old one.
- At opening, a journal the index has not taken yet is replayed. The number and the commit
  are written together: nothing is lost or taken twice.
- The journal goes to the system in blocks of 256 KB, and to disk every 25,000 events, in
  a separate thread.

What can be lost, once the `200` answer is given:

| Stop | Lost at most |
|---|---|
| of the process | the last 256 KB block, and what the chain had not written yet |
| of the machine | 50,000 events or 60 seconds, and what the chain had not written yet |

Tantivy indexes with one thread. Beyond 50,000 events without a commit, it moves to half
the cores, four at most, until the next pause.

## 4. The Tantivy schema

| Field | Tantivy type | Role |
|---|---|---|
| `_time` | `i64`, `stored` + `fast` | timestamp in milliseconds: bounds and order |
| `host`, `source`, `sourcetype` | whole text, `stored` + `fast` + indexed | metadata |
| `_all` | indexed text | the words of the raw text |
| `_raw` | `stored` text | the event |
| `_fields` | `stored` text (JSON) | indexed fields (HEC, `WRITE_META`) |
| `_valeurs` | whole text, indexed | values the text does not spell that way |
| `_ordre` | `u64`, `fast` | rank of arrival in the bucket: breaks ties between equal dates |

`_valeurs` makes `field=value` searchable through the index without missing anything:
words of indexed fields, values of an escaped JSON (`caf\u00e9`), short form of numbers.
As in Splunk, `a=200` finds `200.0` and `2e2`.

A bucket keeps the schema it was created with. Those from before `_valeurs` can still be
read, more slowly; those from before `_ordre` keep the order of their segments.

## 5. Search

1. `recherche.rs` checks the `search` capability and the syntax, then creates a job.
2. `langage::executer` expands macros and splits the pipeline. The leading search gets the
   role's default indexes in its branches without `index=`, and `tag=x` is replaced there
   by the tagged values.
3. `flux.rs` draws from it what the index can check: index, time range, `host`, `source`,
   `sourcetype`, words and field values. A value that `props.conf` computes or extracts is
   not looked for there.
4. It reads the events by pages, newest first. `Grappe` queries the node and, in parallel,
   each indexer (`/services/streams/search`), within the indexes the account is allowed
   and its filters (`srchFilter`).
5. `enrichir.rs` adds knowledge, in Splunk's order: `EXTRACT`, `REPORT`, `KV_MODE`,
   `FIELDALIAS`, `EVAL`, `LOOKUP`, eventtypes, tags.
6. Each page is shared between the cores. Commands that treat one row at a time (`eval`,
   `where`, `rex`…) apply right there.
7. `stats`, `chart`, `timechart`, `geostats`, `top` and `rare` compute a partial result per
   batch, then merge them (`Plan`, `Reduit`): only the groups stay in memory. `head`,
   `tail`, `dedup` and `sort` keep only useful rows, and `head` stops the reading. Before
   any other command, at most 500,000 rows are kept, the newest, with a warning.

A computation that depends on the extent of the data (`timechart` without a time range,
`bins`) or on its fields (`avg(*)`) reads the data twice. A computation that only bears on
`_time`, `index`, `host`, `source` and `sourcetype` does not read the text of events.

`tstats`, `metadata` and `eventcount` ask the index for ready-made counts, per index,
`host`, `source`, `sourcetype` and time slice (`index/comptes.rs`, `langage/comptes.rs`).
An indexer gives its own through `/services/streams/count`. Reading events takes over at
the slightest doubt: another function or field, a `props.conf` rule that changes metadata
at search time, a silent indexer.

Splunk computes part of the statistics on the indexers. Urbex carries the events there:
the result is the same, the network cost higher.

`modeles.rs` reads data models. `tstats … from datamodel=` walks all the objects descending
from the root, like Splunk's summaries.

**Data model summaries** (`langage/resumes.rs`) are files in the directory of each bucket,
`resume.<fingerprint>.<from>-<to>`: they cover the events of arrival rank `from` to `to`,
500,000 at most, and disappear with the bucket. They do not count in its size and are not
replicated. Each field there is a dictionary of values and one number per event,
compressed and checksummed: a search reads only the useful columns, gathers the events
that nothing useful tells apart and weighs them.

The search reads live the ranks nothing covers, and merges both. The fingerprint sums up
the constraint, the objects and the knowledge (`props`, tags, eventtypes): at the slightest
change the summary is no longer read, then `crates/urbex/src/resumes.rs` erases it and
makes it again. A damaged file is read live.

A search head entrusts its models to the indexers: `paquet.rs` gathers the merged
configuration, the useful lookup tables and the time zone, and the indexer puts this bundle
in `searchpeers/<guid>.<fingerprint>`. Both compute the same summary fingerprint, failing
which nothing is read. The indexer applies the filter, groups and counts
(`resumes/distants.rs`), then says which ranks of which buckets it covered; the live
reading that follows skips them. These bucket keys only hold for an open store: an indexer
restarted between the two refuses the reading, and the search reports an incomplete
result.

## 6. The cluster

At each heartbeat, a peer reports to the manager the list of its closed buckets. The
manager answers with two orders:

- **copies**: the buckets lacking copies, and the peers that must receive them. The choice
  is stable, by FNV-1a hashing of the bucket and the peer;
- **secondaries**: the buckets this peer holds but must not search, another copy being
  primary. Each event thus counts only once.

The manager keeps nothing on disk: its state is rebuilt from the reports.

A bucket travels in a `UPAK1` archive: the signature, the number of files (u32), then for
each one the size of the name (u16), the name, the size (u64) and the content, big-endian.
`unpack_dir()` refuses any path that leaves the target directory.

Nodes identify themselves with `pass4SymmKey`, compared in constant time.

## 7. What is not implemented

The list is in [status.md](status.md).
