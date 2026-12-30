# Remote sources: design

Status: design accepted on 2026-12-29; steps 1 to 6 done. What works is described in
[language.md](language.md#federated-indexes); this document keeps the choices and what
comes next.

## 1. Goal

Query in UPL data that stays where it is (SQL databases, ClickHouse, OpenSearch, then
others), with the same commands as on a local index:

```
index=federated:prod_logs status>=500 | stats count by host
```

`dbxquery` does not change: it sends a query written in the database's language. Here, the
user writes only UPL.

## 2. Declaring a source

The names of Splunk's federated search are taken over: a provider in `federated.conf`, a
federated index in `indexes.conf`. Outside its cloud, Splunk only knows `type = splunk`;
the other types are urbex's.

```ini
# federated.conf: where the data is
[provider://logs]
type = opensearch
hostPort = search.internal:9200
identity = read_logs             # stanza of identities.conf

[provider://shop]
type = db
connection = shop                # stanza of db_connections.conf, taken as is

# indexes.conf: what is read there
[federated:prod_logs]
federated.provider = logs
federated.dataset = index:logs-prod-*
federated.timefield = @timestamp
federated.rawfield = message

[federated:sales]
federated.provider = shop
federated.dataset = table:public.sales
federated.timefield = day
```

`federated.provider`, `federated.dataset`, `federated.timefield` and
`federated.timeformat` are Splunk keys; Splunk uses the last two only for providers other
than Splunk (S3, Security Lake). `rawfield`, `hostfield` and `sourcetypefield` are urbex
additions.

Observed on Splunk 10.9:

- `index=federated:unknown` returns nothing, without a message;
- `index=federated:unknown OR index=_internal` returns the events of `_internal`;
- `| from federated:unknown` fails: "Unable to run federated dataset…";
- a provider has a name made of letters, digits and `_`.

Not observed, for lack of a federated index on that Splunk: what `index=*` covers. urbex
does not include remote sources in it: they must be named.

Two rights are needed: the index (`federated:prod_logs` among the role's allowed indexes)
and, for a SQL source, the connection and its identity, as with DB Connect. Passwords are
encrypted like those of DB Connect. urbex only reads.

## 3. What the user sees

Each row or document becomes an event:

| Field | Value |
|---|---|
| `_time` | the `timefield` field |
| `_raw` | the `rawfield` field, otherwise the row as JSON |
| `index` | `federated:<name>` |
| `source` | the dataset (`logs-prod-*`, `public.sales`) |
| `host`, `sourcetype` | the designated fields, otherwise the provider and its type |
| others | the columns or fields, nested ones as `a.b` |

- The time range of the search is always passed to the source. Without `timefield`, events
  have no date, the range filters nothing and the job says so.
- Extractions and lookups of `props.conf` apply as elsewhere.
- A non-aggregated read stops at the 100,000 newest events, with a warning, like
  `dbxquery`.

## 4. In the engine

Today, translation is tied to `dbxquery` and to SQL (`langage/bases.rs`). It is put behind
a trait, of which SQL becomes one implementation:

```rust
trait Distante {
    fn champs(&self) -> &[Colonne];
    /// Adds what the source can filter. False: urbex must filter again.
    fn filtrer(&mut self, r: &R, periode: Periode) -> bool;
    /// A page of events, newest first.
    fn page(&mut self, avant: Option<i64>, n: usize) -> Result<Vec<Ligne>>;
    /// The partial result of a `stats`; `None` if the source cannot give it.
    fn agreger(&mut self, plan: &Plan) -> Result<Option<Reduit>>;
}
```

`Plan` and `Reduit` exist: `stats`, `chart`, `timechart` and `top` already use them,
locally as with `dbxquery`. The rest of the chain (`flux.rs`) does not change, and every
command works on a remote source, translated or not.

In a cluster, the search head queries the source itself.

## 5. Exactness

The current rule stays: the source computes only if it answers like urbex; otherwise it
filters wider, and urbex filters again. It may return too much, never too little.

It holds for SQL. It raises a problem with text engines:

- **Bare words** (`error`). OpenSearch splits text differently from Splunk: `foo_bar` and
  `10.0.0.1` are whole words there. Passing `bar` would lose some. To stay exact, the whole
  time range must be read and filtered in urbex, which is impracticable on large volumes.
- **Case.** `search` ignores it. `keyword` fields respect it: it must be asked of the
  source (`case_insensitive`, to be checked on the targeted version).
- **Approximate aggregates.** The `terms` and `cardinality` aggregations are approximate.
  `composite` is used, exact and paginated; `dc` is still computed in urbex, unless a small
  number of values is proven.

**Chosen on 2026-12-29: on a text engine, bare words use the source's text search**, and a
message of the job says so. The guarantee of an identical answer is lost on this single
point (`bar` may miss `foo_bar`), in exchange for usable searches. Field comparisons and
computations stay exact.

## 6. Steps

1. Observe Splunk's behaviour (§ 2): done.
2. Done, without the trait, which will come with the second kind of source. The
   declaration and `index=federated:` on **SQL tables** (PostgreSQL, SQL Server). The
   drivers exist: the interface is tried without a new source.
3. **ClickHouse**: an HTTP driver and a dialect.
4. **OpenSearch / Elasticsearch**, which also covers the logs of ELK, Graylog and Wazuh.
   Done: reading, filtering (`sslRootCAPath` and `useSSL` on the provider) and computations
   by the source (`composite`; conditions in
   [language.md](language.md#opensearch-and-elasticsearch)). PPL was ruled out: it relies
   on the same aggregations but returns only 1,000 groups of them without saying so, and
   Elasticsearch does not have it.
5. Done: **`type = splunk`**, another Splunk or another urbex. It speaks the same language:
   it is sent the start of the search, written in SPL, instead of translating a plan.
   Observed on Splunk 10.9, federated with itself: `index` keeps the remote name,
   `splunk_federated_provider` is added, `metadata` is refused.
6. **MongoDB**: reading and filtering done. Without a schema, a filter sent must cover all
   the types a field can take. Also done: `stats`, `chart`, `timechart` and `top` through
   `$group`. The source only decides what is certain; it groups the rest by raw value, and
   urbex judges each value once, for all the documents that hold it.
7. Then, as needed: Loki, VictoriaLogs.

Each source is tested like the databases today: the same searches, translated then not
translated, must give the same answer.

## 7. Out of the first version

- `index=main OR index=federated:x` in one search: refused with a message; `append` joins
  the two.
- `tstats`, `metadata`, `eventcount` and data models on a remote source.
- Writing to the source (`dbxoutput` remains the way for SQL).
- A settings screen in the front: sources are declared in the files.
