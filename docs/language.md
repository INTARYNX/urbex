# UPL, the query language

UPL (*Urbex Pipeline Language*) chains commands separated by `|`: each one receives the rows
of the previous one. It is compatible with SPL, Splunk's language, and adds nothing to it.

All searches go through the module `urbex-core/src/langage/`: API, scheduled searches,
command line and MCP server. It aims at Splunk's answers: same rows, same columns in the
same order, same rounding, same refusals.

## How it is measured

The `compat/` folder holds:

| File | Content |
|---|---|
| `donnees.jsonl` | 240 synthetic events, over one day |
| `corpus.txt` | 2,217 searches |
| `reference.json` | the answer of Splunk 10.9.0.3 to each; **not in the repository**, to be produced locally |
| `ecarts.txt` | the 17 searches whose gap is known, with the reason |
| `enregistrer.mjs` | replays the corpus on a Splunk and updates `reference.json` |

`cargo test -p urbex-core --test comparaison_splunk` replays the corpus without Splunk, from
`reference.json`. If that file is missing, the test passes without comparing anything.
Otherwise it fails if a search outside `ecarts.txt` differs, or if a listed gap has
disappeared. `COMPAT_RAPPORT=report.txt` writes the detail.

2,200 answers out of 2,217 are identical. This score is reached after fixes: on searches the
engine had never seen, the first pass gave 283 out of 316, then 135 out of 141 after a first
round of fixes. A common search therefore has good chances of being exact, without
guarantee.

To produce `reference.json` the first time, you need a Splunk and its HEC token:
`SPLUNK_PASSWORD=... SPLUNK_HEC_TOKEN=... node compat/enregistrer.mjs --charger`. The
option creates the `splcompat` index and loads the data into it.

To add a case, write it in `corpus.txt` then run
`SPLUNK_PASSWORD=... node compat/enregistrer.mjs`: only the new searches are played.

The following differences are not counted as gaps:

- Splunk's internal fields (`_cd`, `_bkt`, `punct`, `splunk_server`…);
- the text of error messages: only the refusal is compared;
- averages and standard deviations, compared within 10⁻⁹;
- fields extracted from an event search: Splunk only returns those the search names, urbex
  returns them all.

## Commands

Supported: `abstract` `accum` `addcoltotals` `addinfo` `addtotals` `anomalydetection`
`append` `appendcols` `appendpipe` `autoregress` `bin` (`bucket`, `discretize`) `chart`
`cluster` `collect` `contingency` `convert` `correlate` `datamodel` `dbinspect` `dbxlookup`
`dbxoutput` `dbxquery` `dedup` `delta` `eval` `eventcount` `eventstats` `extract` (`kv`)
`fieldformat` `fields` `fieldsummary` `filldown` `fillnull` `foreach` `format` `gentimes`
`geom` (`geo_countries` only) `geostats` `head` `highlight` `iconify` `inputlookup` `iplocation` `join` `kmeans` `loadjob`
`lookup` `makecontinuous` `makemv` `makeresults` `map` `mcatalog` `metadata` `mstats`
`multikv` `multisearch` `mvcombine` `mvexpand` `nomv` `outlier` `outputlookup` `pivot`
`predict` `rangemap` `rare` `regex` `rename` `replace` `rest` `return` `reverse` `rex`
`savedsearch` `search` `selfjoin` `set` `sort` `spath` `stats` `strcat` `streamstats`
`table` `tags` `tail` `timechart` `timewrap` `top` `transaction` `transpose` `trendline`
`tstats` `union` `untable` `where` `xmlkv` `xpath` `xyseries`.

Checked by local tests, and not against Splunk: `lookup`, `inputlookup`, `outputlookup`. Of
`collect`, only the text written is compared, with `testmode=true`. Written from the
documentation, without a case in the corpus: `xmlkv`, `highlight`, `abstract`.

Particulars:

- `sistats`, `sichart`, `sitimechart`, `sitop`, `sirare` and `tstats prestats=t` let events
  through. The final command gives the right result, but the intermediate `psrsvd_*` fields
  do not exist.
- `tstats` and `metadata` read counts from the index when the result only depends on
  metadata and time, otherwise events; never summaries. `stats`, `chart`, `timechart`,
  `top` and `rare` do the same right after the search.
- `predict` offers `LL`, `LLT`, `LLP` and `LLP5` (by default), with all the options. As in
  Splunk, an option applies to the fields that come before it, not to the following ones.
  `LLB` and `BiLL` are refused: their computation could not be worked out. The search for
  the parameter depends on the last digit of the numbers: out of 180 series drawn at random,
  174 are identical under Windows, and the others differ by 10⁻⁷ to 10⁻⁴ in relative terms.
- In a function, the quotes of a field do not go into the column name: `dc("my field")` and
  `dc(my field)` give `dc(my field)`. Apostrophes are part of the name.
- `highlight`, `iconify` and `abstract` change nothing in the data.
- `datamodel`, `from datamodel:` and `tstats … from datamodel=` read Splunk's models and name
  fields `Root.Child.field`. Their behaviour was observed on Splunk with two trial models,
  outside the corpus. Acceleration is described in
  [configuration.md](configuration.md#acceleration).
- `dbinspect` describes urbex's buckets, one per indexer and per cluster copy; they are
  numbered from 1. Without `index=`, it reads `main`; `index=*` also covers internal
  indexes. An index forbidden to the role does not appear, but `srchFilter` does not apply
  to the numbers returned. `rawSize` is missing, since urbex does not keep the raw size;
  `tsidxState` is always `full`; `corruptReason` is only filled by `corruptonly=t`, which
  checks checksums. With `span=`, as in Splunk, only the first index is shown. Beyond 50,000
  slices, urbex refuses.
- `pivot` is translated into `stats`, `chart` or `timechart`, as in Splunk, defaults
  included: `SORT` no longer sorts anything after a `SPLITCOL`, and `LIMIT` applies before
  the computed fields of the model. Observed outside the corpus, on one hour of `_audit` and
  the `internal_audit_logs` model: 273 identical pivots out of 279, refusals included. The
  gaps come from dates, which urbex keeps to the millisecond, from the order in which Splunk
  returns its events, and from filters on decimals (`FILTER duration > 0.1`), which Splunk
  compares as text. Fields of type `ipv4` are treated as text and `BaseSearch` objects are
  accepted, without checking on Splunk.
- `mstats` and `mcatalog` read metrics indexes (`datatype = metric`), which the other
  searches ignore, except `eventcount` and `dbinspect`. They require an `index=`, unless the
  role has a metrics index by default. As in Splunk, case counts in their `where`, and `!=`
  keeps there the measures without the field, except before a number. Observed outside the
  corpus on ten minutes of `_metrics`: 205 searches out of 215 identical, refusals included.
  The limits:
  - `rate_avg` and `rate_sum` are refused;
  - `chart=t` computes `rate` too, whereas Splunk then returns no row;
  - `prestats=t` returns the measures, without `psrsvd_*` fields; the final command gives
    the right result;
  - the same computation asked twice keeps both columns, whereas Splunk empties the first;
  - `earliest` and `latest` may pick another value than Splunk when several series have a
    measure at the same time;
  - `search` on a metrics index returns nothing, without Splunk's message;
  - measures only come from HEC: neither statsd, nor collectd, nor log conversion, nor
    rollups.
- `tags` and the `tag`, `tag::<field>` and `eventtype` fields also follow observations made
  outside the corpus.
- `iplocation` reads an MMDB database urbex does not ship
  ([configuration.md](configuration.md)). Compared with Splunk outside the corpus, with the
  same database. An unknown, invalid or multivalued address receives no field; columns left
  empty only appear if the column order is already fixed, for example after `table`, whereas
  Splunk always shows them. `userdb=` does not exist in Splunk 10.9: it takes it for the
  field name, and so does urbex.
- `geostats` reproduces two oddities of Splunk: `locallimit` has no effect, and `OTHER`
  holds the value of the last series set aside, not their total. With `by`, an alias that is
  not a function name may be refused (`count as total by x`). The `[geostats]` keys of
  `limits.conf` are not read.
- `kmeans` draws its starting centres at random, like Splunk, but always the same ones: the
  number of the groups therefore does not match Splunk's, and without a high `reps` the
  partition may differ too. The comparison bears on the groups, not on their number.
- `xpath` refuses the `namespace` axis.
- `anomalydetection` processes all the rows received, whereas Splunk stops at the first
  50,000.

Missing, with an explicit error: `erex`, `sendemail`, `mpreview`, `mcollect`, and the other
rare commands.

`erex` is missing on purpose. Splunk chooses the expression among candidates by rules it
does not document, and the one it keeps does not always extract the example given: a
different expression would return other values without warning. `rex` replaces it.

## Macros and reused searches

- `` `name` `` and `` `name(a, b)` `` are replaced by the definition of `macros.conf` before
  parsing: `$x$` arguments, `validation`, `iseval`, macros nested up to 100 levels. A macro
  can also be created through the API (`data/macros`).
- `savedsearch <name> [field=value]` runs a saved search and replaces its `$field$`. Its time
  range (`dispatch.*`) serves when the calling search gives none.
- `loadjob <sid>` reads a present job again; `loadjob savedsearch="account:app:name"` reads
  the last **scheduled** run, as in Splunk.
- `rest <route>` reads the API with the rights of the account, on the search head only: its
  indexers are not queried. `rest … search="title=…"` filters, whereas Splunk returns
  nothing.

The MCP server and the command line expand macros. `rest` and `loadjob` need the server,
and `savedsearch` does not exist in the MCP server.

## Good to know

- A comment between triple backticks can be placed anywhere, except in a string, where
  backticks remain text. An unclosed comment is refused.
- Without `index=`, the search is limited to the role's default indexes
  (`srchIndexesDefault`). `index=*` excludes internal indexes.
- `srchFilter` restricts all reads of the role, except `eventcount`, as in Splunk.
- The API requires the command: `search index=main`. The command line, saved searches and
  the MCP server add `search` when it is missing.
- Automatic extraction respects blocks: `[a=1, b=2]` gives `b=2`, and `k=[x y]` gives
  `k=[x y]`.
- Dates are computed in the account's time zone, otherwise the server's (`TZ` variable, then
  system): `strftime`, `strptime`, written bounds, `@d`, slices of a day or more. A day of
  clock change lasts 23 or 25 h; `-1d` keeps the wall clock time, `-24h` counts 24 hours.
  Slices in hours, minutes and seconds start from 1970 in UTC. `_time` carries its offset
  (`2026-10-26T08:33:20.000+01:00`).
- Slices of several days, of a week or of several months start from the day (or month) where
  the search begins; without a start, from 1970, hence from a Thursday for weeks.
  `span=1w@w1` aligns them on Monday. A missing day overflows: March 30 minus one month is
  March 2.
- These rules are observed on Splunk 10.9, with an account on Paris time. One gap remains:
  `-1d` falling in the doubled hour of October loses the minutes there.
- In distributed search, the time zone is the search head's.
- `stats`, `chart`, `timechart`, `geostats`, `top`, `rare`, `tstats`, `head`, `tail`,
  `dedup` and `sort` right after the search, or after commands that treat one row at a time,
  have no volume limit. The others (`eventstats`, `transaction`, `join`, `sort 0`…) receive
  at most the 500,000 newest rows; beyond, the job carries a `WARN` message and its result
  is partial. A data model has the same limit.
- In distributed search, the search head asks the indexers for their events for the time
  range, the indexes and the words searched for, then computes.

## Federated indexes

`index=federated:<name>` reads a SQL table (PostgreSQL, SQL Server, Oracle, ClickHouse),
OpenSearch and Elasticsearch indexes, a MongoDB collection, or the index of another Splunk
or urbex, like an index: the search is written in UPL, with the usual commands.

```ini
# federated.conf
[provider://shop]
type = db
connection = sales_pg           # stanza of db_connections.conf

# indexes.conf
[federated:orders]
federated.provider = shop
federated.dataset = table:public.orders
federated.timefield = placed    # date of the events
```

`federated.rawfield`, `federated.hostfield` and `federated.sourcetypefield` name the columns
of `_raw`, `host` and `sourcetype`. Without the first, `_raw` is the row as JSON.

What follows, up to the section on text engines, applies to SQL tables.

- Two rights are needed: the index, and the connection with its identity.
- The database filters what it can judge like urbex, time range included, and computes
  `stats`, `top`, `rare`, `chart` and `timechart` when it has filtered everything. The job
  carries the SQL sent.
- urbex computes itself, on the **100,000 newest rows** at most, with a warning: bare words,
  and everything that follows an `eval` or a `where`.
- The database also filters and groups by `host`, `source` and `sourcetype`, unless the
  designated column is not text. A filter that would keep rows without a value
  (`host!=web1`) is judged in urbex, and the computations with it.
- Computations over time stay in urbex if the dates have no time zone in a named one
  (`Europe/Paris`), or if the table has its own `_time` column next to the date.
- On dates without a time zone in a named one, or of type `date`, the time range is widened
  in the query then applied by urbex: computations are then not sent when a time range is
  given.
- A search reads a single federated index; `append` joins several. `index=*` does not
  include them. An unknown or forbidden name returns nothing.
- `tstats`, `metadata` and data models are not planned on these indexes.

### OpenSearch and Elasticsearch

```ini
# federated.conf
[provider://logs]
type = opensearch               # or elasticsearch
hostPort = search.internal:9200
identity = read_logs            # stanza of identities.conf; without it, no account
# useSSL = false                # HTTPS by default
# sslRootCAPath = D:/ca.pem     # authority of the source's certificate

# indexes.conf
[federated:prod_logs]
federated.provider = logs
federated.dataset = index:logs-*
federated.timefield = @timestamp
federated.rawfield = message
```

- A document becomes an event: its fields are named by their path (`http.verb`), an array
  gives a multivalued field, and `_raw` is the designated field, otherwise the document as
  JSON. `source` is the pattern read, `host` the designated field (otherwise `host`,
  otherwise the provider).
- Two rights are needed: the federated index, and the identity of the provider, as for a
  database (`admin`, `db_connect_admin` and `db_connect_user` without a setting in
  `metadata`). **A source without identity is only protected by the right on the index.**
  Give urbex an account that only reads.
- The source filters by the time range and by the fields of its mapping; urbex filters again
  what it returns. Negations (`!=`, `NOT`), networks (`10.0.0.0/8`) and fields recomputed by
  `props.conf` are judged in urbex.
- **Bare words use the source's text search**, and the job says so. It does not split words
  like Splunk: `bar` may miss `foo_bar`, and part of an address or of a compound name may be
  missed the same way.
- **The source computes `stats`, `top`, `rare`, `chart` and `timechart`** on all its
  documents when it answers like urbex (`composite` aggregations, read page by page). The
  job carries the query sent. Otherwise urbex reads the **100,000 newest events** at most
  and computes itself, with a warning if that is not all.

| The source computes if… | Conditions |
|---|---|
| search | nothing, `field=value` on a keyword (non-numeric text, `*` without `ignore_above`), a boolean or an integer field (`=`, `<`, `>=`…), and their `AND`, `OR`, `NOT`; no bare word |
| grouping | keyword (or `keyword` sub-field of a text), integer, boolean, `_time`, `source`; `host` and `sourcetype` if the index describes the field that carries them |
| aggregates | `count`, `count(field)`, `dc` (exact, up to 5 million group and value pairs); `sum`, `avg`, `min`, `max`, `range`, `per_*` on integer fields only |
| time range | `federated.timefield` of type `date` |

- `dc` on many values is slower: the source returns every pair of group and value. In
  `timechart` by day or more, these are pairs by hour, joined afterwards according to the
  calendar.
- urbex checks before each computation that the index says the same thing as the documents.
  It reads events if a field used has several values in a document, or values too long for
  the index (`ignore_above`). A field with `normalizer`, `null_value` or `copy_to` is not
  entrusted to the source.
- Two gaps remain possible, which the index does not let one see. An **integer field** that
  is sent `1.9` or `"007"` indexes 1 and 7: the job recalls it when such a field is used. An
  array that **repeats** a value (`["a","a"]`) counts it once.
- Never entrusted to the source: `sumsq`, `var`, percentiles, computations on floats, `bin`
  on a number.
- Tried on OpenSearch 2.19 and Elasticsearch 8.17.

### MongoDB

```ini
# federated.conf
[provider://book]
type = mongodb
hostPort = mongo.internal:27017  # several separated by commas, with replicaSet
identity = read_mongo            # stanza of identities.conf; without it, no account
# replicaSet = rs0               # without it, urbex only talks to the designated server
# authDatabase = admin           # database where the account is declared
# useSSL = false                 # TLS by default
# sslRootCAPath = D:/ca.pem

# indexes.conf
[federated:journal]
federated.provider = book
federated.dataset = collection:application.journal
federated.timefield = date       # a date, or a number of seconds
federated.rawfield = message
```

- A document becomes an event, as with OpenSearch. In its text, a date is written in ISO
  8601, an `ObjectId` in hexadecimal, and `200.0` is written `200`. `source` is
  `application.journal`.
- Rights are those of an OpenSearch source: the federated index, and the identity of the
  provider.
- **MongoDB filters** by the time range and by the fields, and urbex filters again what it
  returns: a field may change type from one document to another, `code=200` also keeps the
  text `"200.0"`. Negations (`NOT`) are judged in urbex.
- Bare words are looked for in the `federated.rawfield` field, without missing anything.
  Without that field, they are judged in urbex, on the events read.
- **MongoDB computes `stats`, `top`, `rare`, `chart` and `timechart`** on all its documents
  (`$group`). It judges and adds up what is certain, groups the other values as they are,
  and urbex judges them with its own rules: a field that changes type is therefore counted
  correctly. The job carries the query sent. Otherwise urbex reads the **100,000 newest
  events** at most and computes itself, with a warning if some were left.

| MongoDB computes if… | Conditions |
|---|---|
| search | conditions on known fields, `NOT` and `!=` included; bare words if `federated.rawfield` is set |
| grouping | known field, `_time`, `index`, `host`, `source`, `sourcetype` |
| aggregates | `count`, `sum`, `avg`, `min`, `max`, `range`, `per_*`, `dc`, `values`, `mode`, `median`, `perc*`, and `count(eval(…))` |
| volume | up to 5 million groups; a `dc`, a `median` or a filter to judge in urbex makes one group per distinct value |

- Never entrusted to MongoDB: `first`, `last`, `list`, `earliest`, `latest`, `var`, `stdev`,
  `sumsq`, `sparkline`, the fields `props.conf` recomputes, `chart` with `bins=` or `span=`
  on a number, and everything that follows an `eval` or a `where`.
- urbex knows the fields from the first 500 and the last 500 documents. A condition on a
  field none of them carries is judged in urbex.
- A MongoDB index on the date field is needed as soon as the collection is large.
- A condition or a computation may miss a document whose value is in an array of arrays, or
  with a field name that contains a dot. If the sample shows such a field, urbex entrusts no
  computation on it.
- With `replicaSet`, a single address of `hostPort` is enough to find the others. urbex
  reads the primary, and a secondary when there is none: searches go on during an election,
  or without a majority. A secondary may lag a little.
- urbex joins the members by the names `rs.conf()` gives: they must resolve from urbex, and
  appear in their certificates.
- Searches share their connections, closed after 5 minutes without use. Rights are checked
  at each search; a changed password or certificate opens new ones.
- An unreachable server is reported after 10 s, with the cause.
- Not yet: `mongodb+srv://` addresses, a client certificate, and a date kept as text.
- Tried on MongoDB 8.0, alone and as a three-member replica set, without encryption and with
  TLS.

### Another Splunk, or another urbex

The keys are those of Splunk's federated search, in standard mode:

```ini
# federated.conf
[provider://hq]
type = splunk                   # default value, as in Splunk
hostPort = splunk.hq:8089
serviceAccount = read_urbex
password = …                    # encrypted at the first start
appContext = search
# sslVerifyServerCert = false   # the certificate shipped with Splunk is self-signed
# sslRootCAPath = D:/ca.pem
# useSSL = false                # HTTPS by default

# indexes.conf
[federated:hq_web]
federated.provider = hq
federated.dataset = index:web
```

`sslVerifyServerCert`, `sslRootCAPath` and `useSSL` on a provider are urbex additions.
Without the first, that of `server.conf` applies.

- **The remote server runs the start of the search**, with its own extractions, computed
  fields, eventtypes and tags; urbex's do not touch them. Only the result travels. The job
  carries the search sent.
- It is entrusted with, as long as they follow one another: `search` `where` `eval` `regex`
  `rex` `spath` `strcat` `makemv` `mvexpand` `rangemap` `fields` `table` `rename` `replace`
  `fillnull` `convert` `bin` `stats` `chart` `timechart` `top` `rare` `eventstats`
  `streamstats` `transaction` `dedup` `head` `tail` `reverse` `sort`. urbex computes
  everything that follows the first other command: `lookup` therefore reads urbex's tables,
  and a subsearch urbex's indexes.
- urbex receives at most **100,000 rows**, with a warning if some were left. A `stats` placed
  before a command of urbex's bears on all events.
- Days and hours are those of the urbex account: its time zone leaves with the search. If it
  changes time without a fixed rule (Casablanca), urbex does the date computations itself.
- As in Splunk, `index` keeps the name of the remote index, and `splunk_federated_provider`
  names the provider.
- The right on the federated index is enough: the service account reads for everyone. Give
  it a role that only reads the useful indexes.
- An outage or a refused account makes the search fail, where Splunk returns an empty result
  with an error in the messages.
- Not supported: transparent mode, and the `savedsearch:`, `datamodel:`, `lastjob:` and
  `metricindex:` datasets.
- Tried on Splunk 10.9.

## Databases: `dbxquery`, `dbxlookup` and `dbxoutput`

These are the commands of Splunk DB Connect, written from its documentation and not compared
with it. Connections are declared in `db_connections.conf`
([configuration.md](configuration.md)).

```
| dbxquery connection=shop query="SELECT * FROM sales"
| where day>="2026-01-01" AND city="Paris"
| stats sum(amount) as total by client
```

**urbex translates into SQL the commands that follow `dbxquery`**, and the database only
returns the result. Here, it receives a single `SELECT … WHERE … GROUP BY`. The job carries
the SQL sent, in an `INFO` message.

| Translated | Conditions |
|---|---|
| `search` | `=`, `!=`, `<`…, `*`, `IN`, AND, OR, NOT; neither bare words nor accented values |
| `where` | comparison of a field with a value, `in`, `isnull`, `isnotnull`, AND, OR, NOT |
| `head` | a number |
| `stats`, `top`, `rare`, `chart`, `timechart` | `count`, `dc`, `sum`, `avg`, `min`, `max`, `range`, `sumsq`, `per_*`; `timechart` wants a `_time` column in seconds |

- At the first command not translated, urbex reads the rows and computes the rest. A
  condition that can be translated in part still reduces what is read.
- A translation only happens if it gives the answer urbex would compute on the rows. Only
  exception: beyond 2⁵³, the database compares integers exactly, urbex does not.
- `where city="Paris"` respects case and can use an index of the database;
  `search city=paris` does not, and scans the table.
- ClickHouse: `sum`, `min`, `max`, `range` of a float, and grouping by a value of a composite
  type are done in urbex.
- `var` and `stdev` are computed in urbex, whatever the database: joining the results of
  several groups changes their last digit.
- SQL Server: `sum`, `min`, `max`, `range` of a `float`, any computation on a `real` and
  conditions on a `uniqueidentifier` are done in urbex. A query ending with `ORDER BY` only
  receives the computations and `head`; put the conditions in its text.
- Oracle: `sum`, `min`, `max`, `range` of a `BINARY_DOUBLE`, any computation on a
  `BINARY_FLOAT` and conditions on a `CLOB`, a `RAW` or an interval are done in urbex.
  `ORDER BY`: as with SQL Server.
- Without `maxrows`, urbex reads at most 100,000 rows and says so. A translated computation
  bears on all of them; DB Connect would only count 100,000. With `maxrows`, both are limited
  to that number.
- `timeout` is 600 s; `params="a,b"` replaces the `?` of the query. `fetchsize`, `wrap` and
  `output` are accepted without effect. `procedure=` and `shortnames=false` are refused.

`dbxlookup` completes events with a query:
`… | dbxlookup connection=shop query="SELECT * FROM clients" id AS client_id OUTPUT name`.
`… | dbxlookup lookup=clients` takes the connection, the query and the fields from
`db_lookups.conf`.

`… | dbxoutput output=orders` writes the rows into the table `db_outputs.conf` describes;
they then go on in the search.

- A row without any of the output's fields is not written, and the job says so. A missing or
  empty field becomes `NULL`; multiple values are joined by a line break.
- `_time` and `_indextime` become dates if the column is one, at the connection's time
  (`timezone`), otherwise the server's.
- Everything is written, or nothing. With `batch_size`, each batch has its transaction: on
  error, previous batches stay, and the message says how many rows.
- With `using_upsert`, urbex replaces the rows whose `unique_key` column has the same value
  and adds the others. The table needs no unique index, but without one each row scans it. On
  PostgreSQL and Oracle, two simultaneous searches may add the same key if no unique index
  forbids it.
- DB Connect's documentation does not say what becomes of missing fields, errors and rows
  after `dbxoutput`: these rules are urbex's.

`cargo test -p urbex-core --lib bases` plays about 2,390 searches translated then not
translated, and requires the same answer. Servers are given in `URBEX_TEST_POSTGRES`,
`URBEX_TEST_SQLSERVER`, `URBEX_TEST_ORACLE` (the database is the service name) and
`URBEX_TEST_CLICKHOUSE` (HTTP port), as `host:port:account:password:database`; without them,
these tests do nothing. On PostgreSQL and ClickHouse, the test creates its own database; on
SQL Server and Oracle, tables in the given database. It deletes them. CI plays these
comparisons at each push on PostgreSQL, SQL Server, Oracle, ClickHouse, OpenSearch,
Elasticsearch and MongoDB (`URBEX_TEST_MONGODB`), in containers.
