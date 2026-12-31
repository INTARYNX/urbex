# Configuration guide

Urbex reads Splunk's `.conf` files: same names, same stanzas, same keys. This guide lists
what urbex applies; a key that is not here is ignored.

## 1. Directories

| Path | Content |
|---|---|
| `$SPLUNK_HOME/etc` | configuration; `--etc` replaces it, `./etc` without `SPLUNK_HOME` |
| `$SPLUNK_DB` | indexes; `--data` replaces it; otherwise `$SPLUNK_HOME/var/lib/splunk`, or `./data` |
| `etc/system/default` | shipped values, not to be changed |
| `etc/system/local` | settings of the node |
| `etc/apps/<app>/{default,local}` | settings of an application |
| `etc/apps/<app>/lookups/*.csv` | lookup tables |
| `etc/apps/<app>/{default,local}/data/models/*.json` | data models |
| `etc/users/<account>/<app>/local` | private searches and dashboards |
| `etc/splunk-launch.conf` | `SPLUNK_BINDIP`, listening address of TCP and UDP ports |
| `etc/passwd` | accounts |
| `etc/apps/<app>/bin`, `etc/system/bin`, `bin/scripts` | scripts `[script://]` may run |
| `etc/instance.cfg` | identifier of the node, created at the first start |

Precedence, key by key: `system/local`, then `apps/*/local`, then `apps/*/default`, then
`system/default`. Between two applications, the first in alphabetical order wins.
`[default]` completes the other stanzas, and `\` at the end of a line continues the value.

The configuration is read at startup. `urbex btool <file> list [stanza]` shows the result of
the merge.

## 2. Who reads what

Each setting belongs to a role. A single node holds them all.

| Role | Files |
|---|---|
| Forwarder | `inputs.conf` (except `[http]`), `outputs.conf`, `deploymentclient.conf`; `props.conf` for `CHARSET`, `NO_BINARY_CHECK`, the `sourcetype` of a source and event limits |
| Indexer | `indexes.conf`, `inputs.conf`, `props.conf` and `transforms.conf` (line breaking, timestamping, routing) |
| Search head | `props.conf` and `transforms.conf` (extractions), `eventtypes.conf`, `tags.conf`, `macros.conf`, data models, `savedsearches.conf`, `limits.conf`, `distsearch.conf`, `authorize.conf` |
| Deployment server | `serverclass.conf` |
| All | `server.conf`, `web.conf` |

Extractions happen at search time: fixing them needs no reindexing. Line breaking and
timestamping only apply to the data to come.

## 3. Accounts and roles

No account is shipped. Before the first start, create
`etc/system/local/user-seed.conf`:

```
[user_info]
USERNAME = admin
PASSWORD = <at least 8 characters>
```

`HASHED_PASSWORD`, produced by `urbex hash-passwd`, can replace `PASSWORD`. Urbex writes
`etc/passwd` (SHA512-crypt hashes), then `user-seed.conf` can be deleted. Further accounts
are created through the API, or come from an [LDAP directory](#ldap-directory) or a
[SAML identity provider](#saml-identity-provider).

`authorize.conf` declares the roles:

```
[role_auditor]
importRoles = user
srchIndexesAllowed = web;_audit
srchIndexesDefault = web
list_indexer_cluster = enabled
```

- `*` does not cover internal indexes, which are named by `_*`.
- `output_file` allows writing a table with `outputlookup`. `user` has it, as in Splunk; a
  role that does not import `user` must be given it. Likewise `run_collect` for `collect`,
  which only writes into an existing index.
- `srchIndexesDefault` applies to searches without `index=`.
- `srchIndexesDisallowed` forbids indexes, even if another role allows them. There too,
  `*` does not cover internal indexes.
- `srchFilter` is a condition added to every read: `srchFilter = host=web-*`. The filters
  of the account's roles and of their imported roles are joined by `OR`; an empty filter
  does not count, `*` lifts the others.
- With `srchFilterSelecting = false`, the role's filter is instead required (`AND`) on top
  of the others. This case follows Splunk's documentation, it was not observed.
- An unreadable filter gets the search refused. `eventcount` is not filtered.

Checked capabilities: `search`, `schedule_search`, `edit_user`, `edit_roles`,
`indexes_edit`, `upload_lookup_files`, `list_indexer_cluster`, `list_introspection`,
`edit_search_server`, `output_file`, `run_collect`, `admin_all_objects`; for inputs,
`list_inputs`, `list_token_http`, `edit_monitor`, `edit_tcp`, `edit_splunktcp`,
`edit_splunktcp_ssl`, `edit_splunktcp_token`, `edit_udp`, `edit_scripted`,
`edit_token_http`; for applications, `install_apps`; to restart through the API,
`restart_splunkd`. When updating urbex, replace `etc/system/default` too: `role_admin`
receives that capability there.

Everything in this guide can also be set in the "Administration" tab of urbex-front, which
goes through [the API](api.md#conf-files). A restart asked through the API relaunches urbex
in place. Under Windows, the first process stays and watches the new one: to stop
everything, stop the first one with its children (`taskkill /T`).

### LDAP directory

`authentication.conf`, with Splunk's keys. Local accounts always come first.

```
[authentication]
authType = LDAP
authSettings = corp

[corp]
host = ldap.example.org
SSLEnabled = 1
bindDN = cn=urbex,ou=services,dc=example,dc=org
bindDNpassword = <password>
userBaseDN = ou=people,dc=example,dc=org
userNameAttribute = uid
realNameAttribute = cn
groupBaseDN = ou=groups,dc=example,dc=org
groupNameAttribute = cn
groupMemberAttribute = member

[roleMap_corp]
admin = operators
user = web-team;network-team
```

- `bindDNpassword` is encrypted at startup, or as soon as it is sent through the API.
  Without `bindDN`, the search is anonymous.
- An account gets in if one of its groups gives a role. It then appears among the accounts,
  with the type `LDAP`: only its time zone can be changed here.
- A name held by a local account is never looked up in the directory, whatever its case.
- `authSettings` accepts several strategies, separated by commas. They are tried in order,
  up to the first one that knows the name.
- Accounts that already came are read again every five minutes. One that left the directory,
  or no longer has a role, is removed and its sessions close. During an outage of the
  directory, nothing changes for them.
- A password sent with `Basic` is remembered for a minute, as a hash.
- Setting the directory needs the `change_authentication` capability. An installation with
  its own `role_admin` must add it there.
- Also read: `port`, `userBaseFilter`, `groupBaseFilter`, `emailAttribute`,
  `groupMappingAttribute`, `sizelimit`, `pagelimit`, `timelimit`, `network_timeout`.

Differences from Splunk:

- The server's certificate is verified, unless `sslVerifyServerCert = false`.
  `sslRootCAPath` names the authority; otherwise, that of `server.conf`.
  `etc/openldap/ldap.conf` is not read.
- `nestedGroups = 1` follows groups contained in others, without the `memberOf` extension.
- An account is only listed after its first sign-in.
- Not supported: dynamic groups, referrals to another directory (`anonymous_referrals`),
  `charset`, `enableRangeRetrieval`. The latter only affects the list of members shown, not
  sign-ins.

### SAML identity provider

Same keys as Splunk. Local accounts keep their password sign-in.

```
[authentication]
authType = SAML
authSettings = idp

[idp]
entityId = urbex
fqdn = https://urbex.example.org
issuerId = https://idp.example.org/realms/corp
idpSSOUrl = https://idp.example.org/realms/corp/protocol/saml
idpCertPath = idp.pem

[roleMap_SAML]
power = operators
user = web-team;network-team
```

- `fqdn` is the address where people open the front. The provider must send them back to
  `<fqdn>/saml/acs`, which the front passes to urbex. `redirectPort` adds a port to that
  address.
- The front imports the provider's metadata and fills these settings in. Urbex's own, to
  give to the provider, are at `<fqdn>/saml/spmetadata` once SAML is in service.
- `idpCertPath` is a file or a folder under `etc/auth/idpCerts`. Several certificates allow
  changing it without interruption.
- Groups come from the `role` attribute, the full name from `realName`, the email from
  `mail`. `[authenticationResponseAttrMap_SAML]` changes these names.
- A person gets in if one of their groups gives a role, or through `defaultRoleIfMissing`. A
  group named like a role gives it (`enableAutoMappedRoles`), except `admin` and `power`
  (`excludedAutoMappedRoles`).
- Requests are signed (`signAuthnRequest`) by `clientCert`, otherwise by the server's
  certificate if it is RSA, otherwise by `etc/auth/saml.pem`, which urbex creates. Replacing
  it means telling the provider.
- The server's clock must be right: the gap allowed is `assertionTimeSkew` seconds (120).
- The browser is not told why a sign-in is refused. The reason is in the log and in
  `_audit`.
- Roles are those of the last sign-in. Changing the group table reviews them at once.

Differences from Splunk:

- An answer nobody asked for is refused: the sign-in always starts from the front.
- The signature is mandatory (`signedAssertion = false` is refused), in RSA and at least
  SHA-256.
- Not supported: encrypted assertions, single logout, attribute queries, `userToRoleMap`.

## 4. `web.conf` and `server.conf`

```
# web.conf
[settings]
mgmtHostPort = 127.0.0.1:8089
startwebserver = 1
httpport = 8000
server.socket_host = 127.0.0.1
enableSplunkWebSSL = false

# server.conf
[general]
serverName = idx1
sessionTimeout = 1h

[sslConfig]
enableSplunkdSSL = true
serverCert = $SPLUNK_HOME/etc/auth/server.pem
sslRootCAPath = $SPLUNK_HOME/etc/auth/cacert.pem
sslVerifyServerCert = true
```

The API and the collection are over HTTPS. At the first start, urbex creates in
`etc/auth`:

| File | Content |
|---|---|
| `ca.pem` | the authority of this installation **and its key**: to protect; 10 years |
| `cacert.pem` | the authority alone: to give to clients and forwarders |
| `server.pem` | the server's certificate and its key; 3 years |

- The certificate is valid for `localhost`, `127.0.0.1`, `::1`, the machine's name,
  `serverName`, and the addresses of `mgmtHostPort` and of the cluster.
- To renew it or change its names: delete `server.pem`, then restart.
- For several nodes to recognise each other, copy `ca.pem` and `cacert.pem` of the first
  into the `etc/auth` of the others **before their first start**.
- For your own certificate, `serverCert` gathers the certificate, its unencrypted key and
  the intermediates. A path other than the default one must exist.
- `sslRootCAPath` is the authority that validates the other nodes. Without it,
  `cacert.pem`; without that file, the embedded public roots.
- `sslVerifyServerCert` is `true`; Splunk sets `false`. The cluster secret goes through
  these links: turn it off only for a trial.
- `enableSplunkdSSL = false` puts the API in clear; for the collection, `enableSSL = 0` in
  `inputs.conf`.

`startwebserver` serves the front, if the program was built with it (`URBEX_FRONT`). It is
off by default, and only listens on this computer; Splunk listens everywhere. Opened to
other machines, put it in HTTPS with `enableSplunkWebSSL`, with the same certificate as the
API.

`[clustering]` is described in [operations.md](operations.md).

## 5. `indexes.conf`

| Key | Default | Effect |
|---|---|---|
| `homePath`, `coldPath`, `thawedPath` | `$SPLUNK_DB/<name>/{db,colddb,thaweddb}` | locations |
| `maxDataSize` | `auto` (750 MB) | size of a hot bucket; `auto_high_volume` is 10 GB |
| `maxHotSpanSecs` | 7776000 | time span of a hot bucket |
| `maxHotBuckets` | `auto` (3) | hot buckets open together, quarantine not counted |
| `maxHotIdleSecs` | 0 | idle time after which a hot bucket rolls; 0: never |
| `quarantinePastSecs`, `quarantineFutureSecs` | 77760000, 2592000 | further than this from the current time, an event goes to the quarantine bucket |
| `maxWarmDBCount` | 300 | beyond, the oldest warm bucket goes cold |
| `maxTotalDataSizeMB` | 500000 | beyond, the oldest buckets are frozen |
| `frozenTimePeriodInSecs` | 188697600 | age at which a bucket is frozen |
| `coldToFrozenDir` | — | destination of frozen buckets, set in "Administration"; **without it, they are deleted** |
| `coldToFrozenScript` | — | program that archives each frozen bucket, without `coldToFrozenDir`; see below |
| `homePath.maxDataSizeMB` | 0 | size of hot and warm buckets; beyond, the oldest warm go cold; 0: no limit |
| `coldPath.maxDataSizeMB` | 0 | size of cold buckets; beyond, the oldest are frozen; 0: no limit |
| `datatype` | `event` | `metric`: metrics index, read by `mstats` and `mcatalog` |
| `disabled` | 0 | ignores the index |

An event sent to an undeclared index is refused by the collection.

A volume is a location several indexes share, with a total size:

```
[volume:fast]
path = /ssd/urbex
maxVolumeDataSizeMB = 200000

[volume:slow]
path = /disk/urbex

[web]
homePath = volume:fast/web/db
coldPath = volume:slow/web/colddb
thawedPath = $SPLUNK_DB/web/thaweddb
```

- A full volume removes its oldest buckets, all indexes together, once a minute: a warm
  bucket goes cold if `coldPath` is on another volume, otherwise it is frozen. Hot buckets
  count in the size, but stay.
- Without `maxVolumeDataSizeMB`, no limit.
- `thawedPath` and `coldToFrozenDir` cannot name a volume. A missing volume, or one without
  `path`, prevents startup.
- `storageType = remote` (SmartStore) is not supported.

### Archiving with a program: `coldToFrozenScript`

```
[web]
coldToFrozenScript = "$SPLUNK_HOME/etc/apps/archives/bin/archive.sh"
```

The program receives the path of the bucket as last argument. If it ends with code 0, urbex
deletes the bucket; **otherwise the bucket stays, searchable**, and the attempt is made
again five minutes later. A missing or refused program therefore loses nothing, but the
index grows: the error is in the server log.

- It must be in `bin`, `bin/scripts`, `etc/system/bin` or `etc/apps/<app>/bin`. An
  interpreter may come before it: `"/usr/bin/python3" "$SPLUNK_HOME/bin/archive.py"`. A `.py`
  alone runs with the system's Python.
- **Copy the whole folder of the bucket**: scripts written for Splunk that only keep
  `rawdata` do not fit. A full copy is restored into `thawedPath`, then at restart.
- The same bucket may be handed over twice, for example after a stop: overwrite the previous
  copy.
- Three programs run together at most; the following buckets wait.
- It is set in the file, not through the API, as on Splunk.

## 6. Inputs: `inputs.conf`

Files, ports and tokens can also be set through the `data/inputs` API ([api.md](api.md)) or
the "Administration" tab, without restart. A `.conf` file changed by hand needs a restart.

The server and the forwarder read the same inputs. None is open by default. `index`,
`sourcetype`, `source`, `host` and `disabled` apply to all.

```
[monitor:///var/log/nginx/*.log]
index = web
sourcetype = access_combined

[tcp://5140]
acceptFrom = 10.0.0.0/8
sourcetype = app

[udp://514]
sourcetype = syslog

[script://./bin/load.sh]
interval = 60
```

A key that is not supported is reported at startup, an invalid input is set aside without
stopping the others.

### Files: `[monitor://<path>]` and `[batch://<path>]`

The path is a file, a directory, or a pattern with `*` and `...`.

| Key | Default | Effect |
|---|---|---|
| `whitelist`, `blacklist` | — | expressions applied to the path; `blacklist` wins |
| `recursive`, `followSymlink` | `true` | walking of subdirectories and links |
| `ignoreOlderThan` | — | sets aside a file that is too old, until the next start |
| `followTail` | `false` | starts at the end of files not yet known |
| `initCrcLength` | 256 | head bytes that recognise a file |
| `crcSalt` | — | added to that fingerprint; `<SOURCE>` tells two copies apart |
| `host_segment`, `host_regex` | — | `host` drawn from the path; `host_segment` wins |
| `time_before_close` | 3 | seconds without a write before taking a last line without an end |

- The read position is kept in `fishbucket`, under the data directory. It only moves once
  the events are written to disk, or accepted by the indexer: after a brutal stop, the end
  of a file may be read again, never skipped.
- A file renamed, or compressed into `.gz` by a rotation, is not read again. A truncated or
  rewritten file is.
- A `.gz` is read once written. Other archives are not opened.
- A file that holds null bytes is ignored, except with `NO_BINARY_CHECK = 1` or a UTF-16
  `CHARSET` in `props.conf`.
- **`[batch://]` deletes the files it read.** It requires `move_policy = sinkhole`, does not
  follow links, and only erases a file once delivered entirely and unchanged during
  `time_before_close`. The server also waits for the index to be saved to disk.

### Network: `[tcp://[<sender>]:<port>]` and `[udp://[<sender>]:<port>]`

| Key | Default | Effect |
|---|---|---|
| `acceptFrom` | `*` | addresses, networks, names with `*`, `!` to exclude; the first matching rule decides |
| `connection_host` | `dns` for TCP, `ip` for UDP | origin of `host`: `ip`, `dns`, or `none` for that of the stanza |
| `listenOnIPv6` | `no` | `yes`, or `only` |
| `rawTcpDoneTimeout` | 10 | seconds of silence that end an event |
| `queueSize` | `500KB` | UDP queue; beyond, lost messages are counted in the traces |
| `_rcvbuf` | 1572864 | UDP receive buffer |
| `no_priority_stripping` | `false` | keeps the `<34>` priority of a UDP message |
| `no_appending_timestamp` | `false` | does not add date and sender to a UDP message without them |

Listening is on all addresses of the machine. `SPLUNK_BINDIP` keeps only one, and then wins
over `listenOnIPv6`. It is written in `etc/splunk-launch.conf`, a file without stanzas, or
otherwise in the environment:

```
SPLUNK_BINDIP=127.0.0.1
```

An unreadable address leaves TCP and UDP ports closed. The management port and the HTTP
collection follow `mgmtHostPort`, not this setting. `acceptFrom` and the firewall restrict
senders. A port accepts 256 TCP connections at a time. UDP does not acknowledge: what
arrives during a stop is lost. A queue on disk avoids the other losses.

### Queue on disk: `persistentQueueSize`

```ini
[udp://514]
sourcetype = syslog
persistentQueueSize = 200MB
```

For `[tcp://]`, `[tcp-ssl:]`, `[udp://]` and `[script://]`. When the indexer no longer
answers, data waits on disk instead of being lost (UDP) or blocking the sender (TCP). The
size is written in `KB`, `MB`, `GB` or `TB` and must exceed `queueSize` (500 KB by default).

- Each input has its queue, in `persistentqueue` under the data directory.
- Unlike Splunk, which fills its memory queue first and loses it on a brutal stop,
  everything goes through the disk. A restart resumes where delivery was; after a brutal
  stop, the last second may be delivered twice.
- A full queue makes a TCP sender or a script wait; excess datagrams are lost and counted
  in the traces.
- A power cut may lose what the system had not written yet.
- Monitored files and Windows events do not need it: their position is enough. The HTTP
  collection has none.

### Encrypted TCP: `[tcp-ssl:<port>]`

```ini
[SSL]
serverCert = $SPLUNK_HOME/etc/auth/syslog.pem

[tcp-ssl:6514]
sourcetype = syslog
```

The keys of `[tcp://]` apply, and these. `[SSL]` gives them for all ports; the stanza wins.

| Key | Default | Effect |
|---|---|---|
| `serverCert` | that of `server.conf` | certificate, private key and intermediates, in PEM |
| `sslVersions` | TLS 1.2 and 1.3 | `tls1.2`, `tls1.3`, `*`, `-tls1.2` to remove |
| `requireClientCert` | `false` | refuses a client without a certificate signed by `sslRootCAPath` |
| `sslRootCAPath` | that of `server.conf` | authority of the clients |
| `sslCommonNameToCheck`, `sslAltNameToCheck` | — | accepted client names; need `requireClientCert` |

- Without any `serverCert`, the certificate created at the first start is used: senders
  must then know `etc/auth/cacert.pem`.
- An invalid TLS setting leaves the port closed, with an error in the traces.
- The private key must be in clear (`sslPassword` is not supported). `cipherSuite`,
  `ecdhCurves` and `dhFile` are ignored with a warning: only the TLS 1.2 and 1.3 suites
  rustls deems safe are offered.

### Splunk forwarders: `[splunktcp://<port>]`

```ini
[splunktcp://9997]

[splunktcp-ssl:9998]

[splunktcptoken://fleet]
token = 11111111-2222-3333-4444-555555555555
```

A universal forwarder or a full Splunk sends here as to a Splunk indexer; `urbex-forwarder`
too, through `[tcpout]`.

- The text of files is split and dated here, with `props.conf`. A date without a time zone
  is at the forwarder's time, unless `TZ`. An event already processed by the forwarder
  (heavy forwarder, `INDEXED_EXTRACTIONS`) keeps its fields and date: `TRANSFORMS` and
  `SEDCMD` no longer apply to it.
- With `useACK = true` on the forwarder side, a send is only acknowledged once on disk.
- As soon as a `[splunktcptoken://]` stanza is active, all these ports require one of its
  tokens.
- `[splunktcp-ssl:]` takes the keys of `[tcp-ssl:]` and of `[SSL]`, `[splunktcp]` gives
  those of all ports. `connection_host` and `persistentQueueSize` have no effect: the name
  comes from the forwarder, which keeps what waits itself.
- An event for an unknown index is lost, with one warning per index. The forwarder's own
  logs go to `_internal`.
- 2048 connections per port. A forwarder silent for 10 minutes is disconnected.

Every 30 s, each connection writes into `_internal` Splunk's `group=tcpin_connections`
line. Observed with a 10.9 universal forwarder: the current protocol and the old one
(`enableOldS2SProtocol`), in clear, compressed or encrypted. A forwarder set to
`s2sAuthMode = strict` refuses to send: that authentication is not supported.

### Scripts: `[script://<command>]`

- The program is in `$SPLUNK_HOME/bin/scripts`, `etc/system/bin` or `etc/apps/<app>/bin`,
  links resolved. Elsewhere, the input is refused.
- It is run without a shell: no pipe, no redirection, no variable. A `.py` is handed to
  `python3` (`python` under Windows). `.path` files are not supported.
- `interval`: seconds (60 by default), a cron expression, `0` to run again as soon as it
  ends, `-1` for only once.
- The script stops with urbex. Its errors go to the traces.

### Windows events: `[WinEventLog://<log>]`

```ini
[WinEventLog]
index = windows

[WinEventLog://System]

[WinEventLog://Security]
whitelist = 4624,4625,4700-4799
blacklist = EventCode=%^4624$% Message=%Logon Type:\s+3%

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
renderXml = true
```

Under Windows only; elsewhere, the stanza is ignored with a warning. `[WinEventLog]` gives
the settings common to all logs. The `Security` log needs an administrator account or a
member of the "Event Log Readers" group.

| Key | Default | Effect |
|---|---|---|
| `renderXml` | `false` | keeps Windows' XML instead of the `Key=value` form |
| `current_only` | `false` | only what arrives after startup |
| `whitelist`, `blacklist`, and `1` to `9` | — | event numbers (`4,100-200`), or `key=%regex%`; on one line, all must match; between lines, one is enough; `blacklist` wins |
| `evt_resolve_ad_obj` | `false` | gives the account name instead of `NOT_TRANSLATED` |
| `evt_exclude_fields` | — | lines to leave out, separated by commas; no effect with `renderXml` |
| `suppress_text`, `suppress_type`, `suppress_task`, `suppress_opcode`, `suppress_keywords`, `suppress_sourcename` | `false` | leaves out the matching line |
| `host = WinEventLogForwardHost` | — | `host` is the machine of origin, for `ForwardedEvents` |

- The sourcetype is `WinEventLog` or `XmlWinEventLog`, the source `WinEventLog:<log>` or
  `XmlWinEventLog:<log>`.
- The position is kept in `modinputs/WinEventLog`, under the data directory. It only moves
  once the events are safe: after a brutal stop, a few may be read again, none is skipped.
- Events leave already split, with their exact instant: the indexer's time zone changes
  nothing.
- Texts are in the language of Windows. As in Splunk, a field name with accents keeps its
  spaces: `'ID de sécurité'`.
- `start_from = newest` is read from oldest to newest. `suppress_checkpoint`,
  `wec_event_format`, `evt_dc_name` and `evt_dns_name` are not supported.

### HTTP collection

The collection has its own port. It is closed as long as `disabled = 0` is not written, and
always requires a token.

```
[http]
disabled = 0
port = 8088

[http://my-app]
token = 11111111-2222-3333-4444-555555555555
index = web
indexes = web,main
sourcetype = app
```

`indexes` limits the allowed indexes. `source` and `host` are accepted too, as is
`disabled` per token.

`useACK = true` on a token turns acknowledgements on, described in [api.md](api.md). In
`[http]`, `ackIdleCleanup = true` forgets channels silent for `maxIdleTime` seconds (600);
by default they stay.

## 7. `props.conf` and `transforms.conf`

Stanzas are `[<sourcetype>]`, `[host::<pattern>]` and `[source::<pattern>]`; in case of
conflict, `source::` wins over `host::`, which wins over the sourcetype.

Between two patterns, `priority` decides, then ASCII order.

**At index time**, in this order:

| `props.conf` | Effect |
|---|---|
| `CHARSET`, `NO_BINARY_CHECK` | reading of files, by the input or the forwarder; `AUTO` means UTF-8 |
| `INDEXED_EXTRACTIONS` | `csv`, `tsv`, `psv`, `w3c` or `json`: one event per record, indexed fields |
| `FIELD_DELIMITER`, `HEADER_FIELD_DELIMITER`, `FIELD_QUOTE`, `FIELD_NAMES`, `HEADER_FIELD_LINE_NUMBER`, `FIELD_HEADER_REGEX`, `PREAMBLE_REGEX`, `MISSING_VALUE_REGEX`, `TIMESTAMP_FIELDS` | reading of those columns |
| `LINE_BREAKER`, `TRUNCATE` | splitting into lines |
| `SHOULD_LINEMERGE`, `BREAK_ONLY_BEFORE`, `BREAK_ONLY_BEFORE_DATE`, `MUST_BREAK_AFTER`, `MUST_NOT_BREAK_AFTER`, `MAX_EVENTS` | merging of lines into events |
| `TIME_PREFIX`, `TIME_FORMAT`, `MAX_TIMESTAMP_LOOKAHEAD`, `MAX_DAYS_AGO`, `MAX_DAYS_HENCE`, `TZ`, `TZ_ALIAS`, `DATETIME_CONFIG` (`CURRENT`, `NONE`) | timestamping |
| `SEDCMD-<n>` | rewriting of the text: `s/…/…/g`, `s/…/…/2`, `y/…/…/` |
| `TRANSFORMS-<n>`, then `RULESET-<n>` | stanzas of `transforms.conf`, classes in alphabetical order |

- An event without a date takes that of the previous one in the same file, otherwise the
  file's date, otherwise the time of reception.
- A date without a time zone is read in `TZ` of `props.conf`, otherwise in the **time zone
  of the machine** that splits the events, as in Splunk. The `TZ` environment variable
  (`TZ=Europe/Paris`) replaces the system's; a container is usually in UTC. Events already
  indexed keep their date.
- An account may have its time zone: `[general] tz = Europe/Paris` in
  `users/<account>/user-prefs/local/user-prefs.conf`, or the `tz` parameter of
  `/services/authentication/users/<account>`. In `apps/user-prefs/local`, it applies to all.
  It governs the account's searches and the messages of its alerts, never indexing nor the
  time of schedules.
- The forwarder does not send its time zone, unlike Splunk's: if the indexer is in another
  time zone, give `TZ` to the source in the indexer's `props.conf`.
- A send (HTTP request, forwarder batch) is complete: an event does not continue into the
  next one.
- `DATETIME_CONFIG` does not read a `datetime.xml` file.

| `transforms.conf` | Effect |
|---|---|
| `REGEX`, `FORMAT`, `SOURCE_KEY`, `DEST_KEY`, `WRITE_META`, `REPEAT_MATCH`, `LOOKAHEAD`, `DEFAULT_VALUE` | routing, masking, indexed fields |
| `INGEST_EVAL` | computations, with the functions of `eval`; `=` adds a value, `:=` replaces it |
| `CLONE_SOURCETYPE` | copies the event under another sourcetype |
| `STOP_PROCESSING_IF` | skips the rest of the class |

`DEST_KEY` is `_raw`, `_meta`, `_time`, `queue`, `_MetaData:Index`, `MetaData:Host`,
`MetaData:Source` or `MetaData:Sourcetype`. `queue` with `nullQueue` discards the event,
and `indexQueue` calls it back further on.

**At search time**, in this order:

| `props.conf` | Effect |
|---|---|
| `EXTRACT-<n>` | expression with named groups, `… in <field>` accepted |
| `REPORT-<n>` | reference to `transforms.conf`: `REGEX`, `FORMAT`, `DELIMS`, `FIELDS`, `MV_ADD`, `SOURCE_KEY` |
| `KV_MODE` | `none` turns off automatic extraction (JSON or `key=value`) |
| `FIELDALIAS-<n>` | `a AS b`, `a ASNEW b` |
| `EVAL-<field>` | computed field; these computations do not see each other |
| `LOOKUP-<n>` | automatic lookup |

`transforms.conf` names a table with `[<name>] filename = <file>.csv`.

## 8. `eventtypes.conf` and `tags.conf`

```
# eventtypes.conf
[web_error]
search = sourcetype=access_combined status>=500
priority = 1

# tags.conf
[eventtype=web_error]
serious = enabled
[host=web-01]
prod = enabled
[sourcetype=compat%3Akv]
kv = enabled
```

The search adds `eventtype`, `tag` and `tag::<field>`. At the head of a search, `tag=x`
stands for the tagged values, `*` and case included (`[host=db-*]` finds `db-01`); further
down the pipeline, only the `tag` field counts.

Files of this kind placed in `etc/users` are not read.

### `macros.conf`

```
[errors(1)]
args = threshold
definition = sourcetype=access_combined status>=$threshold$
validation = isnum(threshold)
errormsg = threshold must be a number
```

A search calls it with `` `errors(500)` ``. `iseval = 1` computes the definition instead of
copying it. Private macros of an account, in `etc/users`, are read.

## 9. Data models

A model is a Splunk JSON file, `data/models/<Name>.json`: `BaseEvent` and `BaseSearch`
objects, inheritance, constraints, fields, `Eval`, `Rex` and `Lookup` computations.
`BaseTransaction` objects are refused.

### Acceleration

```ini
# datamodels.conf
[Web]
acceleration = true
acceleration.earliest_time = -1mon
```

urbex then keeps, in each bucket, a summary of the model's `BaseEvent` objects: their
fields as columns, without `_raw`. `tstats … from datamodel=` reads these summaries, and the
events themselves where there are none yet. **The result is always complete**; the summary
only changes the speed.

- A closed bucket is summarised entirely. An open one is summarised by slices of 20,000 new
  events. The pass runs every 30 seconds and uses at most a quarter of the cores. The
  settings `cron_schedule`, `max_time`, `max_concurrent` and `backfill_time` have no effect.
- Changing the model, `props.conf`, `transforms.conf`, tags or eventtypes makes summaries
  obsolete: they are no longer read, then made again.
- A lookup table is read when the summary is built, as in Splunk: changing it afterwards
  does not change the events already summarised.
- `summariesonly=t` only counts what is summarised, hence nothing without acceleration. If
  the summaries cannot answer the search, the events are read.
- Not summarised: `BaseSearch` objects, and an object whose constraint holds a subsearch, a
  time range, a federated index or commands, or one of whose computations depends on
  `now()`, `time()` or `random()`, `EVAL-` of `props.conf` included. `summary.last_error`
  gives the reason.
- Always read events: `first`, `last`, `list`, and a role whose `srchFilter` bears on
  something other than `host`, `source`, `sourcetype` or `index`.
- A field computed with `strftime`, `strptime` or `relative_time` is summarised at the
  server's time: an account set to another time zone reads the events.

With remote indexers (cluster or `distsearch.conf`), **only the search head needs the
model**. It entrusts each indexer with its accelerated models, its extractions, tags,
eventtypes and macros, and the lookup tables they depend on, up to 32 MiB each. No password
is part of it. Each indexer then keeps its summaries, and returns to the search head groups
already filtered and counted.

- An indexer keeps these instructions after a restart. It forgets them if the search head
  stops accelerating, or stays silent for seven days.
- Summaries are not copied from peer to peer: if a peer goes down, the events of its copies
  are read, then summarised by the peer that takes over.
- `summary.complete` gathers all indexers; `summary.last_error` names those that do not
  answer.

The state is read at `/services/admin/summarization/tstats:DM_<application>_<model>`.

### External databases

The files are those of DB Connect. urbex currently opens PostgreSQL, SQL Server, Oracle and
ClickHouse.

```
# db_connections.conf
[shop]
connection_type = postgres    # or generic_mssql, mssql, oracle, oracle_service, clickhouse
identity = reader
host = db.example.org
port = 5432                   # optional
database = shop
jdbcUseSSL = true
timezone = Europe/Paris       # time zone of the database's dates; the server's by default
localTimezoneConversionEnabled = false

# identities.conf
[reader]
username = reader
password = secret
```

- Everything can also be set in the "Databases" tab of urbex-front, or through the API
  (below). A file changed by hand is only read again at startup, or at the next change made
  through the API.
- At the next start, urbex replaces the password with its encrypted form `$7$…`. The key is
  `etc/auth/splunk.secret`, created if missing. A password encrypted by another server must
  be typed again, unless this file is copied with it.
- `jdbcUseSSL = true` checks the database's certificate, with the public authorities and
  `sslRootCAPath`. Without it, the link is in clear; SQL Server still encrypts the password,
  without checking the certificate.
- SQL Server: SQL account only, no Windows account nor named instance; give the port of the
  instance.
- Oracle, from 12.1 to 26ai, without a client to install. `database` is the service name
  with `oracle_service`, the SID with `oracle`; if no SID has that name, urbex tries the
  service. Port 1521, or 2484 with `jdbcUseSSL`. Without TLS, the password is protected, the
  data goes in clear; Oracle's own encryption (`SQLNET.ENCRYPTION_SERVER = REQUIRED`) is not
  supported.
  - Column names are those Oracle keeps, usually in upper case: `search CITY=paris`. In
    `federated.conf`, a table is written without quotes.
  - An empty text is null there. A `DATE` always carries a time: urbex writes it
    `2026-01-05 00:00:00`, and `localTimezoneConversionEnabled` shifts it too.
  - A `CLOB` is read and written, a `JSON` and a `BLOB` are read. `XMLTYPE`, `VECTOR` and
    object types are refused: convert them to text in the query.
  - A query that carries its own PL/SQL (`WITH FUNCTION`) is refused. The transaction is
    read only, which Oracle applies neither to the `SYS` account nor to a database function
    written with an autonomous transaction: take an account without write rights.
  - The driver is Oracle's, still in beta: its version is pinned.
- ClickHouse: through its HTTP interface, port 8123, or 8443 with `jdbcUseSSL`. Read only:
  `dbxoutput` is refused. urbex asks for `readonly=2`, but give it an account with neither
  write rights nor table functions (`url`, `file`). Its dates and times are instants:
  `timezone` only serves `Date` columns.
- `disabled = 1` closes a connection.
- `timezone` gives the time zone of dates that carry none (`timestamp`, `datetime`…). It
  serves to date the events of an input. A column that carries its time zone (`timestamptz`,
  `datetimeoffset`) ignores it.
- `localTimezoneConversionEnabled = true` also returns these dates at the server's time in
  `dbxquery`, `dbxlookup` and the text of events. Conditions and computations on these
  columns are then made in urbex, on the rows read: filter a large table in the text of the
  query, at the database's time. Such a column cannot serve as a `dbxlookup` key.
- `dbxoutput` writes `_time` and `_indextime` at the database's time. DB Connect does not
  document this point; it also says it converts dates and times alone, which urbex does not:
  a birth date would change day.
- `dbxquery` and `dbxlookup` can write nothing. Only `dbxoutput` writes, into the table an
  output names; `readonly = true` forbids it on a connection.
- Give the database account only the useful rights: it is what limits what searches can see
  and change.
- Under Windows, write `127.0.0.1` rather than `localhost`, which costs 2 s per connection.

The roles `admin`, `db_connect_admin` and `db_connect_user` use every connection.
`metadata/local.meta` of an application decides otherwise; one must be able to read the
connection **and** its identity:

```
[db_connections/shop]
access = read : [ accounting ], write : [ admin ]
[identities/reader]
access = read : [ accounting ], write : [ admin ]
```

An output serves `dbxoutput`, a lookup serves `dbxlookup lookup=`:

```
# db_outputs.conf
[orders]
connection = shop
table_name = "public"."orders"
customized_mappings = client:client_id:4,total:amount:3    # field:column:type
using_upsert = true           # replaces the row with the same key
unique_key = client_id        # one column
batch_size = 1000             # rows per transaction; 0 by default: all
query_timeout = 30            # seconds; 0: no limit

# db_lookups.conf
[clients]
connection = shop
lookupSQL = SELECT * FROM clients
input_column_map = [{"name":"client","alias":"id"}]         # field, column
output_column_map = [{"name":"name","alias":"client_name"}]   # column, field
```

- `table_name` is written as in the database, quotes included. The type has no effect: urbex
  asks the database for it.
- **Whoever can read an output can write into its table.** By default, these are the three
  roles above, as in DB Connect. `[db_outputs/orders]` and `[db_lookups/clients]` of
  `local.meta` restrict it.
- `scheduled`, `interval` and `search` have no effect: a scheduled output is a scheduled
  search ending with `dbxoutput`.

#### Reading a database on a schedule

An input of `db_inputs.conf` runs a query and puts each row into an index:

```
# db_inputs.conf
[orders]
connection = shop
mode = rising                 # or batch: the whole query every time
query = SELECT * FROM orders WHERE id > ? ORDER BY id
tail_rising_column_name = id
tail_rising_column_init_ckpt_value = {"value": "0"}
interval = 60                 # seconds, or a cron expression
index = sales
sourcetype = shop:orders
index_time_mode = dbColumn    # current by default: the time of reading
input_timestamp_column_name = created_at
```

- In `rising` mode, `?` receives the last value read. The query must compare it with `>` and
  sort the column ascending. **Choose a column that only grows, such as an identifier**: a
  row committed afterwards with a smaller value, or a date equal to the last one read, would
  never be taken.
- The position is noted at most every 10,000 rows, once the events are safe. A brutal stop
  may get these rows read again, never skipped. It is in
  `modinputs/server/splunk_app_db_connect/<input>`, under the data folder; deleting this
  file, with urbex stopped, reads everything again.
- An event is written `2026-12-28 10:00:00.000, id="1", client="Léa"`. A null value is left
  out.
- A date without a time zone is read in the connection's, `timezone`, otherwise the
  server's. A text column requires `input_timestamp_format`, written as in Java
  (`yyyy-MM-dd HH:mm:ss`). An unreadable date means the time of reading.
- `max_rows` bounds each run, `query_timeout` is 30 s. In `batch` mode, the whole result
  goes through memory. At restart, an input waits for the end of its interval.
- A query can write nothing into the database. An error is written in the server log, and
  the input tries again at the next turn.
- `input_type = metric` and `mode = advanced` are refused.
- The forwarder reads this file too. In a search cluster, put it on one node only: each
  would read the same rows.
- Keys follow the documentation of DB Connect 4.4. We found there neither the form of events
  nor that of the position file: urbex follows its own rules, not compared with DB Connect.
- Inputs were tried on PostgreSQL 16 and SQL Server 2022.

##### Cumulative counters: `delta_columns`

A management view counts since the server started. urbex can index only what it gained since
the previous reading. These two keys are urbex's own; DB Connect does not have them.

```
[waits]
connection = production
mode = batch
query = SELECT (SELECT sqlserver_start_time FROM sys.dm_os_sys_info) AS started, \
    wait_type, wait_time_ms FROM sys.dm_os_wait_stats
delta_key = started, wait_type      # what names a counter
delta_columns = wait_time_ms        # what counts
interval = 5
index = mssql
sourcetype = mssql:wait
```

- `delta_seconds` is added: the exact duration between the two readings. A rate is
  `wait_time_ms / delta_seconds`. A row that did not move is not indexed.
- If a counter goes back, it was reset: the gap is then what it counted since. A new counter
  is worth its whole value.
- **The query must return all its counters every time**: a counter missing then back would
  pass for new. `max_rows` and `mode = rising` are refused for that reason.
- The first reading after urbex starts serves as a mark and indexes nothing, except with
  `delta_first_read = index`: its rows then keep their whole value, without
  `delta_seconds`.
- To index each object only once, an execution plan for example, count a constant:
  `SELECT …, 1 AS seen`, `delta_columns = seen` and `delta_first_read = index`.
- A missed reading or delivery is caught up by the next gap.
- All rows of a reading in `batch` mode have the same time.

Below a minute of interval, an input keeps its connection open between two readings, and SQL
Server does not describe an unchanged query again. The `urbex_sqlserver` application, in the
examples of urbex-front, uses this to record a SQL Server every second.

#### Configuring databases through the API

Splunk's `configs/conf-*` routes serve three files: `conf-db_connections`,
`conf-identities` and `conf-db_inputs`. A change applies at once, without restart.

```
A=https://localhost:8089/servicesNS/nobody/splunk_app_db_connect
curl -k -u admin $A/configs/conf-identities -d name=reader -d username=bob -d password=secret
curl -k -u admin $A/configs/conf-db_connections/shop -d disabled=1
curl -k -u admin -X DELETE $A/configs/conf-db_inputs/orders
curl -k -u admin $A/db_connect/dbxproxy/connections/shop/status    # opens the connection
curl -k -u admin $A/db_connect/dbxproxy/inputs/orders/status        # last run
```

- A new object goes to `etc/apps/splunk_app_db_connect/local`, an existing object stays in
  its application.
- Creating and changing requires `admin` or `db_connect_admin`, otherwise the `write` right
  of `metadata/*.meta`. One must also be able to read the identity or connection one names.
- The password is encrypted before being written, and the API only returns `********`.
- An identity or connection still in use cannot be deleted.
- Changing the connection, the mode, the rising column or its starting value erases the
  position: reading starts again from the starting value. Deleting the input erases it too.
- This is not DB Connect's API, which has its own routes and JSON. Only the path
  `…/connections/<name>/status` resembles it; the answer is urbex's.

### Searches run at once: `limits.conf`

A search over many events holds some hundreds of megabytes. urbex runs one per core, two at
least; the others wait their turn, so a dashboard of many panels does not use up the memory.

```
# limits.conf
[search]
base_max_searches = 0
max_searches_per_cpu = 1
```

As in Splunk, the limit is `base_max_searches` plus `max_searches_per_cpu` per core.

An event search (one that does not compute statistics) keeps its most recent events in
memory as long as its job, ten minutes after its last use. `max_count` says how many,
500,000 by default, as in Splunk; on a small server, lower it. Statistics such as `stats`
and `timechart` still count every event.

All jobs together keep twice `max_count` events: beyond, the large results used longest
ago are forgotten before their ten minutes.

```
# limits.conf
[search]
max_count = 50000
```

### IP addresses: `limits.conf`

`iplocation` reads a geolocation database in MMDB format. Urbex ships none: download one
(DB-IP City Lite, GeoLite2 City…) and respect its licence.

```
# limits.conf
[iplocation]
db_path = /opt/databases/city.mmdb
```

As in Splunk, `db_path` is an absolute path, without variables. Without it, urbex reads
`$SPLUNK_HOME/share/dbip-city-lite.mmdb`. The database is loaded into memory at the first
`iplocation` and stays there; replacing it needs a restart. If it is missing, the command
fails and the message gives the expected path.

## 10. Searches and dashboards

`savedsearches.conf` holds searches and alerts: `search`, `dispatch.earliest_time`,
`dispatch.latest_time`, `enableSched`, `cron_schedule`, `counttype`, `relation`,
`quantity`, `alert_condition`, `alert.track`, `alert.severity`, `alert.expires`,
`alert.digest_mode`, `alert.suppress*`, `max_concurrent`, `dispatch.ttl`, `action.*`,
`disabled`. Dashboards are the `data/ui/views/*.xml` files. The API writes into
`etc/users/<account>/<app>/local`.

Sharing a view moves its file into `etc/apps/<app>/local` and writes its rights into
`metadata/local.meta`:

```
[views/sales]
access = read : [ * ], write : [ admin, power ]
export = system      # visible from all applications; none: its own only
owner = alice
```

`local.meta` comes before `default.meta`, and a view without settings follows `[views]`,
then `[]`. With nothing, all roles read and `admin` writes, with `power` in the `search`
application. The owner keeps write access. Sharing requires writing in the application
(`[]`). Private again, a view keeps its rights in
`etc/users/<account>/<app>/metadata/local.meta` for the next sharing.

### Application turned off

`[install] state = disabled`, in the application's `app.conf`, turns it off as on Splunk:
none of its files is read, neither its views, nor its inputs, nor `appserver/static`. The
API and the "Administration" tab of urbex-front write it into its `local/`.

### Menu and home of an application

`data/ui/nav/default.xml` is the menu of an application, in Splunk's format. urbex-front
makes a tab of it, with its pages. `metadata` (`[nav/default]`, then `[]`) says who sees it.

`[general] default_namespace = my_app`, in `user-prefs.conf`, opens that application at
sign-in: in `apps/user-prefs/local` for everyone, or for one account through `defaultApp`
of `/services/authentication/users/<account>`. Missing or turned off, it is the search.

### Files of an app: `appserver/static`

`etc/apps/<app>/appserver/static/` holds the CSS, images and pages the app's dashboards
refer to. They are read at Splunk Web's address, on the API port:
`/static/app/<app>/<file>` or `/en-US/static/app/<app>/<file>`. As on Splunk, **no session
is asked**: put nothing secret there. A changed file serves at the next load, without
restart.

### 10.1 Alert actions

`alert_actions.conf` holds the common settings; a search replaces them with
`action.<action>.<setting>`.

```
# etc/system/local/alert_actions.conf
[email]
mailserver = smtp.example.org:587
use_tls = 1
auth_username = urbex
auth_password = secret
from = urbex@example.org
allowedDomainList = example.org
hostname = https://urbex.example.org
```

| Action | Settings |
|---|---|
| `email` | `to`, `cc`, `bcc`, `subject`, `message.alert`, `message.report`, `sendresults`, `inline`, `format` (`table`, `raw`, `csv`), `sendcsv`, `content_type`, `priority`, `include.*`, `footer.text` |
| `webhook` | `param.url`; `enable_allowlist` and `allowlist.<name>` (regular expression) limit the addresses |
| `script` | `filename`, in `bin/scripts` or `etc/apps/<app>/bin/scripts`; nine arguments, also as `SPLUNK_ARG_0` to `SPLUNK_ARG_8` |
| `lookup` | `filename`, `append` |
| `populate_lookup` | `dest` |
| `summary_index` | `_name` (`summary` by default); the other keys become fields |
| `logevent` | `param.event`, `param.index`, `param.host`, `param.source`, `param.sourcetype` |

- `auth_password` is encrypted at the next start. This account only serves with the
  `mailserver` of `alert_actions.conf`, not with one a search would choose.
- `use_tls` goes through STARTTLS, `use_ssl` opens directly in TLS. urbex checks the
  certificate, unlike Splunk; `sslRootCAPath` adds an authority and
  `sslVerifyServerCert = false` removes the check.
- Without `hostname`, a message carries no link.
- An empty `allowlist` admits nothing, whereas Splunk admits everything.
- PDF and PNG attachments, the `rss` action and metric summaries are missing.

In a message or a parameter, `$name$`, `$app$`, `$owner$`, `$description$`, `$search$`,
`$trigger_time$`, `$trigger_date$`, `$results_link$`, `$job.resultCount$`, `$job.sid$`,
`$server.serverName$` or any setting of the search are replaced, as is `$result.<field>$`
for the first result. An unknown variable becomes empty.

An application declares its own action:

```
# etc/apps/pager/default/alert_actions.conf
[pager]
is_custom = 1
payload_format = json
param.tone = low
```

The program `etc/apps/pager/bin/pager.py` (or `.sh`, `.bat`, `.exe`, or that of
`alert.execute.cmd`) receives `--execute` and reads the description of the alert on its
input: `search_name`, `sid`, `results_file`, `results_link`, `server_uri`, `session_key`,
`configuration`, `result`. A non-zero exit code is a failure; after `maxtime` (5 min) the
program is stopped. The XML form, used without `payload_format`, was not compared with
Splunk's.

## 11. Forwarder: `inputs.conf` and `outputs.conf`

```
# inputs.conf
[monitor:///var/log/nginx/*.log]
index = web
sourcetype = access_combined

# outputs.conf
[httpout]
httpEventCollectorToken = 11111111-2222-3333-4444-555555555555
uri = https://idx1:8088, https://idx2:8088
sslRootCAPath = $SPLUNK_HOME/etc/auth/cacert.pem
```

| Key | Effect |
|---|---|
| `uri` | indexers, served in turn, 30 s each; one that does not answer is set aside for 30 s |
| `sslRootCAPath`, `sslVerifyServerCert` | authority of the indexer and verification; otherwise, those of `server.conf` |
| `batchSize` | bytes per send, 65536 by default |
| `batchTimeout` | wait for an incomplete batch, 30 s by default |

The inputs are those of § 6. The forwarder only moves forward in a file after an indexer
agrees: a failure loses nothing. An indexer that accepts a batch without being able to
answer receives it twice. For ports and scripts, only memory waits.

### Through the forwarder port: `[tcpout]`

```
[tcpout]
defaultGroup = main_group

[tcpout:main_group]
server = idx1:9997, idx2:9997
useACK = true
```

The indexer is a Splunk or an urbex that opens `[splunktcp://9997]`. `[httpout]` wins if
both are there.

| Key | Effect |
|---|---|
| `server` | indexers `host:port`, served in turn |
| `defaultGroup` | groups served; each receives everything. Optional if there is only one |
| `useACK` | `false` by default, like Splunk. With `true`, the position of a file waits for the acknowledgement, and what is not acknowledged is sent again |
| `autoLBFrequency` | seconds spent on one indexer, 30 by default |
| `token` | token of `[splunktcptoken://]` |
| `useSSL`, `sslRootCAPath`, `sslVerifyServerCert`, `clientCert` | encryption; the key of `clientCert` is not encrypted. Otherwise, verification is that of `server.conf`, on: Splunk does not verify |

Without `useACK`, a cut may lose what was on its way. A group that is down stops all the
others. `compressed` is ignored, `indexerDiscovery` refused. Give each input a
`sourcetype`: Splunk files the rest under `unknown`. A Windows event or a database row
leaves already split: the indexer's `TRANSFORMS` do not apply to it.

### Receiving its configuration: `deploymentclient.conf`

```
[deployment-client]

[target-broker:deploymentServer]
targetUri = server:8089
```

`urbex-forwarder` fetches its applications from a deployment server, urbex or Splunk, and
puts them in `etc/apps`. This file is enough for the first start: inputs and outputs may
come afterwards. Only applications that came from the server are updated or removed.

| Key of `[deployment-client]` | Effect |
|---|---|
| `clientName` | name shown to the server; otherwise, the GUID |
| `phoneHomeIntervalInSecs` | seconds between two calls, 60 by default |
| `sslRootCAPath`, `sslVerifyServerCert` | authority of the server and verification; otherwise, those of `server.conf` |
| `disabled` | `1`: does not call |

A Splunk 10 server requires a signature `urbex-forwarder` cannot make. Set there, in
`restmap.conf`, `requireAuthentication = false` under `[broker:broker]` and
`[streams:deployment]`: any machine that reaches the port can then read the applications.

### Distributing: `serverclass.conf`

```
[global]
disabled = 0

[serverClass:web]
whitelist.0 = web-*
blacklist.0 = web-test*
machineTypesFilter = linux-*

[serverClass:web:app:nginx]
restartSplunkd = true
```

Applications are folders of `etc/deployment-apps`. Clients are Splunk forwarders or
`urbex-forwarder`. Without a class, the server answers no client.

| Key | Effect |
|---|---|
| `whitelist.<n>`, `blacklist.<n>` | client name, address, DNS name, host name or GUID; `*` replaces any text. Also `.from_pathname` |
| `machineTypesFilter` | systems, such as `linux-x86_64` or `windows-*` |
| `restartSplunkd` | restarts the forwarder after a change; `false` by default |
| `stateOnClient` | `enabled`, `disabled` or `noop` |
| `excludeFromUpdate` | paths left as they are at an update: `$app_root$/local` |
| `repositoryLocation` | another folder than `etc/deployment-apps` |

A key is given in `[global]`, in the class or for the application; the most precise wins.
The file and the applications are read again without restarting:
`POST /services/deployment/server/config/_reload`. A refused file leaves the old one in
place. `appFile` is refused.

## 12. Command line

```bash
urbex                       # without installing, see operations.md
urbex start
urbex search 'index=main | stats count by host' -output csv -maxout 0
urbex add oneshot access.log -index main -sourcetype access_combined -host web01
urbex list index
urbex btool props list access_combined
urbex hash-passwd 'a-password'
urbex-forwarder start
```

Options are written with one or two dashes. `search` also accepts `-earliest_time` and
`-latest_time`. `start` stays in the foreground.

`RUST_LOG` sets the traces: `warn`, `debug`, `urbex_core=debug,info`…

## 13. Troubleshooting

| Problem | To check |
|---|---|
| `Login failed` on a new installation | `user-seed.conf` created before the first start |
| A search without `index=` returns nothing | `srchIndexesDefault` of the role |
| `Unknown search command 'index'` through the API | the API wants the command: `search index=…` |
| `Incorrect index` at collection | the index exists and is in the token's `indexes` |
| `curl` refuses the certificate | `--cacert $SPLUNK_HOME/etc/auth/cacert.pem` |
| A node or a forwarder refuses the certificate | same `cacert.pem` on both sides, name present in `server.pem` |
| The collection does not answer | `[http] disabled = 0`, port 8088 |
| A field is missing | `urbex btool props list <sourcetype>`, then restart |
| Wrong line breaking or wrong date | `props.conf` **of the indexer**, then load the data again |
| A machine does not appear among the clients | a class exists, `targetUri` aims at the management port, and the forwarder's log |
| A distributed application has no effect | `restartSplunkd`; and another application of the forwarder that gives the same key in `local` |
| The forwarder seems slow | `batchTimeout`: a small batch waits 30 s |
