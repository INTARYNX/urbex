# REST API reference

The API takes Splunk's routes, parameters, codes and shapes. It listens on
`mgmtHostPort` (8089); HTTP collection has its own port (8088).

## 1. Conventions

- The parameters of a `POST` are a form, not JSON.
- The answer is **Atom (XML)** by default; `output_mode=json` gives JSON.
- `/servicesNS/<account>/<app>/…` names a namespace, `-` meaning "all".
  `/services/…` takes the namespace of the signed-in account.
- `count` (30 by default, 0 for all), `offset` and `search` (`name=error*`)
  apply to lists.
- An error is written `{"messages":[{"type":"ERROR","text":"…"}]}`.

| Code | When |
|---|---|
| 400 | invalid parameter or search |
| 401 | no session, or expired session |
| 403 | missing capability, named in the message |
| 404 | unknown object |
| 409 | the object already exists |

## 2. Authentication

```bash
CA=$SPLUNK_HOME/etc/auth/cacert.pem
KEY=$(curl -s --cacert $CA https://127.0.0.1:8089/services/auth/login \
  -d username=admin -d password=... -d output_mode=json | jq -r .sessionKey)
curl -s --cacert $CA -H "Authorization: Splunk $KEY" \
  'https://127.0.0.1:8089/services/data/indexes?output_mode=json'
```

`Basic` authentication is accepted too. A session lives `sessionTimeout` after its last
use and disappears at restart. `DELETE /services/authentication/httpauth-tokens/<key>`
closes it. Splunk's JWT tokens (`authorization/tokens`) do not exist.

## 3. Routes

| Method | Route under `/services` | Capability |
|---|---|---|
| POST | `auth/login` | — |
| GET | `authentication/current-context` | — |
| GET, POST, DELETE | `authentication/users[/{name}]` | `edit_user` to write or to see the others |
| GET, POST, DELETE | `authorization/roles[/{name}]` | `edit_roles` to write |
| GET | `authorization/capabilities` | — |
| GET, POST | `admin/LDAP-groups[/{strategy},{group}]` | `change_authentication`; `roles` gives roles to a directory group |
| GET, POST, DELETE | `admin/SAML-groups[/{group}]` | `change_authentication`; `roles` |
| POST | `admin/SAML-idp-metadata` | `change_authentication`; reads `idpMetadataPayload` and stores its certificate |
| GET | `admin/SAML-sp-metadata` | `change_authentication` |
| GET, POST | `auth/saml` | — ; urbex only: state, then start of a SAML sign-in |
| POST | `auth/saml/session` | — ; urbex only: `code` and `state` for a `sessionKey` |
| GET, POST | `auth/portable` | — ; urbex only: state, then the `ticket` of `urbex portable` for a `sessionKey` |
| POST | `receivers/simple` | `edit_tcp`; the body is a file, 512 MB at most; `index`, `source`, `sourcetype`, `host` |
| GET | `server/info` | — |
| GET | `server/status/partitions-space` | `list_introspection` |
| GET, POST, DELETE | `data/inputs/monitor[/{path}]` | `list_inputs`; `edit_monitor` to write |
| GET, POST, DELETE | `data/inputs/tcp/raw[/{port}]` | `list_inputs`; `edit_tcp` |
| GET, POST, DELETE | `data/inputs/tcp/cooked[/{port}]` | `list_inputs`; `edit_splunktcp`; forwarder ports |
| GET, POST, DELETE | `data/inputs/udp[/{port}]` | `list_inputs`; `edit_udp` |
| GET, POST, DELETE | `data/inputs/script[/{path}]` | `list_inputs`; `edit_scripted` |
| GET, POST, DELETE | `data/inputs/http[/{token}]` | `list_token_http`; `edit_token_http` |
| GET, POST | `data/inputs/http/http` | the same; settings of the collection |
| POST | `data/inputs/…/{name}/enable`, `…/disable` | the one that writes |
| GET, POST, DELETE | `data/indexes[/{name}]` | `indexes_edit` to write |
| POST | `data/indexes/{name}/roll-hot-buckets` | `indexes_edit` |
| GET, POST, DELETE | `apps/local[/{name}]` | `install_apps` to write |
| POST | `apps/local/{name}/enable`, `/disable` | `install_apps` |
| POST | `apps/upload` | `install_apps`; urbex only |
| GET, DELETE | `deployment/server/clients[/{guid}]` | `list_deployment_server`; `edit_deployment_server` to forget a machine |
| GET, POST, DELETE | `deployment/server/serverclasses[/{class}]` | the same; a given pattern replaces both lists |
| GET, POST | `deployment/server/applications[/{app}]` | the same; `serverclass` puts the application in, `unmap=1` takes it out |
| GET, POST | `deployment/server/config[/_reload]` | the same |
| POST | `deployment/server/upload` | `edit_deployment_server`; urbex only: drops an archive |
| POST | `broker/…`, `streams/deployment` | — ; calls from forwarders, without an account |
| GET, POST, DELETE | `configs/conf-app`, `configs/conf-app/urbex:{app}` | read: everyone; write: `admin_all_objects` |
| GET, POST, DELETE | `configs/conf-{file}[/{stanza}]` | `admin_all_objects`, and the capability of the object |
| GET | `properties` | `admin_all_objects` |
| POST | `properties/{file}/{stanza}` | as `configs/conf-{file}` |
| GET | `messages[/{name}]` | `admin_all_objects` |
| POST | `server/control/restart` | `restart_splunkd` |
| GET, DELETE | `data/lookup-table-files[/{name}]` | `upload_lookup_files` to delete; a table is written by an `outputlookup` search |
| GET, POST, DELETE | `datamodel/model[/{name}]` | write: `admin_all_objects`, in the `nobody` namespace; `description` and `acceleration` as JSON, `provisional=true` checks without writing |
| GET | `admin/summarization[/tstats:DM_{app}_{model}]` | — ; state of accelerated models: `summary.complete` (0 to 1), `summary.size` (bytes), `summary.buckets`, `summary.last_error` |
| GET | `search/tags[/{tag}]`, `search/fields/{field}/tags` | — |
| GET | `saved/eventtypes[/{name}]` | — |
| GET, POST, DELETE | `saved/searches[/{name}]` | `schedule_search` to schedule |
| GET, POST, DELETE | `data/macros[/{name}]`, `admin/macros[/{name}]` | — |
| POST | `saved/searches/{name}/dispatch` | `search` |
| GET, DELETE | `alerts/fired_alerts[/{name}]` | — |
| GET | `alerts/alert_actions` | — |
| GET | `saved/searches/{name}/suppress` | — |
| POST | `saved/searches/{name}/acknowledge` | — |
| GET, POST, DELETE | `data/ui/views[/{name}]` | — |
| GET | `data/ui/nav[/{name}]` | — ; menus of applications |
| GET, POST | `data/ui/views/{name}/acl` | write rights on the view |
| | `search/jobs…`, `search/v2/jobs…` | `search` |
| GET | `cluster/manager/peers` | `list_indexer_cluster` |
| GET | `search/distributed/peers` | `edit_search_server` |

`acl` shares a view as in Splunk: `owner` and `sharing` (`user`, `app`, `global`) are
mandatory, `perms.read` and `perms.write` are lists of roles separated by commas. A shared
view is changed and deleted in `/servicesNS/nobody/{app}/…`; writing it in an account's
namespace makes a private version of it. Only views have this route.

A macro with arguments carries their number in its name: `errors(1)`.
On `data/indexes`, the API sets `frozenTimePeriodInSecs`, `maxTotalDataSizeMB`,
`homePath.maxDataSizeMB`, `coldPath.maxDataSizeMB` and `coldToFrozenDir`, at creation and
afterwards. **A lower limit deletes the oldest buckets within a minute** (or archives them,
with `coldToFrozenDir`). The archive directory is an absolute path, outside the index
directories; it is created at once. Empty, frozen data is deleted again. The other keys are
set in `indexes.conf`.

`configs/conf-app` only shows the script permissions: an `[urbex:<app>]` stanza with
`dashboard_scripts = 1`, in `etc/system/local/app.conf`, lets classic dashboards run the
JavaScript of that application. An application cannot grant it to itself in its own
`app.conf`.

### `.conf` files

`configs/conf-{file}` reads and writes stanzas, with Splunk's addresses and answers.
Accepted files: `alert_actions`, `datamodels`, `db_lookups`, `db_outputs`, `distsearch`,
`eventtypes`, `federated`, `indexes`, `inputs`, `limits`, `macros`, `props`, `server`,
`tags`, `transforms`, `web`; `properties` gives the list.

- A creation goes to the application of the address (`servicesNS/nobody/<app>/…`),
  `search` by default. A change goes to the `local` of the application that wins for that
  stanza.
- An empty value gives the key back its shipped value. A shipped stanza can be changed, but
  not deleted (409).
- **Passwords and secrets**: returned as `********`; sending that value back changes
  nothing. `auth_password` of `alert_actions` is encrypted in the file; `pass4SymmKey`
  stays in clear there.
- A wrong regular expression, or a setting with which urbex would no longer start, is
  refused (400) and the file goes back as before. An unknown key is accepted, as in Splunk.
- The rest applies at once. What waits for a restart is named by `messages`, under
  `restart_required`; the notice disappears if the original value comes back. Splunk
  announces nothing for these files.
- Splunk does not find in `configs` a stanza whose name contains `%2F`, such as a tag on a
  path; it finds it in `properties`. urbex accepts both.

`server/control/restart` answers, then restarts; sessions are lost.

### Apps

`POST apps/local` with `name=<path on the server>` and `filename=1` installs an archive, as
in Splunk; without `filename`, it creates an empty application (`label`, `version`,
`author`, `description`, `visible`). `POST apps/upload` receives the archive in the body of
the call; `preview=1` returns what it holds without installing anything. `update=1`
replaces an application in place, otherwise the answer is 409.

- Formats: `.tgz`, `.spl`, `.tar`, `.zip`; a single folder, at most 128 MB, 512 MB and
  20,000 files once unpacked. A path that leaves the folder, a link, or a name forbidden by
  Windows gets the archive refused. Hidden files are left out.
- An update keeps `local/`, `metadata/local.meta` and the tables the archive does not have.
- Views, searches, macros, tags, extractions, tables, databases, roles and inputs follow at
  once. `state_change_requires_restart` says a restart is needed: `indexes.conf`,
  `server.conf`, `web.conf`, `limits.conf`, `distsearch.conf`, or line breaking and dates
  in `props.conf`.
- If the server could no longer start, or if no account kept `edit_user`, everything goes
  back as before and the answer is 400.
- `search`, `splunk_httpinput`, `splunk_app_db_connect` and `user-prefs` can be neither
  replaced nor removed.
- Removing an application also removes the permission given to its scripts. Private objects
  of accounts stay in `etc/users`.
- **`install_apps` amounts to access to the server**: an application can bring programs that
  the server runs.

An input changed through the API goes to `inputs.conf`, in the application that declares it
(`search`, or `splunk_httpinput` for a token), and applies at once. Only the input touched
restarts; all monitored files go together. A token created without `token` receives a GUID.
`data/inputs/http/http` accepts `disabled`, `port` and `enableSSL`. A port already taken, a
missing or internal index are refused. An input shipped with an application can be turned
off, but not deleted. A script is created with `name` (absolute path or `$SPLUNK_HOME/…`,
in one of the allowed directories) and `interval`. Encrypted ports (`tcp-ssl`), Windows
logs and `batch` go through `configs/conf-inputs`.

A role accepts `imported_roles`, `capabilities`, `srchIndexesAllowed`,
`srchIndexesDisallowed`, `srchIndexesDefault` (repeated, or separated by `;`) and
`srchFilter`. A list sent replaces the previous one; empty, it erases it. The change goes to
`etc/system/local/authorize.conf` and applies at once, even to open sessions. A shipped
role, one held by an account or inherited by another cannot be deleted. urbex refuses a
change that would leave no account with `edit_user`. These refusals are urbex's own: Splunk
10.9 deletes a role held by an account and removes it from that account. Search quotas of
roles do not exist.

`authorization/roles` gives the rights of the role itself and, under `imported_*`, those it
inherits. `configs/conf-fields` is accepted without effect. Tags, eventtypes and data models
are changed through [`configs/conf-*`](#conf-files). Entries carry the useful fields of
Splunk, not all of them: `data/indexes` returns about fifteen out of a hundred. The list of
`data/indexes` only shows event indexes; `datatype=metric` or `datatype=all` shows the
others. `datatype=metric` at creation gives a metrics index.

## 4. Searches

`POST search/jobs`:

| Parameter | Role |
|---|---|
| `search` | the search, **with its command**: `search index=main` or `\| tstats …` |
| `earliest_time`, `latest_time` | time range: `-24h`, `@d`, `now`, seconds since 1970 |
| `exec_mode` | `normal`, `blocking` (answers at the end) or `oneshot` (returns the results, with in `messages` the warnings a job would have) |
| `tz` | time zone of the search, instead of the account's: `Europe/Paris`, or the POSIX form (`CET-1CEST,M3.5.0,M10.5.0/3`), the only one Splunk accepts |

The answer is `201` with a `sid`. As in Splunk, `index=main` alone is refused: adding
`search` is the job of the interface or of the command line.

| Route | Role |
|---|---|
| `GET search/jobs/{sid}` | state: `dispatchState`, `isDone`, `isFailed`, `eventCount`, `resultCount`, `messages` |
| `GET …/{sid}/results` | results; `count` is 100 by default, 0 for all; `204` while the search runs |
| `POST …/v2/jobs/{sid}/results` | the same, after the commands of `search`: this is the post-processing of dashboards |
| `GET …/{sid}/events` | events; empty for a statistical search |
| `GET …/{sid}/summary` | field summary |
| `POST …/{sid}/control` | `action`: `cancel`, `finalize` (without partial result) or `touch` |
| `DELETE …/{sid}` | deletes the job |
| `GET`, `POST search/jobs/export` | direct results, without a job |

`output_mode` is `json`, `csv`, `xml` or `raw`. A job expires ten minutes after its last
use. `export` answers in one block, once the search is over.

## 5. Scheduled searches and alerts

```bash
curl -s --cacert $CA -H "Authorization: Splunk $KEY" \
  https://127.0.0.1:8089/servicesNS/admin/search/saved/searches \
  -d name=errors --data-urlencode 'search=index=web status>=500' \
  -d is_scheduled=1 --data-urlencode 'cron_schedule=*/5 * * * *' \
  -d dispatch.earliest_time=-5m -d dispatch.latest_time=now \
  -d alert_type='number of events' -d alert_comparator='greater than' -d alert_threshold=10 \
  -d alert.track=1 -d actions=webhook -d action.webhook.param.url=http://127.0.0.1:9000/hook
```

- `alert_type`: `always` (a report), `number of events`, `number of hosts`,
  `number of sources` or `custom`. For `custom`, `alert_condition` is a chain of commands
  applied to the results, for example `where count > 10`: the alert fires if a row is left.
- `alert_comparator`: `greater than`, `less than`, `equal to`, `not equal to`, `drops by`,
  `rises by`. The last two compare with the previous run, equal gap included;
  `alert_threshold` accepts a percentage there (`10%`). The first run fires nothing.
- `alert.suppress=1` and `alert.suppress.period=30m` silence the alert after it fired.
  `alert.suppress.group_name` silences together the alerts of one account. The silence
  survives a restart; changing the alert lifts it.
- `alert.digest_mode=0` runs the actions for each result. The silence then bears on the
  values of `alert.suppress.fields`, mandatory in that case.
- `actions`: `email`, `webhook`, `script`, `lookup`, `populate_lookup`, `summary_index`,
  `logevent`, or an action declared by an application. Their settings are in
  [configuration.md](configuration.md#101-alert-actions). An unknown action is refused.
- "now" is the minute planned by the cron: two runs follow each other without a gap.
- `alert.track` empty or `auto`: the alert is kept if one of its actions asks for it
  (`email`, `script`), never for a report.
- `GET saved/searches/{name}/suppress` says whether the alert is silent and for how many
  seconds; `POST saved/searches/{name}/acknowledge` lifts that silence.
- `GET alerts/alert_actions` lists the actions and their settings, secrets masked.
- `fired_alerts` gives the number of firings per alert, `-` carrying the total.
  `fired_alerts/{name}` answers `404` as long as the alert has never fired. A firing is kept
  for `alert.expires` (24 h by default), restarts included; `DELETE fired_alerts/{sid}`
  erases it.

## 6. HTTP collection (HEC)

Port 8088, opened by `inputs.conf` (see [configuration.md](configuration.md)).

```bash
curl --cacert $CA https://127.0.0.1:8088/services/collector \
  -H 'Authorization: Splunk 11111111-2222-3333-4444-555555555555' \
  -d '{"event":{"action":"purchase"},"host":"web-01","index":"web","time":1798365600.5}'

curl --cacert $CA 'https://127.0.0.1:8088/services/collector/raw?sourcetype=access_combined&host=web-01' \
  -H 'Authorization: Splunk 11111111-2222-3333-4444-555555555555' --data-binary @access.log
```

- `collector` and `collector/event`: JSON objects one after the other. Each `event` is a
  whole event, without line breaking; `fields` carries indexed fields.
- A measure is a `"metric"` event sent to a metrics index. Its `fields` carry
  `metric_name:<metric>` and its value, or the pair `metric_name` and `_value`; the others
  are its dimensions:
  `{"event":"metric","index":"measures","fields":{"metric_name:cpu.idle":10.5,"region":"eu"}}`.
  This form follows Splunk's documentation. An event without a measure is accepted there,
  but no search returns it.
- `collector/raw`: text, split and timestamped according to `props.conf`.
- `collector/health`: probe.

| HTTP | `code` | Text |
|---|---|---|
| 200 | 0 | `Success` |
| 401 | 2 | `Token is required` |
| 401 | 3 | `Invalid authorization` |
| 403 | 4 | `Invalid token` |
| 400 | 5 | `No data` |
| 400 | 6 | `Invalid data format` |
| 400 | 7 | `Incorrect index` |
| 503 | 9 | `Server is busy` |
| 400 | 10 | `Data channel is missing` |
| 400 | 11 | `Invalid data channel` |
| 400 | 12 | `Event field is required` |
| 400 | 13 | `Event field cannot be blank` |
| 400 | 14 | `ACK is disabled` |
| 400 | 15 | `Error in handling indexed fields` |

A refused send is never half indexed.

### Acknowledgements

With `useACK = true`, each send carries a channel, a GUID chosen by the sender, in the
`X-Splunk-Request-Channel` header or the `channel` parameter. The answer gives the number
of the send in that channel, and `collector/ack` says whether it is on disk:

```bash
curl --cacert $CA https://127.0.0.1:8088/services/collector \
  -H 'Authorization: Splunk 11111111-2222-3333-4444-555555555555' \
  -H 'X-Splunk-Request-Channel: fe0ecfad-13d5-401b-847d-77833bd77131' -d '{"event":"purchase"}'
# {"text":"Success","code":0,"ackId":0}

curl --cacert $CA https://127.0.0.1:8088/services/collector/ack \
  -H 'Authorization: Splunk 11111111-2222-3333-4444-555555555555' \
  -H 'X-Splunk-Request-Channel: fe0ecfad-13d5-401b-847d-77833bd77131' -d '{"acks":[0,1]}'
# {"acks":{"0":true,"1":false}}
```

- `true` means the events survive a power cut. It is returned only once; the send is then
  forgotten and becomes `false` again.
- A send of which one event could not be written stays `false`: the sender sends it again.
- Numbers are in memory: a restart forgets them, without losing the events.
- Beyond a million unconfirmed sends in a channel, or a million channels: code 9.

## 7. Exchanges between nodes

`streams/search`, `streams/count`, `streams/buckets` (for `dbinspect`),
`streams/summaries`, `streams/summaries/extent` and `streams/bundle` (accelerated data
models), `cluster/manager/generation`, `cluster/peer/buckets/…` and
`POST cluster/manager/peers` serve urbex nodes among themselves and require
`pass4SymmKey`. Their format is urbex's own: a Splunk node cannot join an urbex cluster,
nor the reverse.
