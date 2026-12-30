# urbex-mcp

[MCP](https://modelcontextprotocol.io) (Model Context Protocol) server for the Urbex
engine: it exposes the local indexes to an MCP client as tools.

The transport is JSON-RPC 2.0 over stdio, one request per line. **stdout is reserved for
the protocol**: diagnostic messages (startup, warnings) go to stderr.

## Running it

```sh
cargo run -p urbex-mcp -- --data ./data --etc ./etc --transport stdio
```

| Option | Default | Role |
| --- | --- | --- |
| `--data <path>` | `./data` | Root of the indexes (`$SPLUNK_DB`). |
| `--etc <path>` | `./etc` | Configuration (`$SPLUNK_HOME/etc`), read from Splunk's files. |
| `--transport <name>` | `stdio` | Only `stdio` is implemented; the value is accepted and ignored. |

The server opens the indexes at startup, then serves requests until stdin closes. It
never changes the data: it only reads.

## Tools

| Tool | Parameters | Result |
| --- | --- | --- |
| `urbex_search` | `query` (string, required), `max_count` (integer, 100 by default) | Events found, as JSON (`_time`, `_raw`, `index`, `host`, `fields`...). |
| `urbex_list_indexes` | none | Open indexes, number of buckets and of events. |
| `urbex_server_info` | none | Engine version, number of indexes, start time. |
| `urbex_fields` | none | Available fields: indexed metadata and extracted fields. |
| `urbex_datamodels` | none | Data models (`data/models/*.json`), their objects and fields. |
| `urbex_tags` | none | Tags of `tags.conf`, with their field and value. |
| `urbex_saved_searches` | none | Searches of `savedsearches.conf`, all apps and accounts together. |

`urbex_search` expects a UPL query, the Urbex language, compatible with Splunk's SPL;
`search` is added when missing. Macros are expanded; `rest`, `loadjob` and `savedsearch`
need the server.

The server does not apply roles: whoever can start it can read everything.

## Example of MCP client configuration

```json
{
  "mcpServers": {
    "urbex": {
      "command": "urbex-mcp",
      "args": ["--data", "/opt/urbex/data", "--etc", "/opt/urbex/etc", "--transport", "stdio"],
      "env": {}
    }
  }
}
```

## Notes

- An invalid JSON line is reported with error `-32700`; the server keeps answering the
  following requests.
- An unknown tool returns error `-32602`, an unknown method `-32601`.
- Notifications (requests without `id`) produce no answer.
