# RemnaGuardion

RemnaGuardion monitors Remnawave nodes for suspicious outbound TCP activity. It reads Xray access logs, records incidents in SQLite, and sends alerts to a configurable HTTPS webhook. An optional central receiver forwards alerts to Telegram, and one Telegram bot can manage monitoring and temporary IP bans across multiple nodes.

**Dry run is enabled by default.** Detection, incident storage, and notifications work while automatic bans are disabled.

## Quick start

Start with one VPN node in dry-run mode. You need a Linux node running Remnawave with Xray access logging enabled, Docker Compose v2, and an HTTPS endpoint for incident reports. For the bundled Telegram interface, run the receiver and bot on a central server.

```sh
git clone https://github.com/orkhan-d/remna-guardion.git
cd remna-guardion
```

1. [Prepare the access log](#1-prepare-the-nodes).
2. [Configure the receiver and Telegram bot](#2-start-the-central-receiver).
3. [Start the first agent](#3-start-an-agent), open the bot, and choose the node under `/nodes`.

## Services

| Service | Where it runs | Purpose |
| --- | --- | --- |
| `agent` | Each VPN node | Reads Xray logs, detects anomalies, and queues webhook alerts |
| `receiver` | Central server | Accepts authenticated alerts and node status updates |
| `tgbot` | Central server | Lets authorized Telegram users manage nodes |
| `valkey` | Central server | Persists requested settings and last reported status for each node |

Agents connect outbound over HTTPS. The bundled Valkey service uses AOF persistence and has no published host port. Incident history and delivery state use SQLite.

## 1. Prepare the nodes

Install Docker with Docker Compose v2. Enable Xray access logging on each Remnawave node and make `/var/log/remnanode/access.log` readable on the host. The agent mounts that directory read-only. See the [Remnawave node logging guide](https://docs.rw/install/remnawave-node/#node-logs).

The agent starts at the end of the current file and processes new entries. Keep rotated logs for investigations. Rotation with `copytruncate` and downtime can leave gaps in detection.

## 2. Start the central receiver

From the project directory on the central server, copy the environment template.

```sh
cp .env.example .env
install -m 600 secrets.example.json secrets.json
```

Set a random `WEBHOOK_SECRET` shared with the agents. Generate a separate random control token for each managed node with `openssl rand -hex 32`. On the central server, put the tokens in `secrets.json`:

```json
{
  "WEBHOOK_SECRET": "replace-with-a-random-secret",
  "CONTROL_NODE_TOKENS": {
    "de01": "replace-with-a-unique-node-secret"
  },
  "TELEGRAM_TOKEN": "replace-with-the-bot-token"
}
```

Set `TELEGRAM_ADMIN_IDS` in the central `.env` to the comma-separated numeric Telegram user IDs. Every listed admin receives incident alerts in a private chat and can administer the bot. Each admin must first open the bot and press Start. Remove the legacy `TELEGRAM_CHAT_ID` setting when upgrading. Omit `TELEGRAM_TOKEN` when deploying without Telegram.

Start the receiver alone with `docker compose --profile api up -d --build`. To include the bot, run:

```sh
docker compose --profile api --profile bot up -d --build
```

Configure your HTTPS reverse proxy to reach the receiver on `127.0.0.1:8787`. Example locations inside an existing TLS-enabled nginx server block:

```nginx
location = /vpn/events {
    client_max_body_size 16k;
    proxy_pass http://127.0.0.1:8787/ddos-webhook;
}

location = /guardion-control {
    client_max_body_size 2k;
    proxy_pass http://127.0.0.1:8787/guardion-control;
}
```

If nginx runs in a container, use an upstream reachable from its network. The control endpoint is needed only for managed nodes. Run a single polling bot process per Telegram token.

## 3. Start an agent

On each node, copy `.env.example` to `.env` and create `secrets.json` with `install -m 600 secrets.example.json secrets.json`. Set these values in `.env`:

```dotenv
NODE_ID=de01
LOG_TZ=UTC
DRY_RUN=true
WEBHOOK_URL=https://alerts.example.org/vpn/events
CONTROL_URL=https://alerts.example.org/guardion-control
```

Set these values in the node's `secrets.json`:

```json
{
  "WEBHOOK_SECRET": "replace-with-the-receiver-secret",
  "CONTROL_TOKEN": "replace-with-this-nodes-secret"
}
```

Use the same webhook secret on all nodes and copy only the matching control token for each `NODE_ID`. For autonomous operation leave `CONTROL_TOKEN` unset.

Use the time zone recorded in the Xray log for `LOG_TZ`. Set a unique `NODE_ID` on every node. `WEBHOOK_URL` must include the full HTTPS address and path. You can use your own webhook receiver if it accepts the agent's JSON POST and bearer token. Leave `CONTROL_URL` empty for autonomous operation.

```sh
docker compose --profile node up -d --build
docker compose --profile node logs --tail=100 agent
```

For managed nodes, open the bot's private chat and run `/nodes` to confirm that the first heartbeat arrived.

## Telegram commands

| Command | Action |
| --- | --- |
| `/nodes` | List nodes and show how recently they checked in |
| `/status de01` | Show requested settings and the last state reported by the agent |
| `/guard de01 on\|off` | Resume or pause log analysis |
| `/ban de01 on\|off` | Allow or prevent new bans, subject to local settings |

A new managed node starts with monitoring enabled and bans disabled. Paused agents still check for commands and deliver queued alerts. On resume, analysis starts at the end of the current log. A failed control request revokes the ban permission, and the permission expires within 30 seconds of the last renewal. Existing bans expire on their original schedule.

To use an existing Redis or Valkey instance, set `VALKEY_URL` in the central `.env`. Put it in `secrets.json` instead if the URL contains credentials. When upgrading from SQLite-based node controls, stop the old central services before starting the new ones. Existing node settings migrate from the shared receiver database when the new service first connects.

## Detection

The agent groups accepted TCP requests by Xray user, source IP, and route. Each rule needs the same target to trigger in three consecutive 10-second windows.

| Signal | Threshold per window |
| --- | --- |
| Suspected TCP connection flood | At least 300 requests to one destination and port, accounting for at least 85% of the group's requests |
| Port scanning | At least 30 distinct ports for one destination |
| IP scanning | At least 100 distinct destination IPs on one port |

These are initial thresholds defined in `detector.Limits`. Xray access entries measure accepted proxy requests. Measuring UDP floods, wire-level packet rates, or traffic volume requires additional telemetry. The receiver deduplicates alerts by event ID and returns HTTP 201 for a new alert, 200 for an identical retry, and 409 for a conflicting event ID.

## Enable temporary bans after reviewing dry-run alerts

Set `DRY_RUN=false` and configure an `EXECUTOR`. Set `DEDICATED_IPS` to a comma-separated list of eligible client source addresses. An empty list disables bans. A wildcard (`*`) allows any source address to be considered. The agent skips IPs seen with multiple Xray users, but a shared IP can still be banned if only one user was observed. Each node can reserve up to three distinct IPs per 600 seconds. Managed nodes also require `/ban NODE on`.

- **nftables** — Set `EXECUTOR=nft`. Prepare timeout-enabled sets `blocked4` and `blocked6` in the `inet guardion` table. Scope matching firewall rules to VPN ports. The agent needs host networking and `NET_ADMIN` to manage host rules. Its entries expire after 600 seconds.
- **Remnawave** — Set `EXECUTOR=remnawave`, `REMNA_COMMAND_URL` and `REMNA_BODY_JSON` in `.env` according to the installed panel's command contract. Put `REMNA_TOKEN` in `secrets.json`. JSON string values `{ip}` and `{seconds}` are substituted with the client IP and the number `600`. Verify compatibility and expiration on a test node before using it in production.

## Upgrade an existing installation

After pulling the update, create `secrets.json` on the central server and each node. Move `WEBHOOK_SECRET`, `CONTROL_NODE_TOKENS`, `CONTROL_TOKEN`, `TELEGRAM_TOKEN`, and `REMNA_TOKEN` out of `.env` as applicable. Use a JSON object for `CONTROL_NODE_TOKENS`. Keep the existing values to preserve authentication. The file is ignored by Git and mounted read-only. Recreate the relevant services with their original Compose profiles:

```sh
# Central server with Telegram management
docker compose --profile api --profile bot up -d --build --force-recreate receiver tgbot

# Each VPN node
docker compose --profile node up -d --build --force-recreate agent
```

Processes read the file at startup. Recreate the affected containers after changing secrets.

## Development

Use Python 3.14 and uv.

```sh
uv run pytest
uv run ruff check .
```


## Contributing

For a bug report, include the affected service, commit or version, steps to reproduce, and expected and observed behavior. For detection issues, include anonymized access-log examples that preserve timestamps, protocols, and destination patterns. Remove client identifiers, tokens, and private keys before sharing.

For a pull request, describe the behavior change, run the development checks above, and include a regression test when fixing a detector or delivery bug.

## License

This repository currently has no license file. Contact the maintainer about reuse or redistribution.
