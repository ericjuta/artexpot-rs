# Operate policy.json, shield.json Hot-Reload, and 0600 Secret Files

This guide covers day-to-day operational tasks for a running `artexpot-shield` deployment: switching enforcement modes, hot-reloading `shield.json`, provisioning `0o600` secret files, querying internal endpoints, and adjusting JSONL log rotation.

## Switch Enforcement Mode via policy.json

Check the active mode, generation, and local blocks:

```sh
docker compose --profile operator run --rm artexpot-ctl shield status
```

Switch between `observe`, `enforce`, and emergency pause (`off`) without restarting `artexpot-shield`:

```sh
docker compose --profile operator run --rm artexpot-ctl shield mode observe
docker compose --profile operator run --rm artexpot-ctl shield mode enforce
docker compose --profile operator run --rm artexpot-ctl shield mode off
```

Clear a single source IP from local blocks without pausing Shield:

```sh
docker compose --profile operator run --rm artexpot-ctl shield unblock 203.0.113.42
```

Outside Docker Compose, pass `--shield-state-dir /var/lib/artexpot-shield` (or set `ARTEXPOT_SHIELD_STATE`) to target the daemon state directory.

## Hot-Reload shield.json Without Restarting

1. Dry-run candidate paths against `shield.json` before applying edits:

```sh
artexpot-ctl --shield-state-dir /var/lib/artexpot-shield shield preview-route /.env --method GET
artexpot-ctl --shield-state-dir /var/lib/artexpot-shield shield preview-route /.well-known/acme-challenge/test --method GET
```

2. Write the updated JSON to a sibling temporary file and rename it atomically over `shield.json` so the 2-second file watcher never reads a partial file:

```sh
cp /var/lib/artexpot-shield/shield.json /var/lib/artexpot-shield/shield.json.tmp
# Edit /var/lib/artexpot-shield/shield.json.tmp
mv /var/lib/artexpot-shield/shield.json.tmp /var/lib/artexpot-shield/shield.json
```

3. Send `SIGHUP` if you want immediate application instead of waiting for the 2-second poll interval:

```sh
kill -HUP "$(pidof artexpot-shield)"
```

4. Confirm `config_gen` incremented on `/internal/shield/status` and check `artexpot_shield_config_reloads_total` on `/metrics`. If a candidate file is invalid, `artexpot_shield_config_reloads_total{result="rejected"}` increments and the prior valid configuration stays active.

## Provision 0600 Non-Symlink Secret Files

Create file-backed secrets (`--internal-token-file`, `edge_secret_file`, `webhook_secret_file`) as regular, non-empty, owner-only (`0o600`) files owned by UID/GID `10001:10001`:

```sh
umask 077
openssl rand -hex 32 > /var/lib/artexpot-shield/internal.token
chmod 0600 /var/lib/artexpot-shield/internal.token
chown 10001:10001 /var/lib/artexpot-shield/internal.token
```

Do not point any secret path at a symlink or a group-readable/world-readable file; `read_secret_file` rejects both at load time.

## Query Internal Status and Prometheus Metrics

From the container network (`artexpot-net`) with `ARTEXPOT_SHIELD_INTERNAL_TOKEN` configured, query port `18071` using a Bearer token:

```sh
curl -fsS \
  -H "Authorization: Bearer ${ARTEXPOT_SHIELD_INTERNAL_TOKEN}" \
  http://artexpot-shield:18071/internal/shield/status

curl -fsS \
  -H "Authorization: Bearer ${ARTEXPOT_SHIELD_INTERNAL_TOKEN}" \
  http://artexpot-shield:18071/metrics
```

If no internal token is configured, query `/internal/shield/status` and `/metrics` only from loopback (`127.0.0.1` or `::1`).

## Adjust JSONL Log Rotation and Generate Sensor Snippets

1. To change the per-file JSONL rotation ceiling from the default 10 MiB (`10485760`), set `ARTEXPOT_MAX_LOG_BYTES` in `.env` and recreate the containers:

```sh
echo "ARTEXPOT_MAX_LOG_BYTES=20971520" >> .env
docker compose up -d
```

2. To generate the Mode 1 Watch sensor `<script>` tag with its SHA-384 Subresource Integrity hash for your site origin:

```sh
docker compose --profile operator run --rm artexpot-ctl shield snippet --origin https://example.com
```
