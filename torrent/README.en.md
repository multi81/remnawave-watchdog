# Torrent Watch
[Русский](README.md) · [Watchdog](../README.en.md)

Off by default. Reads /var/log/remnanode/access.log locally with numeric Xray email IDs. Scores peer and port counts, event rates, TORRENT tags, trackers and DHT bootstrap activity, accounting for games. Scores are leads for review. No payload inspection or blocking.

## Before enabling

Requires an existing probe, Telegram, Shield callback service, scanlists and node beacon. Configure read-only panel_users.json for names and buttons. Otherwise IDs may appear. Restrict access to the beacon, chat and local state. The torrent section contains counters and weekly per-node pseudonyms. Watchdog can associate them with accounts. On Linux the service checks the owner of /var/lib/channel-watch/torrent_labels.jsonl and sets mode 0600. It rejects links. Set `label_retention_days` in torrent.json to 7–3650 days for automatic cleanup on non-dry runs. The default 0 preserves all labels. Back up the file before enabling expiry.

Back up affected scripts, configuration, keys and units privately. Review local changes first. Run Bash as root from the release root on each host. This example adds one new node. Replace edge1 throughout. The first word of the node name, lowercased, must be unique and contain 1–16 ASCII letters or digits.

## Watchdog host

```bash
install -m 755 torrentwatch.py shieldbot.py /opt/channel-watch/
install -m 644 torrent/channel-watch-torrent.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl try-restart channel-watch-shieldbot.service
cd /opt/channel-watch
python3 - <<'PY'
import os, secrets, torrentwatch as tw
from pathlib import Path
os.umask(0o077)
master = Path('/etc/channel-watch/torrent.key')
if not master.exists():
    with master.open('x') as out:
        out.write(secrets.token_hex(32))
key = tw.load_key()
if key is None:
    raise SystemExit('Invalid master key')
label = tw.node_label('edge1')
with Path('/root/edge1.key').open('x') as out:
    out.write(tw.node_key(key, label).hex())
PY
```

Keep the master key here only (root, 0600). Transfer only /root/edge1.key to the same path on the selected node using SSH with a previously verified host key. Remove both temporary node key copies after installation.

## Node

```bash
install -m 755 node_beacon.py /opt/node-beacon/
install -d -m 700 /etc/node-beacon
install -m 600 /root/edge1.key /etc/node-beacon/torrent.key
install -d /etc/systemd/system/node-beacon.service.d
install -m 644 torrent/node-beacon.conf /etc/systemd/system/node-beacon.service.d/80-torrent.conf
systemctl daemon-reload
systemctl start node-beacon.service
systemctl show node-beacon.service -p Result
```

Check Result=success. After the next beacon poll, preview on Watchdog. This may query panel names but neither saves scores nor sends Telegram messages.

```bash
python3 -B /opt/channel-watch/torrentwatch.py --dry --summary
```

If the node appears without key or log errors, enable the timer on Watchdog.

```bash
systemctl enable --now channel-watch-torrent.timer
systemctl list-timers channel-watch-torrent.timer
```

Optional /etc/channel-watch/torrent.json for a node whose full name is edge1

```json
{"nodes":["edge1"], "summary_hour":11, "min_score":40, "max_rows":8, "skip_ids":[], "skip_users":[], "skip_prefixes":[], "quiet_empty":false}
```

Empty nodes includes all reporting nodes. Time uses UTC+3. Name exclusions require panel lookup. Use skip_ids for reliable exclusions. Buttons expire after 36 hours. Monday reports include a weekly recap when labels exist.

## Rollback

Run `systemctl disable --now channel-watch-torrent.timer` and wait for the service to finish. On the node remove 80-torrent.conf, run `systemctl daemon-reload` and move /var/lib/node-beacon-torrent to private storage elsewhere once the beacon finishes. The directory itself enables collection. Run the beacon and verify the torrent section is absent. Restore previous scripts, keys and units, remove added units, reload systemd and restart the callback service. Existing messages and labels remain.
