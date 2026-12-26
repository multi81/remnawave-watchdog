# Watchdog Doctor • M3

[Русский](DOCTOR.md) · [Inventory](INVENTORY.en.md) · [Home](README.en.md) · [M3.1](SECURITY-AUDIT.md)

Local read-only diagnosis. No downloads, API calls, messages, service restarts or automatic repairs. Use Python 3.10+ with -B. Create the inventory example first. Keep real inputs in private storage outside Git. Never copy secrets or private keys just for diagnostics.

```bash
python3 -B storozh.py doctor --sources inventory-local --registry inventory-local/registry.json --config
python3 -B storozh.py doctor --sources doctor-local --registry inventory-local/registry.json --network
python3 -B storozh.py doctor --sources doctor-local --registry inventory-local/registry.json --security
python3 -B storozh.py doctor --sources doctor-local --registry inventory-local/registry.json --json
```

Without a section flag Doctor checks all sections. Exit 0 means OK, 1 indicates warnings and 2 indicates errors. JSON reports use aggregates, issue codes, service names and inventory references.

Use the same inputs as M2 in the snapshot directory. For network checks include services.json mapping unit names to systemd states, state.json, channels.json, ddos_state.json and sub_status.json. The core units are channel-watch.timer, channel-watch-build.timer, channel-watch-xray.service and channel-watch-ddos.timer. Age limits are 600 seconds for probes, 1800 for beacons, 120 for metrics and 12 hours 15 minutes for subscription builds. An empty Telegram queue does not prove delivery. Review scanner modes other than count.

Supply tiles.json and a fresh private subscription.json in XRAY_JSON format for comparison. Doctor checks tile counts and direct proxy VLESS channels. It detects changed addresses, ports, SNI and security modes. It does not validate keys, routes inside virtual balancers, snapshot age or client connectivity.

Public identity.pem and peers/*.pem support validity date checks and a 30-day expiry warning. This is not peer authentication. POSIX permissions are checked from file metadata. Missing files limit snapshot coverage. On Linux, --local instead of --sources reads standard local paths and queries systemd without fetching a subscription. Test on a staging host before production use.

## Planned Remnawave synchronization

Use a panel event or timer to fetch the monitoring subscription. Validate the response, preserve credentials, hold empty or suspicious changes and start in observation mode. Test serialized rebuilds with backups and Xray validation. Update monitoring only. Wait for two probes and roll back failed changes. Retire withdrawn channels only after confirming the change. No new timers or integration are installed by M3.
