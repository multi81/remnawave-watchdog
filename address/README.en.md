# Node address verification
[Русский](README.md) · [Back to overview](../README.en.md)

These optional modules target Ubuntu with systemd, Python 3.10+ and OpenSSL 3. Run setup commands as root from the repository root. Back up your configuration and check provider console access first. Replace example addresses and names with your own. Keep inventory, keys and logs outside Git.

<a id="dns"></a>
## 1. DNS monitoring
Install the DDoS collector first. Requires dig, OpenSSH and exact host names from /etc/channel-watch/ddos.json. For auto, verify the Ed25519 host key through the provider console. The same key for the current IPv4 must be in ddos_known_hosts and shield_known_hosts. Use [IP]:port for custom ports. Use one automatic entry per host.

```sh
install -d -m 700 /etc/storozh-ip /var/lib/storozh-ip /opt/storozh-ip
install -m 644 address/dnswatch.py /opt/storozh-ip/
install -m 644 address/storozh-ip.{service,timer} /etc/systemd/system/
```

Create /etc/storozh-ip/inventory.json. To enable automatic polling, choose auto before initializing the pins.

```json
[{"tag":"alpha","name":"Example","domain":"node.example.org","mode":"notify"}]
```

```sh
python3 -I -B /opt/storozh-ip/dnswatch.py init
python3 -I -B /opt/storozh-ip/dnswatch.py audit
systemctl daemon-reload
systemctl enable --now storozh-ip.timer
systemctl start storozh-ip.service
journalctl -u storozh-ip.service -n 10
```

Every five minutes Cloudflare and Google receive the configured names. Both must return the same single public IPv4. Auto mode requires two consistent samples 150–900 seconds apart and a successful state request with the pinned key. Changes to three or more hosts in one scan lock further moves. Review locked in /var/lib/storozh-ip/state.json. Clear it only after independent verification with the timer stopped. Notifications use the existing Telegram setup.

Only for auto, connect the metrics collector after a successful audit. Shield and the original inventory remain unchanged.

```sh
install -D -m 644 address/90-storozh-ip.conf /etc/systemd/system/channel-watch-ddos.service.d/90-storozh-ip.conf
systemctl daemon-reload
```

<a id="proof"></a>
## 2. mTLS callback
Install the program and generate a separate identity on the receiver and each node. Only a single-use response and the local IPv4 travel inside TLS 1.3. Address translation or proxying that changes the source fails verification. This setup assumes direct IPv4.

```sh
install -d -m 755 /opt/storozh-proof /etc/storozh-proof/peers
install -m 644 address/proof.py /opt/storozh-proof/
python3 -I -B address/identity.py monitor
```

On each node replace monitor in the last command with its tag, for example alpha. Create /etc/storozh-proof/endpoint.json on both ends with the receiver's address and a dedicated free port. Public certificates and endpoint.json must be readable by the DynamicUser service. Keep identity.key local, owned by root with mode 0600.

```json
{"address":"192.0.2.10","port":9443}
```

Exchange only the public identity.pem files over a trusted channel and compare SHA-256 fingerprints. On the receiver place the node certificate in /etc/storozh-proof/peers/alpha.pem. On the node place the receiver certificate in /etc/storozh-proof/monitor.pem. Never transfer private keys. Rotate manually before the 365-day expiry.

On the receiver permit only the selected TCP port according to your policy. If access is limited to current addresses, update that rule during a move. Public listeners can receive load before a certificate is verified.

```sh
install -m 644 address/storozh-proof-server.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now storozh-proof-server.service
```

On the node

```sh
install -m 644 address/storozh-proof-client.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl start storozh-proof-client.service
systemctl enable --now storozh-proof-client.timer
```

Reporting requires auto entries from section 1. On the receiver run `python3 -I -B /opt/storozh-proof/proof.py report`. It compares pinned identity, observed source, DNS and the polling address. Samples older than 720 seconds are stale. A mismatch with the optional registry from section 3 gives review address. The report never grants access.

<a id="trust"></a>
## 3. Separating trusted addresses

Requires the Shield version shipped here. Check that the installed shield-ctl contains the split_trust guard. Work on one server at a time. Only individual IPv4 entries are supported in the managed lists. Built-in exceptions stay intact. A successful initial sync is required. The entire allow-sync.txt must equal the union of fixedShield and nodes. Investigate extra entries before proceeding.

```sh
install -d -m 700 /etc/storozh-trust /opt/storozh-trust /var/lib/storozh-trust
install -m 644 address/trust.py /opt/storozh-trust/
install -m 644 address/storozh-trust.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl enable storozh-trust.service
systemctl enable --now storozh-trust.timer
```

Create /etc/storozh-trust/baseline.json. Keep administrative and service addresses fixed. Include the complete node map with routable public IPv4 addresses. Documentation addresses below illustrate the schema and will fail validation.

```json
{"fixedShield":["192.0.2.10"],"nodes":{"alpha":"198.51.100.15"}}
```

```sh
T=/opt/storozh-trust/trust.py
python3 -I -B "$T" stage
python3 -I -B "$T" status
```

Record the returned ID. Open a second SSH connection. Verify metrics, VPN connectivity and shield-ctl status. Use undo instead of confirm to cancel immediately. Avoid concurrent edits.

```sh
python3 -I -B "$T" confirm TRANSACTION_ID
```

The confirmation deadline is 180 seconds. The local timer checks every five seconds and restores the snapshot on expiry. Recovery of an unfinished split also runs before Shield at boot. Rollback covers this transaction only. The nftables sets stay unchanged. After the split, allow-sync acknowledges an identical full list without rewriting files and rejects changes. No trust transfer is automated.

<a id="rollback"></a>
## Recovery

- Before reinstalling Shield, revert the confirmed split with `python3 -I -B /opt/storozh-trust/trust.py revert TRANSACTION_ID`. Current files and checksums must match. See /var/lib/storozh-trust/txn-*/ for backups. Leave Shield running.
- To restore original polling, disable storozh-ip.timer, remove only the added 90-storozh-ip.conf and run systemctl daemon-reload.
- To stop callbacks, disable the client timers, stop the receiver and close its dedicated port. Preserve unrelated network rules.

<a id="tests"></a>
## Tests

Tests use temporary files and loopback. The openssl executable is required. No production access is necessary.

```sh
python3 test_address_dns.py
python3 test_address_tls.py
python3 test_address_trust.py
python3 test_shield_allow_sync.py
```
