# Server inventory • M2
[Русский](INVENTORY.md) · [Home](README.en.md)

Local copies only. Existing services keep reading their original files. No network calls, DNS lookups, permission grants or service changes. A clean comparison is not proof of server identity.

## Try it with sample files

Run Bash in the checkout with Python 3.10+ and a fresh directory. The examples describe three servers and one beacon. Keep real files in private storage outside Git.

```bash
mkdir -m 700 inventory-local
cp examples/ddos.example.json inventory-local/ddos.json
cp examples/nodes.example.json inventory-local/nodes.json
python3 -B inventory.py plan --sources inventory-local
python3 -B inventory.py init --sources inventory-local --registry inventory-local/registry.json
python3 -B inventory.py check --sources inventory-local --registry inventory-local/registry.json --json
```

## Inputs

Use ddos.json (required hosts array) and optionally nodes.json from /etc/channel-watch, inventory.json and policy.json from /etc/storozh-ip, /var/lib/storozh-ip/state.json renamed to ip-state.json and /var/lib/storozh-trust/trust.json. Only the nodes mapping of trust.json is checked. Capture the files together. Poll state expires after 720 seconds. Missing optional sources are outside the scope of the initial check. No live health or key verification is performed.

## Workflow

Use plan to compare sources and check to compare against an existing reference as well. Both are read-only. Source names are matched case-insensitively. Explicit tags can link beacon and trust records. Shared addresses never merge servers.

Use init once on clean input. Back up the result. A new initialization assigns fresh UUIDs. The modules field reflects observed config membership. Annotate a separate copy with roles, groups and component versions, e.g. `"roles":["vpn","gateway"], "groups":["pilot"], "components":{"beacon":"1.2.3"}`. Roles include server, vpn, panel, subscription, bot, monitor, vantage, database and gateway. Metadata grants no permissions.

After independently verifying identity, use propose for consistent address changes. It preserves UUIDs and annotations. Changes to source set, server set, names, tags, domains, ports, mode or modules require manual review.

```bash
python3 -B inventory.py propose --sources inventory-local --registry inventory-local/registry.json --output inventory-local/registry-next.json
python3 -B inventory.py check --sources inventory-local --registry inventory-local/registry-next.json
```

Compare both versions before choosing a reference. No file is activated automatically. To revert, select the old reference with --registry. The private file contains names and addresses. A filesystem supporting hard links is required. Linux mode is 0600. Use a private directory ACL on Windows.

## Results

Exit 0 means a clean comparison or successful creation. A successful proposal still reports differences from the old version. Exit 1 indicates drift. Exit 2 indicates invalid data, ambiguity or file errors. Use --json for codes, UUIDs, one-based positions in hosts and field names without addresses.

Check poll_address_changed against the expected migration. Investigate trust_address_mismatch independently before changing any grants. Review shared_endpoint and poll_address_collision manually. Refresh stale DNS state. Reconcile source_removed, new_server, server_missing and field_changed with your inventory.
