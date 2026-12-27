"""Local IP policy adapter. Called only for a candidate or an approval."""
def check(name, tag, address):
    import dnswatch as guard
    import ddoswatch as dd
    policy = guard.read(guard.HOME / 'policy.json')
    entry = policy[name]
    if entry['tag'] != tag:
        return False
    cfg = dd.cfg()
    host, = [h for h in cfg['hosts'] if h['name'] == entry['name']]
    if not guard.eligible(entry, host):
        return False
    import json
    from pathlib import Path
    snapshot = json.loads(Path('/var/lib/storozh-qga/status.json').read_bytes())['servers']
    state = json.loads(Path('/var/lib/storozh-ip/state.json').read_bytes())
    if state.get('locked') or any(other != name and ip == address
                                  for other, ip in state.get('routes', {}).items()):
        return False
    if any(address in (s.get('ipv4') or []) for other, s in snapshot.items() if other != tag):
        return False
    if any(h['name'] != entry['name'] and h['host'] == address for h in cfg['hosts']):
        return False
    return bool(guard.check(entry, address, cfg['key']))
