"""Optional five-minute Xray monitor. Explicit roster, encrypted files, no traffic actions."""
import argparse
import http.client
import ssl
import hashlib
import itertools
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import watch_alerts as alerts
import watch_profiles as profiles
from internal_activity import PRIVATE, address, beacon, read_log
from inventory import require

ROOT = Path("/var/lib/channel-watch")
WORK = Path("/var/lib/storozh-watch")
KEYS = Path("/etc/storozh-watch")
LIST = Path("/etc/storozh-shield/scanners.txt")


def read(path, size=1 << 20, private=False):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        m = os.fstat(f.fileno())
        require(m.st_uid == 0 and not m.st_mode & (0o077 if private else 0o022))
        require(stat.S_ISREG(m.st_mode) and m.st_size <= size)
        data = f.read(size+1)
        require(len(data) <= size)
        return data


def write(path, data):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def encode(data):
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def packet(role):
    from cryptography.fernet import Fernet
    require(re.fullmatch(r"[a-z][a-z0-9_-]{0,23}", role))
    return Fernet(read(KEYS / (role+".key"), 100, True).strip())


def sample(role, now):
    raw = packet(role).decrypt(read(WORK / (role+".bin"), 16384, True), ttl=600)
    require(raw.startswith(b"watch1:"))
    return json.loads(raw[7:])


def nets(file):
    info=file.lstat()
    require(stat.S_ISREG(info.st_mode) and not info.st_uid and not info.st_mode&0o022 and 0<info.st_size<=4194304)
    raw=read(file,4194304)
    groups={}
    for line in raw.decode().splitlines():
        if not line.strip():continue
        net=ipaddress.ip_network(line.strip(),strict=True)
        if net.prefixlen < (16 if net.version==4 else 32):raise ValueError()
        idx=(net.version,net.max_prefixlen-net.prefixlen)
        groups.setdefault(idx,set()).add(int(net.network_address)>>idx[1])
    if not groups:raise ValueError()
    def hit(src):
        a=address(src)
        return any(int(a)>>shift in vals for (version,shift),vals in groups.items() if version==a.version)
    return hit, hashlib.sha256(raw).hexdigest()

def service_map(root):
    path = root / 'etc/storozh-watch/targets.json'
    try:
        data = json.loads(read(path, 8192, True))
    except FileNotFoundError:
        data = []
    require(type(data) is list and len(data) <= 30)
    targets = {}
    for pair in data:
        require(type(pair) is list and len(pair) == 2)
        host, port = pair
        require(type(host) is str and '%' not in host and type(port) is int and 1 <= port <= 65535)
        target = (address(host), port)
        require(target not in targets)
        targets[target] = 1 << len(targets)
    digest = hashlib.sha256(encode([[str(ip), port] for ip, port in targets])).hexdigest()
    return targets, digest


def evidence(w, services, matches):
    vertical = horizontal = internal_v = internal_h = mask = 0
    for (proto, dest), ports in w.by_host.items():
        vertical = max(vertical, len(ports))
        if any(dest in net for net in PRIVATE):
            internal_v = max(internal_v, len(ports))
        if proto == 'tcp':
            for port in ports:
                mask |= services.get((dest, port), 0)
    for (_, port), addrs in w.by_service.items():
        if port in (53, 80, 443) or beacon.tor_game(port):
            continue
        horizontal = max(horizontal, len(addrs))
        if w.internal:
            internal_h = max(internal_h, sum(any(x in net for net in PRIVATE) for x in addrs))
    return [vertical, horizontal, internal_v, internal_h, mask, w.denied, w.internal, matches]


def add_activity(result,windows,t,extra):
    """Reserve the full v2 payload first. Never evict a flag to add context."""
    existing=result['flags']
    ordered=[(i,uid) for i,(uid,_) in enumerate(existing)]
    # A saturated slot must not permanently favour the same new signals.
    extra.sort()
    offset=(t//300*17)%max(1,len(extra))
    extra=extra[offset:]+extra[:offset]
    extra.sort(key=lambda uid: windows[uid].count<3000 and max(windows[uid].by_second.values())<100)
    ordered.extend((uid,uid) for uid in extra[:96-len(existing)])
    entries=[]
    for key,uid in ordered:
        w=windows[uid]
        minutes=[w.timeline.get(m,{}) for m in range(t//60-5,t//60)]
        def series(name):
            seq=[minute.get(name,0) for minute in minutes]
            return seq if any(seq) else []
        entries.append([key,max(w.by_second.values()),w.game,series('requests'),
                        series('policy_denied'),series('p2p'),series('internal')])
    result['activity28']=entries
    expected=len(existing)+len(extra)
    while True:
        if len(entries)<expected:
            result['limited']=result['activity_cut']=True
        if len(json.dumps(result,separators=(',',':')).encode())<=8080:
            return
        if not entries:
            # Even an empty extension does not fit. limited still signals the gap.
            result.pop('activity28')
            result.pop('activity_cut',None)
            return
        entries.pop()


def analyze(role,root,now):
    path=root/'var/log/remnanode/access.log'
    t=now-now%300
    meta=path.lstat()
    if meta.st_uid or not stat.S_ISREG(meta.st_mode) or meta.st_mode&0o022:raise ValueError()
    windows,stats=read_log(path,t-1,[])
    hit,digest=nets(root/'etc/storozh-shield/scanners.txt')
    try:services,policy=service_map(root)
    except Exception:services,policy={},''
    found=[]
    extra=[]
    total=0
    for uid,w in windows.items():
        total+=len(w.sources)
        matches=sum(hit(src) for src in w.sources)
        ev=evidence(w,services,matches)
        v,h,iv,ih,mask,denied,internal,_=ev
        flags=int(matches>0)
        if v>=16:flags|=2
        if h>=32:flags|=4
        if internal>=3:flags|=8
        if denied:flags|=16
        if w.blocked>=20 and w.blocked*2>=w.count:flags|=32
        if mask:flags|=64
        if flags:found.append((uid,flags,ev))
        elif w.p2p>=2 or w.count>=3000 or max(w.by_second.values(),default=0)>=100:
            extra.append(uid)
    # Rotate ties when the packet is full.
    found.sort(key=lambda x: x[0])
    offset = (t // 300 * 96) % max(1, len(found))
    found = found[offset:] + found[:offset]
    found.sort(key=lambda x: (-bool(x[1]&6 or x[2][4].bit_count()>=2 or max(x[2][2:4])>=8), -bool(x[1]&1)))
    partial=bool(stats['limited'] or len(found)>96 or stats.get('unparsed'))
    idle=bool(t-meta.st_mtime>300 or meta.st_size==0)
    result=dict(v=1,role=role,at=t,users=len(windows),requests=stats['accepted'],pairs=total,
                limited=partial,idle=idle,skipped=stats.get('unparsed',0),digest=digest,
                flags=[[uid,bits] for uid,bits,_ in found[:96]],detail=[ev for _,_,ev in found[:96]],
                policy=policy,schema=2,overflow=max(0,len(found)-96),ino=meta.st_ino)
    while len(json.dumps(result,separators=(',',':')).encode())>8080:
        result['limited']=True
        result['overflow']+=1
        result['flags'].pop()
        result['detail'].pop()
    add_activity(result,windows,t,extra)
    return result


def unpack(row,role,t,digest):
    require(row['role']==role and row['v']==1 and row['at']==t)
    require(row['digest']==digest and len(digest)==64 and type(row['flags']) is list and len(row['flags'])<=96)
    for k in ('users','pairs','requests','overflow','skipped'):
        require(type(row[k]) is int and 0<=row[k]<=1000000)
    require(len(row['flags'])<=row['users']<=row['pairs']<=row['requests'])
    require(all(type(row[k]) is bool for k in ('limited','idle')))
    require('schema' not in row or row['schema'] == 2)
    v2=row.get('schema')==2
    detail=row.get('detail') if v2 else [[0]*8 for _ in row['flags']]
    require(type(detail)==list and len(detail)==len(row['flags']))
    result={}
    for (uid,bits),ev in zip(row['flags'],detail):
        require(type(uid)==str and re.fullmatch('[0-9]{1,10}',uid) and type(bits) is int and 1<=bits<=(127 if v2 else 63))
        require(uid not in result and type(ev) is list and len(ev)==8)
        require(all(type(x)==int and 0<=x<=(2**30-1 if i==4 else 12000) for i,x in enumerate(ev)))
        v,h,iv,ih,mask,denied,internal,matches=ev
        if v2:
            require(iv<=v and ih<=h and denied<=internal and max(iv,ih)<=internal)
            require(bool(mask)==bool(bits&64) and bool(matches)==bool(bits&1))
            require(bool(bits&2)==(v>=16) and bool(bits&4)==(h>=32))
            require(bool(bits&8)==(internal>=3) and bool(bits&16)==bool(denied))
        result[uid]=(bits,ev)
    import watch_activity
    try:
        return watch_activity.enrich(row,result)
    except ValueError:
        row['limited']=True
        return result

def identify(inputs, lookup, slot, exclude):
    # Round robin across types and across IDs within each type.
    tiers = [[], [], []]
    for uid, rows in inputs.items():
        if uid.startswith('0'):
            continue
        mask = 0
        for _, _, ev in rows:
            mask |= ev[4]
        urgent = mask.bit_count() >= 2 or any(bits & 6 or max(ev[2:4]) >= 4 for _,bits,ev in rows)
        tier = 0 if urgent else 1 if any(bits & 1 for _,bits,_ in rows) else 2
        tiers[tier].append(uid)
    batch = []
    for tier in tiers:
        tier.sort()
        start = (slot // 300 * 6) % max(1, len(tier))
        batch.append(iter(tier[start:] + tier[:start]))
    ids = []
    for group in itertools.zip_longest(*batch):
        ids.extend(i for i in group if i is not None)
        if len(ids) >= 20:
            break
    selected = ids[:20]
    try:
        db = lookup(selected) if selected else {}
    except Exception:
        db = {}
    results = {}
    unknown = len(inputs) - len(selected)
    for uid in selected:
        info = db.get(uid) if isinstance(db, dict) else None
        if not isinstance(info, dict) or str(info.get('id')) != uid:
            unknown += 1
            continue
        name = info.get('username')
        tag = str(info.get('tag') or '').strip().upper()
        if not isinstance(name, str) or not name.strip():
            unknown += 1
            continue
        if tag in exclude:
            continue
        results[uid] = (name, {'TRIAL':'trial', 'PAID':'paid'}.get(tag, 'unknown'))
    return results, unknown


def report(now,get,lookup,digest,bases,external,nodes,markers=None,exclude=("CORP","CORPORATE"),policy=None,target_count=0):
    t=now-now%300
    out=dict(at=now,slot=t,expected=len(nodes),missing=[],idle=[],limited=[],no_window=[],pairs=0,users=0,requests=0,external=external,bases=bases)
    inputs={}
    registry=policy
    unverified=[]
    for role in nodes:
        try:
            row=get(role,now)
            rows=unpack(row,role,t,digest)
        except Exception:
            out['missing'].append(role);continue
        if row['idle']:out['idle'].append(role)
        elif not row['users']:out['no_window'].append(role)
        if row['limited'] or row['overflow'] or row['skipped']:out['limited'].append(role)
        for k in ('users','pairs','requests'):out[k]+=row[k]
        trusted=bool(registry and row.get('schema')==2 and row.get('policy')==registry
                     and all(ev[4] < 1 << target_count for _,ev in rows.values()))
        if not trusted:
            unverified.append(role)
        for uid,(bits,ev) in rows.items():
            if not trusted:
                bits=bits&(63|128)
                ev=ev.copy();ev[4]=0
            if bits:inputs.setdefault(uid,[]).append((role,bits,ev))
    if unverified and policy is not None:
        out['policy_gap']=unverified
    ok,out['unknown']=identify(inputs,lookup,t,exclude)
    out['signals']={}
    out['service_profiles']=0
    out['multi_profiles']=0
    for uid,(name,tag) in ok.items():
        rows=inputs[uid]
        if markers is not None:markers.append((uid,name,tag,rows))
        if len(rows)>1:out['multi_profiles']+=1
        if any(b&64 for _,b,_ in rows):out['service_profiles']+=1
        for role,bits,_ in rows:
            counts=out['signals'].setdefault(role,[0]*7)
            for j in range(6):counts[j]+=bool(bits & (1<<j))
            counts[6]+=bool(bits&1 and bits&6)
    out['internal'] = dict(service=0,local=0,both=0)
    for uid in ok:
        a = profiles.aggregate(inputs[uid])
        kind, _ = profiles.reason(a, {}, t)
        if kind == 'service':out['internal']['service'] += 1
        if profiles.local_signal(a, {}, t):out['internal']['local'] += 1
        if a['ip'] and (a['scan'] or kind == 'local'):
            out['internal']['both'] += 1
    return out


def sources(now):
    import threats
    try:
        index = threats.Lists(ROOT/"scanners", now)
        return {k:index.status.get(k, "unknown") for k in threats.SOURCES}
    except Exception:
        return {k:"unknown" for k in threats.SOURCES}


def exposure(mapping, now):
    try:
        hosts = json.loads(read(ROOT/"ddos_state.json", 16777216))["hosts"]
    except Exception:
        hosts = {}
    missing = []
    packets = sources_seen = 0
    for role, name in mapping.items():
        try:
            host = hosts[name]
            shield = host["last_m"]["shield"]
            scan = shield["scan"]
            require(shield["loaded"] is True and -15 <= now-host["last_ts"] <= 210)
            require(scan["mode"] == "count" and -15 <= now-scan["updated"] < 172800 and scan["nets"] > 0)
            if type(scan.get('packets')) is int and 0 <= scan['packets'] < 2**63:
                packets += scan['packets']
                sources_seen += 1
        except Exception:
            missing.append(role)
    return dict(total=len(mapping), gaps=sorted(missing), packets=packets, sources=sources_seen)


def classify(code,data,chat):
    if code==429 and data.get('error_code')==429 and data.get('ok') is False:
        retry=data.get('parameters',{}).get('retry_after',60)
        return '429',max(5,retry) if type(retry) is int and 0<retry<=3600 else 3600
    msg=data.get('result',{})
    if (code==200 and data.get('ok') is True and str(msg.get('chat',{}).get('id'))==chat
        and type(msg.get('message_id')) is int and msg['message_id']>0):return 'ok',0
    return 'uncertain',0
def send(auth,body):
    link=None
    try:
        if not re.fullmatch(r'[0-9]{6,14}:[A-Za-z0-9_-]{30,60}',auth['token']) or not re.fullmatch(r'-?[1-9]\d{3,18}',auth['chat']):return 'uncertain',0
        payload=dict(chat_id=auth['chat'],text=body,disable_web_page_preview=True)
        nonce=None
        try:
            if auth.get('cards'):
                import watch_cards
                nonce,keyboard=watch_cards.prepare(auth['chat'],body,auth.get('pages') if '🛡 Сторож · мониторинг за сутки' in body else None)
                if keyboard:payload['reply_markup']=keyboard
        except Exception:print('operator keyboard unavailable',file=sys.stderr)
        data=json.dumps(payload).encode()
        link=http.client.HTTPSConnection('api.telegram.org',443,timeout=6,context=ssl.create_default_context())
        try:link.connect()
        except OSError:return 'not_sent',45
        link.request('POST','/bot'+auth['token']+'/sendMessage',data,{'Content-Type':'application/json'})
        reply=link.getresponse()
        response=json.loads(reply.read(32769))
        status=classify(reply.status,response,auth['chat'])
        if nonce and status[0]=='ok':
            try:
                if not watch_cards.bind(nonce,auth['chat'],response['result']['message_id']):raise ValueError()
            except Exception:print('operator keyboard bind failed',file=sys.stderr)
        return status
    except Exception:return 'uncertain',0
    finally:
        if link is not None:link.close()

def credentials():
    path = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "telegram"
    env = {}
    for line in read(path, 8192, True).decode().splitlines():
        if line.startswith(("BW_TG_TOKEN=", "BW_TG_CHAT=")):
            k, v = line.split("=", 1)
            env[k] = v.strip().strip(chr(34)+chr(39))
    return {"token":env["BW_TG_TOKEN"], "chat":env["BW_TG_CHAT"]}


def local_type(ids):
    """Optional operator-run read-only adapter. One bounded request, no remote endpoint."""
    import socket
    import struct
    require(1 <= len(ids) <= 20 and all(re.fullmatch('[1-9][0-9]{0,9}', i) for i in ids))
    deadline = time.monotonic() + 3
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(3)
        conn.connect(str(KEYS / 'type.sock'))
        _, uid, _ = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        require(uid == 0)
        conn.sendall(encode(ids)+b'\n')
        data = bytearray()
        while len(data) < 1024:
            conn.settimeout(max(0.01, deadline - time.monotonic()))
            require(time.monotonic() < deadline)
            part = conn.recv(1024-len(data))
            if not part:
                break
            data.extend(part)
            if data.endswith(b'\n'):
                break
        require(data.endswith(b'\n') and len(data) < 1024)
        return json.loads(data)


def run(args):
    import scanlists
    now = int(time.time())
    cfg = json.loads(read(KEYS/"watch.json", 32768, True))
    nodes = cfg["nodes"]
    standby = cfg.get("standby", [])
    mapping = cfg["external"]
    require(isinstance(nodes, list) and 1 <= len(nodes) <= 64 and len(nodes) == len(set(nodes)))
    require(isinstance(mapping, dict) and 1 <= len(mapping) <= 128 and set(standby) <= set(nodes))
    for role in nodes+list(mapping):
        require(re.fullmatch(r"[a-z][a-z0-9_-]{0,23}", role))
    try:
        digest = hashlib.sha256(read(LIST, 4194304)).hexdigest()
    except Exception:
        digest = ""
    tags = cfg.get("exclude_tags", [])
    require(type(tags) is list and all(isinstance(t,str) and t.strip() and t==t.strip().upper() for t in tags))
    require(type(cfg.get("include_corporate", False)) is bool)
    if not cfg.get("include_corporate"):
        tags = tags + ["CORP", "CORPORATE"]
    require(type(cfg.get("type_lookup",False)) is bool)
    require(type(cfg.get("cards",False)) is bool)
    targets, policy = service_map(Path("/"))
    markers = []
    out = report(now, sample, scanlists.panel_users, digest, sources(now),
                 exposure(mapping, now), nodes, markers, tags, policy, len(targets))
    hist = WORK/"history.json"
    old = json.loads(read(hist, 16777216, True)) if hist.exists() else {}
    history = {k:v for k,v in old.items() if now-86400 < int(k) <= now}
    history[str(out["slot"])] = out
    if args.check:
        print(alerts.digest(out, history, len(nodes), standby))
        return
    path = WORK/"delivery.json"
    state = json.loads(read(path, 16777216, True)) if path.exists() else {}
    if state.get("processed_slot") == out["slot"]:
        return
    state["processed_slot"] = out["slot"]
    policy_id = hashlib.sha256(policy.encode()).hexdigest()
    salt = WORK/"salt"
    if not salt.exists():
        write(salt, os.urandom(32))
    key = read(salt, 32, True)
    require(len(key) == 32)
    auth = credentials() if args.notify else None
    if not args.notify:
        # Keep observation history, without marking new incidents as delivered.
        state = dict(state, cases={k:dict(v, last={}) for k,v in state.get('cases',{}).items()})
    updated, notes = profiles.prepare(key, markers, state, out, lookup=local_type if args.notify and cfg.get("type_lookup") else None, policy=policy_id)
    pages = None
    if args.notify and cfg.get("cards"):
        try:
            require(auth["chat"].isdigit() and not auth["chat"].startswith("0"))
            import watch_details
            pages = watch_details.sync(out,history,updated)
            out["cards_ok"] = True
        except Exception:
            out["cards_ok"] = False
            print("Watch cards unavailable, using plain text",file=sys.stderr)
    out["processed"] = True
    out["coverage"] = "partial" if alerts.gaps(out,standby) else "ok"
    write(hist, encode(history))
    write(WORK/"status.json", encode(out))
    if args.notify:
        context = {}
        def deliver(text):
            return send(dict(auth,cards=out.get("cards_ok",False),pages=context.get("pages")),text)
        status = alerts.dispatch(out, history, updated, [], len(nodes),
                                 lambda x:write(path, encode(x)), deliver, standby, notes=notes, pages=pages, context=context)
        if status not in ("ok","quiet","waiting"):
            raise RuntimeError("Telegram delivery needs review")
    else:
        state['cases'] = {k:dict(v, last={}) for k,v in updated['cases'].items()}
        write(path, encode(state))


def main():
    import fcntl
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    action = cli.add_mutually_exclusive_group()
    action.add_argument("--sample", metavar="ROLE")
    action.add_argument("--notify", action="store_true")
    action.add_argument("--check", action="store_true")
    args = cli.parse_args()
    require(os.geteuid() == 0 and WORK.resolve() == WORK and KEYS.resolve() == KEYS)
    for folder in (WORK, KEYS):
        require(folder.stat().st_uid == 0 and not folder.stat().st_mode & 0o077)
    with (WORK/".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.sample:
            cipher = packet(args.sample)
            row = analyze(args.sample, Path("/"), int(time.time()))
            write(WORK/(args.sample+".bin"), cipher.encrypt(b"watch1:"+encode(row)))
        else:
            run(args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit("Watch failed: "+type(exc).__name__)
