"""Optional five-minute Xray monitor. Explicit roster, encrypted files, no traffic actions."""
import argparse
import http.client
import ssl
import hashlib
import hmac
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
from internal_activity import address, read_log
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

def analyze(role,root,now):
    path=root/'var/log/remnanode/access.log'
    t=now-now%300
    meta=path.lstat()
    if meta.st_uid or not stat.S_ISREG(meta.st_mode) or meta.st_mode&0o022:raise ValueError()
    windows,stats=read_log(path,t-1,[])
    hit,digest=nets(root/'etc/storozh-shield/scanners.txt')
    found=[]
    total=0
    for uid,w in windows.items():
        total+=len(w.sources)
        matches=sum(hit(src) for src in w.sources)
        kinds=[e["label"] for e in w.evaluate(lambda msg,risk,*a:dict(label=msg,risk=risk)) if e["risk"]>=2]
        flags=int(matches>0)
        if 'Возможное вертикальное сканирование' in kinds:flags|=2
        if 'Возможное горизонтальное сканирование' in kinds:flags|=4
        if w.internal>=3:flags|=8
        if w.denied:flags|=16
        if w.blocked>=20 and w.blocked*2>=w.count:flags|=32
        if flags:
            found.append([uid,flags])
    found.sort(key=lambda item:(-bool(item[1]&1),-bool(item[1]&6),item[0]))
    partial=bool(stats['limited'] or len(found)>96 or stats.get('ignored') or stats.get('unordered'))
    idle=bool(t-meta.st_mtime>300 or meta.st_size==0)
    return dict(v=1,role=role,at=t,users=len(windows),requests=stats['accepted'],pairs=total,
                limited=partial,idle=idle,skipped=stats.get('ignored',0),digest=digest,
                flags=found[:96],overflow=max(0,len(found)-96),ino=meta.st_ino)


def verify(row,role,t,digest):
    require(row['role']==role and row['v']==1 and row['at']==t)
    require(len(digest)==64 and row['digest']==digest and type(row['flags']) is list and len(row['flags'])<=96)
    for k in ('users','pairs','requests','overflow','skipped'):
        require(type(row[k]) is int and 0<=row[k]<=1000000)
    require(len(row['flags'])<=row['users']<=row['pairs']<=row['requests'])
    require(all(type(row[k]) is bool for k in ('limited','idle')))
    for uid,bits in row['flags']:
        require(re.fullmatch('[0-9]{1,10}',uid) and type(bits) is int and 1<=bits<=63)
    require(len(set(x[0] for x in row['flags']))==len(row['flags']))
def confirm(candidates,lookup,exclude=()):
    ids=sorted({uid for role,uid,bits in candidates})
    selected=ids[:20]
    try:db=lookup(selected) if selected else {}
    except Exception:db={}
    results=[];unknown=0
    for role,uid,bits in candidates:
        info=db.get(uid) if isinstance(db,dict) else None
        if not isinstance(info,dict) or str(info.get('id'))!=uid:
            unknown+=1;continue
        name=info.get('username')
        tag=str(info.get('tag') or '').strip().upper()
        if tag in ('CORP','CORPORATE') or tag in exclude:continue
        if not isinstance(name,str) or not name.strip():
            unknown+=1;continue
        results.append((role,uid,bits))
    return results,unknown
def report(now,get,lookup,digest,bases,external,nodes,markers=None,exclude=()):
    t=now-now%300
    out=dict(at=now,slot=t,missing=[],idle=[],limited=[],no_window=[],pairs=0,users=0,requests=0,external=external,bases=bases)
    candidates=[]
    for role in nodes:
        try:
            row=get(role,now)
            verify(row,role,t,digest)
        except Exception:
            out['missing'].append(role);continue
        if row['idle']:out['idle'].append(role)
        elif not row['users']:out['no_window'].append(role)
        if row['limited'] or row['overflow'] or row['skipped']:out['limited'].append(role)
        for k in ('users','pairs','requests'):out[k]+=row[k]
        candidates.extend((role,uid,bits) for uid,bits in row['flags'])
    ok,out['unknown']=confirm(candidates,lookup,exclude)
    out['signals']={}
    for role,uid,bits in ok:
        if markers is not None:markers.append((role,uid,bits))
        # Count independent observations. Do not join accounts by IP.
        counts=out['signals'].setdefault(role,[0]*7)
        for j in range(6):counts[j]+=bool(bits & (1<<j))
        counts[6]+=bool(bits&1 and bits&6)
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
    for role, name in mapping.items():
        try:
            host = hosts[name]
            shield = host["last_m"]["shield"]
            scan = shield["scan"]
            require(shield["loaded"] is True and -15 <= now-host["last_ts"] <= 210)
            require(scan["mode"] == "count" and -15 <= now-scan["updated"] < 172800 and scan["nets"] > 0)
        except Exception:
            missing.append(role)
    return dict(total=len(mapping), gaps=sorted(missing))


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
        data=json.dumps(dict(chat_id=auth['chat'],text=body,disable_web_page_preview=True)).encode()
        link=http.client.HTTPSConnection('api.telegram.org',443,timeout=6,context=ssl.create_default_context())
        try:link.connect()
        except OSError:return 'not_sent',45
        link.request('POST','/bot'+auth['token']+'/sendMessage',data,{'Content-Type':'application/json'})
        reply=link.getresponse()
        return classify(reply.status,json.loads(reply.read(32769)),auth['chat'])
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
    markers = []
    out = report(now, sample, scanlists.panel_users, digest, sources(now),
                 exposure(mapping, now), nodes, markers, cfg.get("exclude_tags", []))
    hist = WORK/"history.json"
    old = json.loads(read(hist, 16777216, True)) if hist.exists() else {}
    history = {k:v for k,v in old.items() if now-86400 < int(k) <= now}
    history[str(out["slot"])] = out
    if args.check:
        print(alerts.digest(out, history, len(nodes), standby))
        return
    write(hist, encode(history))
    write(WORK/"status.json", encode(out))
    if args.notify:
        auth = credentials()
        salt = WORK/"salt"
        if not salt.exists():
            write(salt, os.urandom(32))
        key = read(salt, 32, True)
        require(len(key) == 32)
        tags = [(hmac.digest(key, encode([r,uid,alerts.category(bits)]), "sha256")[:12].hex(),
                 r, alerts.category(bits)) for r,uid,bits in markers]
        path = WORK/"delivery.json"
        state = json.loads(read(path, private=True)) if path.exists() else {}
        status = alerts.dispatch(out, history, state, tags, len(nodes),
                                 lambda x:write(path, encode(x)), lambda s:send(auth,s), standby)
        if status not in ("ok","quiet","waiting"):
            raise RuntimeError("Telegram delivery needs review")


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
