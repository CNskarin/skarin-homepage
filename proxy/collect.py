#!/usr/bin/env python3
"""Collect free proxy nodes, drop dead ones (TCP check), classify, emit subscriptions."""
import base64, concurrent.futures, datetime, json, re, socket, subprocess, time, urllib.parse, urllib.request
from pathlib import Path
import yaml

OUT = Path(__file__).parent / "out"
CLASH_SOURCES = [
    "https://clashfree.cc/sub/clash.yaml",
    "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/clash_config.yaml",
    "https://jiedianshouce.com/free-nodes/latest.yaml",
]
LINK_SOURCES = [
    "https://clashfree.cc/sub/v2ray.txt",
    "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/nodes.txt",
    "https://raw.githubusercontent.com/lagzian/SS-Collector/main/configs/subscription-all.b64",
]
REGIONS = [
    ("香港", ["香港", "hong kong", "🇭🇰", " hk", "hk-", "hkg"]),
    ("台湾", ["台湾", "台灣", "taiwan", "🇹🇼", " tw", "tw-", "tpe"]),
    ("日本", ["日本", "japan", "🇯🇵", " jp", "jp-", "tokyo", "osaka", "nrt"]),
    ("韩国", ["韩国", "韓國", "korea", "🇰🇷", " kr", "kr-", "seoul", "icn"]),
    ("新加坡", ["新加坡", "singapore", "🇸🇬", " sg", "sg-", "sin"]),
    ("美国", ["美国", "美國", "united states", "🇺🇸", " us", "us-", "usa", "los angeles", "san jose", "seattle", "dallas", "new york"]),
    ("英国", ["英国", "英國", "united kingdom", "🇬🇧", " uk", "london"]),
    ("德国", ["德国", "德國", "germany", "🇩🇪", " de", "frankfurt"]),
    ("法国", ["法国", "法國", "france", "🇫🇷", " fr", "paris"]),
    ("荷兰", ["荷兰", "荷蘭", "netherlands", "🇳🇱", " nl", "amsterdam"]),
    ("加拿大", ["加拿大", "canada", "🇨🇦", " ca", "toronto", "vancouver"]),
    ("澳大利亚", ["澳大利亚", "澳洲", "australia", "🇦🇺", " au", "sydney"]),
    ("印度", ["印度", "india", "🇮🇳", " in", "mumbai"]),
    ("俄罗斯", ["俄罗斯", "俄羅斯", "russia", "🇷🇺", " ru", "moscow"]),
]

def region_of(name):
    n = " " + str(name).lower()
    for region, keys in REGIONS:
        if any(k in n for k in keys):
            return region
    return "其他"

def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode("utf-8", "ignore")

def b64decode_loose(s):
    s = s.strip()
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s).decode("utf-8", "ignore")


def mihomo_delay_test(proxies):
    """Real proxy test: run mihomo, ask each node to fetch gstatic 204. Returns {index: delay_ms}."""
    test_proxies = []
    for i, p in enumerate(proxies):
        q = dict(p); q["name"] = f"node-{i}"; test_proxies.append(q)
    cfg = {"mixed-port": 17890, "external-controller": "127.0.0.1:19090",
           "mode": "rule", "log-level": "error", "proxies": test_proxies,
           "proxy-groups": [{"name": "TEST", "type": "select", "proxies": [q["name"] for q in test_proxies]}],
           "rules": ["MATCH,TEST"]}
    cfg_path = Path(__file__).parent / "mihomo-test.yaml"
    cfg_path.write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
    proc = subprocess.Popen([str(Path(__file__).parent / "mihomo"), "-f", str(cfg_path)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    delays = {}
    try:
        for _ in range(30):
            try:
                urllib.request.urlopen("http://127.0.0.1:19090/version", timeout=2); break
            except Exception:
                time.sleep(0.5)
        def one(i):
            url = (f"http://127.0.0.1:19090/proxies/node-{i}/delay"
                   "?url=http://www.gstatic.com/generate_204&timeout=6000")
            try:
                with urllib.request.urlopen(url, timeout=10) as r:
                    return i, json.load(r).get("delay")
            except Exception:
                return i, None
        with concurrent.futures.ThreadPoolExecutor(max_workers=30) as ex:
            for i, delay in ex.map(one, range(len(proxies))):
                if delay:
                    delays[i] = delay
    finally:
        proc.terminate()
        try: proc.wait(timeout=5)
        except Exception: proc.kill()
    return delays

def cn_reachable(endpoints):
    """Check from mainland-China probes (Globalping) whether host:port accepts TCP.
    endpoints: list of (host, port). Returns {(host,port): best_tcp_ms or None}."""
    results = {}
    def create(ep):
        host, port = ep
        body = {"type": "http", "target": str(host), "locations": [{"country": "CN"}], "limit": 1,
                "measurementOptions": {"protocol": "HTTP", "port": int(port),
                                       "request": {"method": "GET", "path": "/"}}}
        req = urllib.request.Request("https://api.globalping.io/v1/measurements",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json", "User-Agent": "Mozilla/5.0"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return ep, json.load(r)["id"]
        except Exception as e:
            print("globalping create failed", ep, e)
            return ep, None
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        created = list(ex.map(create, endpoints))
    pending = {mid: ep for ep, mid in created if mid}
    for ep, mid in created:
        if not mid:
            results[ep] = None
    deadline = time.time() + 180
    while pending and time.time() < deadline:
        time.sleep(3)
        for mid in list(pending):
            try:
                with urllib.request.urlopen(f"https://api.globalping.io/v1/measurements/{mid}", timeout=30) as r:
                    d = json.load(r)
            except Exception:
                continue
            if d.get("status") != "finished":
                continue
            best = None
            for res in d.get("results", []):
                tcp = ((res.get("result") or {}).get("timings") or {}).get("tcp")
                if tcp is not None and (best is None or tcp < best):
                    best = tcp
            results[pending.pop(mid)] = best
    for ep in pending.values():
        results[ep] = None
    return results

def parse_link(link):
    """Return (host, port, name) or None."""
    try:
        scheme = link.split("://", 1)[0].lower()
        if scheme == "vmess":
            data = json.loads(b64decode_loose(link[8:].split("#")[0]))
            return data["add"], int(data["port"]), data.get("ps", "vmess")
        if scheme == "ssr":
            raw = b64decode_loose(link[6:])
            main, _, params = raw.partition("/?")
            parts = main.split(":")
            name = "ssr"
            qs = urllib.parse.parse_qs(params)
            if "remarks" in qs:
                name = b64decode_loose(qs["remarks"][0])
            return parts[0], int(parts[1]), name
        u = urllib.parse.urlparse(link)
        name = urllib.parse.unquote(u.fragment) if u.fragment else scheme
        return u.hostname, u.port, name
    except Exception:
        return None

def main():
    clash, seen = [], set()
    for url in CLASH_SOURCES:
        try:
            doc = yaml.safe_load(fetch(url)) or {}
            for p in doc.get("proxies") or []:
                if not isinstance(p, dict) or not p.get("server") or not p.get("port"):
                    continue
                key = (p.get("type"), str(p["server"]).lower(), int(p["port"]),
                       str(p.get("password") or p.get("uuid") or ""))
                if key in seen:
                    continue
                seen.add(key)
                clash.append(p)
        except Exception as e:
            print("clash source failed", url, e)

    links, seen_links = [], set()
    for url in LINK_SOURCES:
        try:
            text = fetch(url)
            if "://" not in text:
                text = b64decode_loose(text)
            for link in re.findall(r"(?:ssr|ss|vmess|vless|trojan|hysteria2|hy2)://[^\s\"']+", text):
                link = link.strip()
                if link not in seen_links:
                    seen_links.add(link)
                    links.append(link)
        except Exception as e:
            print("link source failed", url, e)

    alive_clash = [(p, 0) for p in clash]

    parsed_links = []
    for link in links:
        parsed = parse_link(link)
        if parsed:
            parsed_links.append((link, parsed[0], parsed[1], parsed[2]))

    # 2) GFW check: from mainland-China probes, drop endpoints unreachable from China
    endpoints, seen_ep = [], set()
    for p, _ in alive_clash:
        if p.get("type") in ("hysteria2", "tuic"):
            continue
        ep = (str(p["server"]), int(p["port"]))
        if ep not in seen_ep:
            seen_ep.add(ep); endpoints.append(ep)
    for link, host, port, name in parsed_links:
        ep = (str(host), int(port))
        if ep not in seen_ep and len(endpoints) < 200:
            seen_ep.add(ep); endpoints.append(ep)
    cache_path = Path(__file__).parent / "cn-cache.json"
    today = datetime.date.today().isoformat()
    cache = {}
    if cache_path.exists():
        try:
            raw = json.loads(cache_path.read_text())
            if raw.get("date") == today:
                cache = raw.get("results", {})
        except Exception:
            cache = {}
    cn = {}
    todo = []
    for ep in endpoints:
        key = f"{ep[0]}:{ep[1]}"
        if key in cache:
            cn[ep] = cache[key]
        else:
            todo.append(ep)
    if todo:
        fresh = cn_reachable(todo)
        cn.update(fresh)
        for ep, ms in fresh.items():
            if ms is not None:
                cache[f"{ep[0]}:{ep[1]}"] = ms
        cache_path.write_text(json.dumps({"date": today, "results": cache}), encoding="utf-8")
    print(f"cn reachable endpoints: {sum(1 for v in cn.values() if v is not None)}/{len(endpoints)}")

    alive_clash = sorted(
        [(p, cn[(str(p["server"]), int(p["port"]))]) for p, _ in alive_clash
         if cn.get((str(p["server"]), int(p["port"]))) is not None],
        key=lambda x: x[1])[:150]
    alive_links = sorted(
        [(link, cn[(str(host), int(port))], name) for link, host, port, name in parsed_links
         if cn.get((str(host), int(port))) is not None],
        key=lambda x: x[1])[:300]

    # Classify + rename clash proxies
    proxies, by_region, used_names = [], {}, set()
    for p, ms in alive_clash:
        region = region_of(p.get("name", ""))
        base = re.sub(r"\s+", " ", str(p.get("name", p.get("type", "node")))).strip()[:40]
        name = f"[{region}] {base} · {ms}ms"
        i = 2
        while name in used_names:
            name = f"[{region}] {base} · {ms}ms #{i}"; i += 1
        used_names.add(name)
        q = dict(p); q["name"] = name
        proxies.append(q)
        by_region.setdefault(region, []).append(name)

    groups = [
        {"name": "🚀 节点选择", "type": "select",
         "proxies": ["♻️ 自动选择"] + [f"🌐 {r}" for r in by_region] + ["DIRECT"]},
        {"name": "♻️ 自动选择", "type": "url-test", "url": "http://www.gstatic.com/generate_204",
         "interval": 300, "tolerance": 50, "proxies": [p["name"] for p in proxies]},
    ]
    for region, names in by_region.items():
        groups.append({"name": f"🌐 {region}", "type": "select", "proxies": names})

    now = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8))).strftime("%Y-%m-%d %H:%M")
    config = {
        "mixed-port": 7890, "allow-lan": False, "mode": "rule", "log-level": "info",
        "external-controller": "127.0.0.1:9090",
        "proxies": proxies, "proxy-groups": groups,
        "rules": ["GEOIP,LAN,DIRECT", "GEOIP,CN,DIRECT", "MATCH,🚀 节点选择"],
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "clash.yaml").write_text(
        f"# Skarin free proxy subscription (Clash)\n# Updated: {now} Asia/Shanghai\n"
        f"# Alive nodes: {len(proxies)} (reachable from mainland China, dead/blocked removed)\n"
        + yaml.safe_dump(config, allow_unicode=True, sort_keys=False), encoding="utf-8")

    link_text = "\n".join(l for l, _, _ in alive_links)
    (OUT / "sub.txt").write_text(base64.b64encode(link_text.encode()).decode(), encoding="utf-8")

    proto_count = {}
    for p in proxies:
        proto_count[p.get("type", "?")] = proto_count.get(p.get("type", "?"), 0) + 1
    stats = {"updated": now, "clash_total": len(clash), "clash_alive": len(proxies),
             "links_total": len(links), "links_alive": len(alive_links),
             "regions": {r: len(n) for r, n in by_region.items()}, "protocols": proto_count}
    (OUT / "stats.json").write_text(json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")
    (OUT / "README.md").write_text(
        f"# Free proxy subscription\n\nUpdated: {now} (Asia/Shanghai), refreshed every 3 days.\n\n"
        f"- `clash.yaml` — Clash / Mihomo / FlClash subscription, {len(proxies)} alive nodes, grouped by region.\n"
        f"- `sub.txt` — base64 subscription for SSR / Shadowrocket / v2ray clients, {len(alive_links)} alive nodes.\n\n"
        "Nodes are collected from public free sources, checked for reachability from mainland China; dead or blocked nodes are removed each refresh. "
        "Free nodes are run by strangers: do not use them for banking or other sensitive accounts.\n",
        encoding="utf-8")
    print(json.dumps(stats, ensure_ascii=False))

if __name__ == "__main__":
    main()
