import pathlib

p = pathlib.Path("umbra_core/agnostic.py")
t = p.read_text(encoding="utf-8")


def sub(old, new):
    global t
    assert t.count(old) == 1, old[:80]
    t = t.replace(old, new)


# thresholds (frozen; hashed into _THRESH_SHA)
sub('''THRESH = {''', '''THRESH = {
    # v14 P-CRAWLFIX (PREREG-v14-ADDENDUM-14)
    "web_beacon_max_path_share": 0.2, "web_beacon_max_paths": 3, "internal_fanout_dests": 8,''')

# F4: WEB_BEACON needs low URL diversity
sub('''def _beacon(ev, ctx, cls, key, name):
    times = defaultdict(list)
    fleet = defaultdict(set)''', '''def _beacon(ev, ctx, cls, key, name):
    times = defaultdict(list)
    fleet = defaultdict(set)
    paths = defaultdict(set)''')
sub('''        fleet[dst].add(src)
        times[(src, dst, e["day"])].append(e["epoch"])''', '''        fleet[dst].add(src)
        times[(src, dst, e["day"])].append(e["epoch"])
        if cls == 4002:
            paths[(src, dst, e["day"])].add(e.get("url_path") or e.get("url") or "")''')
sub('''        if len(fleet[d]) > THRESH["beacon_max_fleet_srcs"]:
            continue
        ts = sorted(ts)''', '''        if len(fleet[d]) > THRESH["beacon_max_fleet_srcs"]:
            continue
        # v14 P-CRAWLFIX F4: an HTTP beacon re-fetches the same few
        # resources; a polite crawler (one worker per host, fixed crawl
        # delay) is just as periodic but fetches distinct pages.
        if cls == 4002:
            npaths = len(paths[(s, d, day)])
            if npaths > THRESH["web_beacon_max_paths"] and \\
                    npaths > THRESH["web_beacon_max_path_share"] * len(ts):
                continue
        ts = sorted(ts)''')

# F7: numeric host forms before the metadata match
sub('''META_HOSTS = re.compile(''', '''def canonical_host(h: str) -> str:
    """v14 P-CRAWLFIX F7: the dotted-quad form of a host written as a
    single decimal / hex / octal number, dotted parts in hex or octal, or
    an IPv4-mapped IPv6 literal (SSRF filter-bypass forms); other hosts
    are returned lower-cased."""
    h = (h or "").strip().lower().strip("[]")
    if h.startswith("::ffff:"):
        tail = h[7:]
        if "." in tail:
            return tail
        try:
            return str(ipaddress.ip_address(h).ipv4_mapped or h)
        except ValueError:
            return h
    parts = h.split(".")
    if not parts or len(parts) > 4 or not all(parts):
        return h
    try:
        nums = [int(x, 16) if x.startswith("0x") else int(x, 8) if len(x) > 1 and x.startswith("0")
                else int(x) for x in parts]
    except ValueError:
        return h
    widths = {1: [32], 2: [8, 24], 3: [8, 8, 16], 4: [8, 8, 8, 8]}[len(nums)]
    if any(n >= 2 ** w for n, w in zip(nums, widths)):
        return h
    val = 0
    for n, w in zip(nums, widths):
        val = (val << w) | n
    return str(ipaddress.IPv4Address(val))


META_HOSTS = re.compile(''')
sub('''            and (META_HOSTS.match(e.get("dst_host", "")) or META_HOSTS.match(e.get("dst_ip", "")))]''',
    '''            and (META_HOSTS.match(canonical_host(e.get("dst_host", "")))
                 or META_HOSTS.match(canonical_host(e.get("dst_ip", ""))))]''')

# F5 + F6: new detectors, after WEB_IMDS
sub('''@detector("WEB_EXFIL", {4002: ("http_method", "bytes_out", "dst_host")}, "T1567", "Exfiltration",''',
    '''def _url_host_port(url: str):
    m = re.match(r"(?i)^[a-z][a-z0-9+.-]*://(\\[[^\\]]+\\]|[^/:?#]+)(?::(\\d+))?", url or "")
    if not m:
        return "", None
    port = int(m.group(2)) if m.group(2) else (443 if url.lower().startswith("https") else 80)
    return m.group(1).lower().strip("[]"), port


@detector("WEB_INTERNAL_FANOUT", {4002: ("url",)}, "T1046", "Discovery",
          "DS0029 Network Traffic Content", "breadth", technique_only=True)
def web_internal_fanout(ev, ctx):
    """v14 P-CRAWLFIX F5: an HTTP client (crawler, webhook sender, URL
    previewer) fetching many internal host:port destinations it never used
    in the baseline days: server-side request forgery used to map the
    internal network."""
    def dest(e):
        h, port = _url_host_port(e.get("url", ""))
        ip = canonical_host(h)
        internal = h == "localhost" or _internal(ip) or _internal(e.get("dst_ip", "") or "")
        return (ip, port) if internal and h else None
    base, today = defaultdict(set), defaultdict(set)
    for e in ev:
        if e["class_uid"] != 4002:
            continue
        k = dest(e)
        if k is None:
            continue
        if e["day"] < ctx["first_scored_day"]:
            base[_ent(e)].add(k)
        else:
            today[(_ent(e), e["day"])].add(k)
    out = []
    for (ent, day), ds in sorted(today.items()):
        new = ds - base[ent]
        if len(new) >= THRESH["internal_fanout_dests"]:
            out.append(_f("WEB_INTERNAL_FANOUT", ent, day, len(new) / THRESH["internal_fanout_dests"],
                          {"new_internal_dests": len(new), "examples": sorted(f"{a}:{b}" for a, b in new)[:5]}))
    return out


CLUSTER_API = re.compile(
    r"(?i)^[a-z]+://(?:"
    r"[^/]*:(?:2375|2376)(?:/|$)"                                   # Docker Engine API
    r"|[^/]+/(?:v1\\.\\d+/)?(?:containers|images)/json\\b"           # Docker list endpoints
    r"|kubernetes\\.default(?:\\.svc)?(?:\\.cluster\\.local)?(?::\\d+)?/"  # in-cluster API server
    r"|[^/]*:(?:6443|10250)/(?:api|apis|pods|exec|run|runningpods)\\b"  # API server / kubelet
    r")")


@detector("WEB_CLUSTER_API", {4002: ("url",)}, "T1613", "Discovery", "DS0029 Network Traffic Content", "rule")
def web_cluster_api(ev, ctx):
    """v14 P-CRAWLFIX F6: HTTP fetches of container / cluster control APIs
    (Docker Engine API, the in-cluster Kubernetes API server, kubelet)."""
    return [_f("WEB_CLUSTER_API", _ent(e), e["day"], 1.0, {"url": e["url"][:120]})
            for e in ev if e["class_uid"] == 4002 and e["day"] >= ctx["first_scored_day"]
            and CLUSTER_API.match(e.get("url", "") or "")]


@detector("WEB_EXFIL", {4002: ("http_method", "bytes_out", "dst_host")}, "T1567", "Exfiltration",''')
p.write_text(t, encoding="utf-8", newline="\n")
print("agnostic patched")
