import pathlib

p = pathlib.Path("umbra_core/infer.py")
t = p.read_text(encoding="utf-8")


def sub(old, new):
    global t
    assert t.count(old) == 1, old[:80]
    t = t.replace(old, new)


# F2: lexicon
sub('''             r"observer|agentname|devname|dvc|crawler|crawlerid|worker)$"),''',
    '''             r"observer|agentname|devname|dvc|crawler|crawlerid|worker|fetcher|spider|agentid)$"),''')

# F3: remote_ip in a client-side fetch log is the destination
sub('''    why.update(_positional(fields, assigned, used))
    # A 'time' split into date + clock columns (FortiGate kv, W3C logs).''',
    '''    why.update(_positional(fields, assigned, used))
    # v14 P-CRAWLFIX F3 (PREREG-v14-ADDENDUM-14): "remote" is relative to
    # the logger. A web SERVER log's remote_ip is the client; a CLIENT
    # fetch log (absolute URLs: crawler, proxy client, HTTP library) logs
    # the server it fetched as remote_ip, so there it is the destination.
    if ("src_ip" in assigned and "dst_ip" not in assigned and "url" in assigned
            and fields[assigned["url"]]["types"].get("url", 0) >= ROLE_MIN_SHARE
            and re.fullmatch(r"remote(ip|addr|address)|serverip|remoteipaddress",
                             _norm_key(assigned["src_ip"]))):
        assigned["dst_ip"] = assigned.pop("src_ip")
        why["dst_ip"] = ("key: remote address in a client-side fetch log (absolute URLs) is the "
                         "server fetched")
        why.pop("src_ip", None)
    # A 'time' split into date + clock columns (FortiGate kv, W3C logs).''')

# F1: whitespace-column logs mistaken for syslog
sub('''    lines = text.splitlines()
    sn = sniff(lines)
    recs = records(lines, sn)
    fields = infer_fields(recs)
    mapping = propose_mapping(fields, source_name, sn)
    return {"container": sn, "records": len(recs),''',
    '''    lines = text.splitlines()
    sn = sniff(lines)
    recs = records(lines, sn)
    fields = infer_fields(recs)
    mapping = propose_mapping(fields, source_name, sn)
    cols = _columns_reading(lines, sn, mapping)
    if cols is not None:
        sn, recs, fields, mapping = cols
        mapping = propose_mapping(fields, source_name, sn)
        mapping = _column_entity(fields, mapping, source_name, sn)
    return {"container": sn, "records": len(recs),''')

sub('''def scan(text: str, source_name: str) -> dict:''',
    '''def _columns_reading(lines: list, sn: dict, mapping: dict):
    """v14 P-CRAWLFIX F1 (PREREG-v14-ADDENDUM-14): a line that starts with
    a timestamp and continues with space separated columns also matches
    the syslog header (Heritrix crawl.log, Squid, many app logs). When the
    syslog reading maps no role beyond time and >= 90% of lines split on
    runs of spaces into the same number (>= 8) of columns, re-read the
    sample as whitespace columns. Returns (container, records, fields,
    mapping) or None."""
    if sn.get("container") != "syslog" or set(mapping["roles"]) - {"time"}:
        return None
    sample = [ln for ln in lines if ln.strip()][:500]
    widths = Counter(len(ln.split()) for ln in sample)
    width, n = widths.most_common(1)[0]
    if width < 8 or n < 0.9 * len(sample):
        return None
    sn2 = {"container": "ssv", "votes": dict(sn.get("votes", {})), "header": None, "delimiter": " ",
           "reread_from": "syslog"}
    recs = records(lines, sn2)
    return sn2, recs, infer_fields(recs), mapping


_ENTITY_ROLES = ("user", "host", "src_ip")
_NOT_ENTITY = re.compile(r"^(-?\\d{1,4}|[A-Z]+|[a-z]+/[\\w.+-]+|-)$")


def _column_entity(fields: dict, mapping: dict, source_name: str, sn: dict) -> dict:
    """F1, second half: in a column reading with no entity role, the first
    low-cardinality token column (<= 256 distinct values; not a status,
    method or MIME type) is the host role (a worker / thread / node id)."""
    if any(r in mapping["roles"] for r in _ENTITY_ROLES):
        return mapping
    used = set(mapping["roles"].values())
    for f in sorted(fields, key=lambda x: int(x[3:]) if re.fullmatch(r"col\\d+", x) else 10**6):
        info = fields[f]
        if f in used or info.get("constant") or not info["nonempty"] or info["distinct"] > 256:
            continue
        sample = info.get("sample") or info.get("examples") or []
        if any(info["types"].get(tp, 0) >= 0.5 for tp in ("http_status", "http_method", "int", "count",
                                                          "url", "path", "iso_ts", "ipv4")):
            continue
        if sample and all(_NOT_ENTITY.match(str(v)) for v in sample):
            continue
        roles = dict(mapping["roles"], host=f)
        body = {k: v for k, v in mapping.items() if k not in ("sha256", "status")}
        body["roles"] = dict(sorted(roles.items()))
        body["why"] = dict(sorted(dict(mapping["why"], host=(
            "column reading: first low-cardinality token column (worker / thread / node id)")).items()))
        body["unmapped_fields"] = [x for x in mapping["unmapped_fields"] if x != f]
        canon = json.dumps(body, sort_keys=True, separators=(",", ":"))
        body["sha256"] = hashlib.sha256(canon.encode()).hexdigest()
        body["status"] = "PROPOSED"
        return body
    return mapping


def scan(text: str, source_name: str) -> dict:''')
p.write_text(t, encoding="utf-8", newline="\n")
print("infer patched")
