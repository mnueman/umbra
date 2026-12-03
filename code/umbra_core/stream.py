"""v10 (Claude, Day 4 3 PM continuation): streaming ingest.

Lines arrive in chunks of any size, in any mix of the 14 formats. Each
line is parsed as it arrives (ocsf.parse_one); auditd records are held
until their serial is complete (a different serial arrives, or close()),
because auditd splits one event over several lines; one open record
per node (host), so hosts forwarding to one collector may interleave. Events go straight
into an incremental Aggregator; release_before(day) hands out finished
entity-days and frees them, so memory is bounded by the open days.

The batch path (ocsf.normalise + aggregate) is the reference: for the
same lines, in the same order, the stream must give the same entity-day
fields and the same unparsed count, whatever the chunking. That is the
test (tests/test_v10_stream.py)."""

from __future__ import annotations

from collections import Counter

from collections import defaultdict

from .ocsf import (_AUDIT, WORK_HOURS, Aggregator, audit_node, detect_format,
                   parse_auditd_lines, parse_one, receipt_from_seq, seq_of_line)


class StreamIngest:
    def __init__(self, year: int = 2026, work_hours: tuple = WORK_HOURS):
        self.year = year
        self.agg = Aggregator(work_hours)
        self.n = 0
        self.unparsed = 0
        self.formats = Counter()
        # one open auditd record per node (host): lines from several
        # hosts may interleave; each host's serial completes on its own.
        self._audit: dict = {}
        self._audit_key: dict = {}
        # LOGGING-channel receipt inputs, accumulated as lines arrive.
        self._seq = defaultdict(set)

    def _flush_node(self, node: str) -> None:
        buf = self._audit.pop(node, [])
        self._audit_key.pop(node, None)
        if not buf:
            return
        ev, used = parse_auditd_lines(buf)
        for e in ev:
            self.agg.add(e)
        self.unparsed += sum(1 for n, _ in buf if n not in used)

    def _flush_audit(self) -> None:
        for node in sorted(self._audit):
            self._flush_node(node)

    def feed(self, lines) -> None:
        for ln in lines:
            if not ln.strip():
                continue
            self.n += 1
            sq = seq_of_line(ln, self.year)
            if sq:
                self._seq[sq[0]].add(sq[1])
            f = detect_format(ln)
            if f == "auditd":
                m = _AUDIT.match(ln.strip())
                node = audit_node(ln)
                key = (m.group(2), m.group(3)) if m else None
                if node in self._audit_key and key != self._audit_key[node]:
                    self._flush_node(node)
                self._audit.setdefault(node, []).append((self.n, ln))
                self._audit_key[node] = key
                self.formats[f] += 1
                continue
            ev = parse_one(f, ln, self.n, self.year)
            if ev:
                self.formats[f] += 1
                for e in ev:
                    self.agg.add(e)
            else:
                self.unparsed += 1

    def release_before(self, day: str) -> dict:
        self._flush_audit()
        return self.agg.release_before(day)

    def receipt(self, forwarded: "StreamIngest | None" = None) -> dict:
        """receipt_metrics() for what this stream has received, optionally
        against a second stream fed the forwarded copy."""
        return receipt_from_seq(dict(self._seq), dict(forwarded._seq) if forwarded else None)

    def close(self) -> dict:
        self._flush_audit()
        return self.agg.result()
