# Pre-registration PLATFORM-P4B (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written after the P4 test verdict, before any code below.

P4 criterion 3 (profile-less language recall) was NOT MEASURABLE: the
generator planted 0 zig incidents in the test seeds. This adds a
generator option `zig_authors` (default 0, so every earlier seed is
byte-identical): that many extra authors in repository "core" who write
zig only (no zig profile ships), each with one incident from
(secret_leak, backdoor, supply_chain, insider, trojan_source) in turn.
The pack is unchanged (commit 0ec0d41).

Fresh seeds 20261321, 20261322, 20261323 with zig_authors=5.
Criteria:
1. zig incident recall >= 0.80 (pre-registered expectation, stated before
   running: Trojan Source in a language with no profile has only the
   OBFUSCATION family, no dangerous-call evidence, so it is expected to be
   missed; the other four kinds carry agnostic families);
2. all-incident recall >= 0.90 and precision >= 0.80 on these seeds;
3. 0 cases from planted benign look-alikes.
Falsifier: any fails.
