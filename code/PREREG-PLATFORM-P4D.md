# Pre-registration PLATFORM-P4D (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written before the change below is measured.

P4C: every miss was Trojan Source (CVE-2021-42574): bidirectional control
characters hidden in source. Such characters in code are almost never
legitimate (GitHub and most editors warn on them), so that one signal is
actionable alone, like a committed secret.

Change (code pack 0.4.0): obf.bidi_control_chars moves out of the
OBFUSCATION count into its own family TROJAN_SOURCE (detector C_BIDI,
anchor weight 2.5), added to the anchor families. The evidence is counted
once. Nothing else changes. Homoglyph and zero-width identifiers stay in
OBFUSCATION (they have legitimate uses in non-Latin code).

Fresh seeds 20261341, 20261342, 20261343, zig_authors=5. Criteria:
1. pooled recall >= 0.90 and every seed >= 0.85; Trojan Source recall
   >= 0.90 including zig;
2. precision >= 0.80 and 0 benign look-alike cases;
3. no regression on seeds 20261311-13 and 20261331-33 (recall and
   precision reported, none lower than before).
Falsifier: any fails.
