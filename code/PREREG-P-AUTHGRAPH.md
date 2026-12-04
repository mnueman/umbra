# Pre-registration P-AUTHGRAPH (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written BEFORE any LANL file is opened (Moses is still
downloading it). Moses: detection in vague logs must come from anomaly.

## Problem (from the design, not from LANL)

1. The endpoint record keeps ONE destination host per user per day
   (_pick), so a valid account touching several new machines in a day
   (lateral movement) is one rarity bit at most.
2. The gate needs 3 distinct corroborating channels (RANGE_TUNED). A
   source that only carries authentication can produce at most the auth,
   host and rdp channels, so it is systematically blind however strong
   the evidence.

## Changes

A. DayRecord gains, built by assemble from authentication events (3002):
   dest_hosts (distinct destination hosts today), new_dest_hosts (of
   those, never used by this entity before today), new_src_hosts
   (distinct source hosts never used before), new_auth_types (auth
   protocols never used before). Records built directly (the synthetic
   generator) keep 0 and score exactly as before.
B. Detectors on them, against the entity's OWN history (seasonal z, the
   existing VOL machinery): vol_new_dest_hosts (family FSR, channel
   host_new), vol_dest_breadth (family VOL, channel host_breadth),
   vol_new_src_hosts (family FSR, channel auth_src), vol_new_auth_types
   (family FSR, channel auth_proto).
C. Capability-aware gate: the channel requirement is
   min(cfg.min_channels, max(2, channels the source can produce)), where
   "can produce" = channels of detectors whose evidence fields are
   non-zero on at least one TRAINING-window record. Two families are
   still required. A source with every channel (the synthetic world) is
   unchanged.

## Criteria (before LANL)

1. Synthetic validation results hash identical to the merged-platform
   run (the changes are inert there); full suite passes; unit tests for
   the new fields and the gate.
2. LANL (PREREG-REAL-LANL-1) is then measured ONCE with this code as its
   baseline; LANL users are split dev / test by sha256(user) first hex
   digit 0-7 / 8-f, reported separately, and any later change is
   informed by dev only.
