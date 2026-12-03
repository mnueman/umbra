Diagnostics from the v10 continuation (Dec 2 evening). Not scored, not
imported by the pipeline. Each takes the tree path as its first argument:

    python3 tools/diag/raw_e2e.py .        # end to end from raw ECS lines
    python3 tools/diag/roundtrip_run.py .  # field and rule parity, 3 worlds
    python3 tools/diag/source_scope.py .   # detection per source set
    python3 tools/diag/r8_seq.py .         # R8 (seq not corroborating), 5 worlds
    python3 tools/diag/r9_seq.py .         # R9 (seq category ancestry), 5 worlds
    python3 tools/diag/spray_diag.py .     # why spray never surfaces
    python3 tools/diag/seq_dep.py .        # cases that need seq to corroborate
    python3 tools/diag/rawfix_score.py .   # re-score with raw-representable exec counts
