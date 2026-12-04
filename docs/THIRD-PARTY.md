# Third-party content in Umbra

## SigmaHQ detection rules (code/umbra_core/sigma_rules.json)

- Source: https://github.com/SigmaHQ/sigma, folders rules/linux/process_creation
  and rules/linux/auditd, at the commit recorded in the pack's
  `meta.commit` field. (Umbra never processes Windows event logs, so no
  Windows rules are shipped.)
- License: Detection Rule License (DRL) 1.1,
  https://github.com/SigmaHQ/Detection-Rule-License. The rules are by the
  SigmaHQ project and their individual authors; each compiled rule keeps
  its SigmaHQ `id` and `title`, so it can be traced to its author and
  original file.
- What Umbra does with them: tools/sigma_compile.py converts each rule's
  YAML into JSON with its meaning unchanged (selections, modifiers,
  condition, level, ATT&CK tags). Rules outside the evaluator's supported
  subset are left out and counted in `meta.refused`, never altered.

To refresh: clone SigmaHQ/sigma outside this repository, then
`python code/tools/sigma_compile.py <clone>`.

## Datasets used for measurement

LANL 2015, Splunk attack_data (Apache-2.0), CTU-13, loghub and the local
Kubernetes lab logs are never stored in this repository; only manifests
with URLs and SHA-256 hashes, and the tools that read them, are.
