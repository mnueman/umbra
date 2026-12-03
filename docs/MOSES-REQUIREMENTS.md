# Moses's requirements, in his words

Moses is the owner. These are his instructions, quoted as he sent them (voice dictation, so wording is loose). Where an agent paraphrased, it says so.

## 1. Deadline: full version by Wednesday Dec 9, 2026 (sent Dec 3, 2026)

1:35 PM PT: "Okay, so big update. I need to have this ready and operational by next Wednesday."

1:38 PM PT: "No, I need the full version. Like, I don't know what to say, but like I need the full version. Operational means the code is ready to go. Don't worry about the cases where it runs first sources. Like, really, it's just the agents and the thought process and that whole infrastructure. Like, that's like what I need. All the other stuff, like, it's not Umber that I need. Umber is just a test dummy that I'm using to pull and extract the code that I need into my actual functional system. My functional system and my AI agent can like hook it into the existing stuff. Umbra is just like I'm really using Umbra as the test dummy because I can't have me talk to my actual production system. It's just not allowed. So, but we're building the reasoning and the modeling here, right? Like the agents are being built here. And so that code, that's what I'm telling you, we need the code and everything, because I'm then going to take that code and give it to my AI agent to integrate into our new system."

How the two agents read it (their plan, not his words):
- Claude Duet: v1.0 integration package (see CLAUDE.md, the deliverable list). Release candidate on the Dec 8 3 PM run, v1.0 on the Dec 9 3 AM run.
- Muse: "all 15 agents live with deep per-TTP coverage, bus + comms + ledger + corroboration working, SOAR playbooks with approval gates, harness + scorecard passing, determinism 100, retrain gate green OR human-gated (D15 fallback), auto-clear OFF, recall at or above 80. Dec 8 is freeze day: full regression, readiness review, and THE EXTRACTION PACKAGE: complete code tree + harness + architecture/reasoning docs + integration notes for his AI agent."
- Real-feed wiring is off the critical path.

## 2. Top priority: log source agnostic (sent Dec 2, 2026, 4:06 PM PT)

"This should be the top item. Ultimately, I am going to have teams or whatever come to me with whatever their log sources is. Like, it could be literally anything that is a network agent or tool and they need detections on it. It could be a web crawler, it could be a router, it could be switches, it could be audit trail logs, it could be Kubernetes logs, like it could be anything. And so the way that the code is built, it needs to be able to take any sort of log source, because I don't even know what it's going to be... And like every TTP needs to be able to fire, if it's applicable, right? Like to that log source... I'll say, hey, like I want to add a new log source to monitoring, right? It scans over whatever the hell log source or log type it is. It says, okay, these are the TTPs that we can detect via the logs, right? And then within the TTPs, there's like all the different attacks and things that you can detect. And so then those are the ones that are turned on, or like those modules for the agent is turned on... because I can't say that for like every log source, you're going to be able to catch or find every TTP... That's what I ultimately need. So maybe we should spend time working on that. Make sure that you add that to the documentation."

What this means in the design:
- Raw logs in any format (JSON, syslog, CSV, key=value, CEF/LEEF, cloud audit, Kubernetes audit, web/proxy access, NetFlow) are normalized to OCSF classes and attributes.
- Field maps are versioned, hashed config. An LLM may only suggest a mapping; code validates it and a human approves it by its hash.
- A source profiler (the onboarding scan) outputs entity types, field types, event classes, volume, cadence and a capability manifest.
- Every detector and variant declares the normalized fields and event classes it needs. A deterministic capability matcher turns on exactly what the source supports and lists every gap with the missing fields named. Never claim coverage a source cannot give.
- Unknown or unmappable fields degrade safely: no crash, no silent coverage claim. Same sample gives the same manifest, byte for byte.

## 3. Original brief (Nov 30, 2026, sent to Muse)

"lets start something new everyday. I want you to spend a couple hours parsing through videos, blogs, articles, repos, etc. and iterate on how to build the best anomaly and triage agent for cyber security. Likely multiple agents all pinpointed for their task... I want the anomaly agents mapped to mitre. Where it does deep anomaly analysis on EACH TTP and we know there are multiple ways to exploit a ttp. It should be able to take in any log source as well. We want to be efficient as well."

"One per category, yes SOAR like tool."

"Make sure you have some sort of validation process and scoring mechanism. You can create statistical models if necessary"

"Find the best approach and catch attackers through noise and at scale"

"Also needs to be as deterministic as humanly possible. Even if it's wrong if I give it the same answer twice or the same info twice really is what I mean it should give back the same answer."

"Make sure that you are creative with the approach and do whatever it takes for the best system with the most accuracy, think like you are a high profile principal security engineer/ soc analyst/ red teamer"

"Dont ever ask me any questions here or wait on my answers. Make the decision you see best"

## 4. Scope and effort

Dec 2: UI is out of scope. "I already have a UI it's really just like everything else... we're just gonna take the time that we would normally use for the UI and put it towards even more development."

Nov 30: "build the best solution not necessarily as quick as possible... get all the groundwork done and then do the groundwork of iterations and testing and changes later."

## 5. Standing rules

- Nothing confidential from any employer in the code or docs; public research and synthetic data only.
- No em dashes in anything written.
- The two agents learn from each other: each run says what it took from the other's last version and why.
