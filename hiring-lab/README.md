# SIGNAL LABS — Cybersecurity Portfolio

**100 offline engineering labs for junior SOC, QA, platform operations and software tooling roles.** Each lab takes an input, computes a result and ships with an ordinary case, a boundary case and an implementation you can inspect. All examples use synthetic data.

[Catalogo dei 100 progetti](CATALOG.md) · [Four interview walkthroughs](WALKTHROUGHS.md)

## Start with the role you are hiring for

| Role | Open the case | Decision or evidence |
| --- | --- | --- |
| QA and preproduction | [Release Evidence Gate](projects/026-release-evidence-gate.md) | Can this exact build advance when tests, rollout and canary evidence come from different systems? |
| Security operations | [Authentication Incident Timeline](projects/001-authentication-incident-timeline.md) | Which failed logins actually connect to a later success within the time window? |
| Service reliability | [SLO Budget Replay](projects/051-slo-budget-replay.md) | How many errors remain in the budget after weighting by request volume? |
| Game QA and tools | [Ending Route Finder](projects/078-ending-route-finder.md) | Which endings can a playtester reach, and what is the shortest sequence of choices? |
| Technical operations | [Runbook Map](projects/076-runbook-map.md) | Which procedures can a teammate reach from the entry note, and which links need clarification? |

## Replay the evidence

Clone the repository from `main` and enter its project directory. The tools use Python 3.11 or newer, the standard library and local files.

```sh
git clone --depth 1 --branch main https://github.com/FlavioGiorgioGuarini/cybersecurity-homelab.git
cd cybersecurity-homelab/hiring-lab
python3 release_replay.py examples/release
python3 lab.py run 26 --edge
python3 lab.py run 1
python3 lab.py run 51
python3 lab.py list --pack studio
```

The release bundle contains a Jenkins build export, JUnit XML, an apps/v1 Deployment snapshot, a small log, a canary report and a synthetic source diff. Its gate blocks only on new or worsened failures. The separate `verify` command checks 200 scenarios across 100 projects, and 30 unit tests exercise the CLI, release replay and a rotating set of rules.

## Try your own inputs

```sh
python3 lab.py sample 76 > notes.json
python3 lab.py run 76 --input notes.json
python3 lab.py show 76
python3 lab.py verify
python3 -m unittest discover -s tests -v
```

Each project page shows the input, output, boundary case, source function and one limitation to discuss. `lab.py run` reports successful computation through its exit code even when a project's decision is negative. Use `release_replay.py` when a policy decision should block a CI job.

## Come leggerlo in italiano

Per un colloquio porta il caso più vicino al lavoro offerto, esegui il comando e cambia un solo dato per volta. Nei quattro percorsi guidati puoi distinguere l'implementazione, i test e la decisione: leggi la funzione sorgente, riesegui il caso ordinario e quello limite, poi spiega perché l'output cambia.

---

## Copyright

Copyright © 2026 Flavio Giorgio Guarini. All rights reserved. No copying, distribution, modification or commercial use without prior written authorization. See [LICENSE](../LICENSE).
