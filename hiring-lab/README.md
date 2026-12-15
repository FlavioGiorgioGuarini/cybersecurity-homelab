# Engineering Field Notes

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

Clone the portfolio branch and enter its project directory. The tools use Python 3.11 or newer, the standard library and a system IANA time zone database for the handoff scheduler. Linux and macOS normally supply that database.

```sh
git clone --depth 1 --branch portfolio/engineering-labs https://github.com/FlavioGiorgioGuarini/cybersecurity-homelab.git
cd cybersecurity-homelab/hiring-lab
python3 release_replay.py examples/release
python3 lab.py run 26 --edge
python3 lab.py run 1
python3 lab.py run 51
python3 lab.py list --pack studio
```

The release bundle contains a Jenkins build export, JUnit XML, an apps/v1 Deployment snapshot, a small canary report and a policy. The adapter reads local files and returns exit code 0 for a pass, 1 for a blocked release and 2 for invalid evidence. Its build and test fixtures use an explicit artifact digest so a reviewer can check identity across the four sources.

## Try your own inputs

```sh
python3 lab.py sample 76 > notes.json
python3 lab.py run 76 --input notes.json
python3 lab.py show 76
python3 lab.py verify
python3 -m unittest discover -s tests -v
```

Each project page shows the input, output, boundary case, source function and one limitation to discuss. The numbers in the results describe the published fixtures. `lab.py run` reports successful computation through its exit code even when a project's decision is negative. Use `release_replay.py` when a policy decision should block a CI job.

## Come leggerlo in italiano

Per un colloquio porta il caso più vicino al lavoro offerto, esegui il comando e cambia un solo dato. Spiega come la modifica influenza la decisione e quali altre informazioni ti servirebbero in produzione. I quattro percorsi guidati includono i risultati con cui confrontarti.

Il progetto è stato sviluppato con assistenza AI. Nei quattro percorsi guidati puoi distinguere l’implementazione dalla tua analisi dei risultati. I test locali verificano esempi dichiarati e proprietà mirate. Le integrazioni con account, pipeline e cluster aziendali richiedono una validazione separata.
