# Four cases to walk through in an interview

These examples run from the `hiring-lab` directory. Each walkthrough gives an interviewer a reproducible decision and a change that challenges it.

## QA and preproduction · Release Evidence Gate

A candidate image is ready for staging. A green Jenkins build alone does not tell the reviewer which artifact JUnit tested, whether the cluster observed the desired generation, or how the canary behaved.

```sh
python3 lab.py run 26
python3 lab.py run 26 --edge
python3 release_replay.py examples/release
```

The first fixture passes with 124 executed tests out of 128, three updated replicas and four errors across 1,600 canary requests. The boundary case blocks promotion for three independent reasons. JUnit refers to another build, the rollout generation is stale and canary evidence is missing.

**Live experiment.** Make a temporary copy of `examples/release` and change `errors` in `canary.json` from 1 to 2. At 200 requests that moves the observed rate from 0.5% to 1%, above the 0.5% policy. Replay that copy. Expect `canary_error_rate_exceeded` and exit code 1.

**Question to answer.** Could a passing report still be attached to the wrong image? Explain what the digest checks establish, who provides those values, and why such exported data alone cannot attest its provenance. The adapter documents its expected parameter and JUnit properties in the example files.

[Project and source](projects/026-release-evidence-gate.md) · [Example evidence files](examples/release/) · [Jenkins test reporting](https://www.jenkins.io/doc/pipeline/tour/tests-and-artifacts/)

## SOC · Authentication Incident Timeline

The fixture contains a successful login and an unrelated account failure in the same five minute window. Events arrive out of chronological order.

```sh
python3 lab.py run 1
python3 lab.py run 1 --edge
```

The rule links failures by account or source, counts each event ID once and preserves source evidence. It returns A01, A02 and A03, involving two accounts and two sources. A04 falls inside the time window but shares neither account nor source. Compromise remains undetermined.

**Live experiment.** Export the example using `python3 lab.py sample 1 > auth.json`. Change `min_failures` from 3 to 4 and use `python3 lab.py run 1 --input auth.json`. The matching set disappears. Explain how shared gateways increase false positives and which independent evidence you would ask for.

[Project and source](projects/001-authentication-incident-timeline.md)

## Service reliability · SLO Budget Replay

A high error rate in one tiny bucket and a low rate in a busy bucket cannot be averaged directly to report user impact. The fixture contains both, plus events at the start and the end of the window.

```sh
python3 lab.py run 51
python3 lab.py run 51 --edge
```

Across 110,003 requests, 102 errors consume 102 of the 110 errors allowed by a 99.90% target. Eight errors remain. The boundary fixture has no traffic in the measured window, so measured availability and the target decision are both null.

**Live experiment.** Export the sample and raise the error count in the 00:20 bucket from 80 to 89 while keeping request counts fixed. The new total is 111 errors. Replay it to see the remaining budget become −1. The decision uses integer counts, so the percentage displayed to the nearest basis point cannot hide a breach.

[Project and source](projects/051-slo-budget-replay.md) · [Google SRE Workbook on error budgets](https://sre.google/workbook/error-budget-policy/)

## Game QA · Ending Route Finder

A narrative game exposes different choices depending on what the player has collected. Visiting a room twice can change which endings are reachable.

```sh
python3 lab.py run 78
```

The shortest sequence to `escape` is `take key` → `unlock`. The `stay` ending takes one choice and `secret` is unreachable in the supplied graph. Tracking the room and the player's flags together preserves the valid second visit to the hub.

**Live experiment.** Export the sample and change the flag required by `unlock` to `map`. Replay it. Both `escape` and `secret` should now be unreachable. Explain how state combinations affect memory use and which scene transitions a real game exporter would have to capture.

[Project and source](projects/078-ending-route-finder.md)
