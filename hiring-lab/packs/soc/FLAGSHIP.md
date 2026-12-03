# Authentication Incident Timeline

Use project 001 to decide whether recent authentication failures merit a closer look after a successful sign in. The tool reads a synthetic export and returns the event IDs and timestamps needed to trace each correlation.

```bash
python lab.py run 001
python lab.py run 001 --edge
python lab.py verify 001
```

Run those commands from the `hiring-lab` directory. `python lab.py show 001` displays the sample input and exact expected output alongside the boundary case.

## Input and decision

The input contains positive integer `window_seconds` and `min_failures` values and a list of events. Each event contains a unique string `id`, a timestamp `time` with an explicit UTC offset, a stable string `account`, a canonical string `source`, and an `outcome` of `failure` or `success`.

For every success at time `t`, the tool considers failures at or after `t - window_seconds` and strictly before `t`. A failure qualifies if either the account or the source matches. A failure that matches both counts once. The result gives the first failure time, chronologically ordered event IDs, and the number of distinct accounts and sources across the linked failures. Timestamps are compared in UTC regardless of the input offset. Events with the same timestamp as the success lack enough ordering information for this rule.

## Synthetic findings

| Event | Time UTC | Account | Source | Observation |
| --- | --- | --- | --- | --- |
| A01 | 09:00 | lab.alfa | 192.0.2.21 | Failure with the same account and source |
| A02 | 09:02 | lab.alfa | 198.51.100.10 | Failure with the same account |
| A03 | 09:03 | lab.beta | 192.0.2.21 | Failure with the same source |
| A04 | 09:04 | lab.gamma | 203.0.113.8 | Failure with neither match |
| A05 | 09:05 | lab.alfa | 192.0.2.21 | Successful sign in |

A five minute window and a three failure threshold link A01, A02 and A03 to A05. They span two sources and two accounts. In the boundary fixture, the included failure exactly one minute earlier leaves the result below the two failure threshold. The failure one second earlier than the window and the failure at the same instant as the success are outside the evidence interval.

Authentication events support a timing and identity correlation. To assess compromise, the next analyst would compare the success with identity provider and device records, check whether MFA was satisfied, and review activity attributed to the resulting session. Shared addresses can group unrelated users, missing events can suppress a correlation, and inconsistent account or source identifiers split otherwise related records.

The implementation sorts per account and per source failure indexes and uses binary searches to select the relevant window. It retains the author supplied event identifiers for evidence review and leaves the input unchanged.
