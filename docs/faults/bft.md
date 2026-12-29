# Fault 1: a lying replica (Byzantine fault tolerance)

Working notes. Numbers are from real runs on site opo; the date is given with each table.

## Threat and relevance
A compromised server doesn't have to crash, it can **lie**. Here the critical value is a sensor's alarm limit:
if one server says 999 instead of 80, the alarm never sounds. Paxos (Guide 11) needs 2f+1 nodes but assumes
they never lie. Tolerating f liars needs **3f+1**: 4 replicas for f=1.

## Mechanism (`apps/bft/core.py`)
Pre-prepare (leader gives the request a position), prepare (everyone says what they saw), commit (everyone says
they are ready), execute in order. All messages are signed with Ed25519.
- Quorum 2f+1=3 of 4: any two quorums share at least 2 replicas, so at least one honest one. Two different
  requests can't both win the same position.
- The client accepts f+1=2 matching signed replies: at most one liar, so one of the two is honest.
- The operator signs the request and the client checks the replies, so the API is only a courier.
- Why order matters: `set 85 --expected 80` fails if someone changed the limit first.
- Reads go through agreement too. Reading directly from 2 replicas could return an old value.

## Attack
Assumed breach: `scripts/bft_fault.sh lie 3` makes replica 3 vote for a forged request and answer 999.

## Results (29 Dec 2026)
| Case | Client accepts | Correct? |
|---|---|---|
| without BFT: believe replica 3 alone | 999 | **no** |
| 4 honest | 80 | yes |
| 1 liar (follower) | 80 | yes |
| 1 silent (follower) | 80 | yes |
| 2 liars together (beyond f) | **999** | **no** |
| 2 silent (beyond f) | nothing, no agreement | stops, not wrong |
| lying leader | nothing, no agreement | stops, not wrong (view change is still missing) |

Timed run with steady traffic (about 9 requests/s, transcript in `images/bft/liar_transcript.txt`):

| Phase | Operations | Without agreement | Median | p95 |
|---|---|---|---|---|
| before (23:12) | 300 | 0 | 17.6 ms | 24.3 ms |
| during, replica 3 lies (23:13) | 450 | 0 | 18.9 ms | 25.8 ms |
| after (23:14) | 300 | 0 | 17.2 ms | 23.6 ms |

`images/bft/prometheus_liar_timeline.png`: conflicting votes appear only for peer 3 and only during the attack,
while all four replicas keep executing at the same pace. Messages: 24 per operation, equal to 2n(n-1).

**The liar is also identified**: its signed votes conflict with the agreed request, so honest replicas log
`conflicting_vote` with its id (metric `ssle_bft_conflicting_votes_total`). Link to Project 1: tolerate first,
then locate the source.

## Problems found
- After more than f failures the system stayed stuck even with everyone honest again: votes are not re-sent.
  For now `bft_fault.sh reset` restarts all replicas. View change should solve it.
- The first simulated liar waited before answering, which hid it from the comparison. Fixed.

## Limitations
- A bad leader stops the system (until view change exists).
- All replicas run the same code: one bug can take all four. They also share one VM.
- A stolen operator key gives valid but malicious operations. BFT agrees on order, not on intention.
- The VM generated all private keys; in production each replica would create its own.
