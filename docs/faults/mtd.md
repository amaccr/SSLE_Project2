# Fault 2: a stolen foothold and credentials (Moving Target Defense)

Working notes. Numbers are from real runs on site opo; the date is given with each table.

## Threat and relevance
In Project 1 the APT reused a stolen password, got a shell on an API through the vulnerable `/report`
endpoint, and from that shell read the API's secrets out of the process environment: `DB_PASSWORD` and
`SECRET_KEY`. Project 1 detected the chain and called a human, but did nothing to the foothold itself.

A real APT is valued by how long the foothold lives. Once the attacker holds these three things, the
breach outlives the intrusion:

- **the shell** — code execution on an API container, usable until that process dies;
- **`DB_PASSWORD`** — a direct line to `db-01`, no shell needed, from any host the firewall lets reach it;
- **`SECRET_KEY`** — the key that signs Flask session cookies. With it the attacker mints a valid session
  for any user (e.g. the operator `alice`) offline, without a password and without `/login`.

**Moving Target Defense:** instead of cleaning the compromised host, replace it. A rotator starts a fresh
API pair from a clean image, gives each generation a new DB role, DB password and `SECRET_KEY`, switches
nginx to the new pair, then stops the old one and drops the old DB role. Everything the attacker stole
expires, while the service keeps answering.

## Step 2 — manual rotation (opo, in progress)

### Golden image `ssle-api-base` (done 31 Dec)
`./scripts/build.sh api-image` builds it from a clean Ubuntu base (not by cloning a live api): packages
(gunicorn, flask, psycopg2, prometheus_client) + `app.py` + the systemd unit, and deliberately **no**
`/etc/ssle-api.env` and **no** `/var/ossec`. So a new generation must be given fresh secrets (or rotation
would just re-issue the stolen ones) and must enrol its own Wazuh agent (or every generation shares one
SIEM identity). Verified on a throwaway launch: code + unit present, secrets + agent absent, unit enabled
but not started until the rotator writes the env. 197 MiB. Rebuild after editing `app.py`.

### DB roles: a group role per generation (done 31 Dec)
`schema.sql` now has a `NOLOGIN` group role `api_app` that holds the API's privileges; every login role is
a member and inherits them, and `pg_hba` admits `+api_app`. So each generation is a fresh login role
created `IN ROLE api_app` (inherits the grants, matches `pg_hba` automatically) and is removed with a
single `DROP ROLE`, no re-granting. Generation 1's role `api` was made a member and its direct grants
revoked, so it now works exactly like every rotated generation. Applied live to `db-01.opo`; generation 1
kept serving throughout (verified: `api` still has SELECT/INSERT on readings, UPDATE on login_state, and
SELECT-but-not-INSERT on users, all via the group).

### Rotator — bring-up half (`scripts/rotate.sh up`, done 31 Dec)
Brings up the next generation in parallel, no traffic yet: creates a new `api_gN` role with a fresh
password, launches the next two API numbers (never reused) from the golden image, writes each a fresh
`SECRET_KEY` + the new DB credentials into its env, re-applies the firewall from `instances.conf`
(`build.sh acls opo`, which never touches nginx), and health-checks the pair — `/health` plus a real
operator `/login` that exercises the new DB role end to end. State in `config/rotation-opo.env` (role
names only, never the secrets). First run: generation 1 (`api`, api-01/02) → generation 2 (`api_g2`,
api-03/04 at .23/.24). Verified gen 2 healthy and serving nothing, gen 1 undisrupted, and gen 2's
`SECRET_KEY`/role differ from the stolen ones — so the attacker's foothold is already void on gen 2,
pending cutover. Gotcha fixed: the image enables the unit, so a new container fail-loops `ssle-api` at
boot (no env yet) and hits systemd's start limit; the rotator `reset-failed`s before starting.

### Rotator — cutover + teardown (`rotate.sh cutover` / `teardown`, done 31 Dec)
`cutover` makes `instances.conf` list only the staged generation as the live APIs (the old lines are
removed and a dated comment records them), then `build.sh rewire opo` regenerates the whole control plane
from it: nginx is **gracefully reloaded** (in-flight requests finish on the old workers while new ones go
to the staged pair, so ~no failures), Prometheus targets, firewall and Wazuh agents all follow. `teardown`
evicts the old role's DB sessions with `pg_terminate_backend` **and** drops the role (a drop alone does not
disconnect a live session), then stops the old containers — never deletes them — tagging each
`user.mtd_retired`.

Result (opo, 31 Dec): generation 1 (api-01/02, role `api`) → generation 2 (api-03/04, role `api_g2`).
All three footholds died while `/health` stayed up:

| Foothold | After rotation |
|---|---|
| 1 — shell on api-01 | containers STOPPED (kept as evidence) |
| 2 — stolen DB role + password | DEAD — db-01 rejects user `api` (role dropped; and firewall-cut at cutover, since gen-1 IPs left instances.conf) |
| 3 — cookie forged with gen-1 `SECRET_KEY` | `/readings` → 401 (gen 2 signs with a new key) |
| service `/health` | UP throughout, served by gen 2 |

Operators simply log in again (new `SECRET_KEY`) and get a working gen-2 session. Monitoring continuity
confirmed: fresh Wazuh agents active on api-03/04, Prometheus scrapes them, and BFT (fault 1) still works
through a gen-2 relay (operator read of boiler-1 = 80, all four replicas, accepted). Evidence:
`images/mtd/rotation_footholds_killed.txt`. **This completes the minimal MTD (manual rotation).**

Two honest points for the report:
- Foothold 2 dies in two independent ways (firewall path removed at cutover, role dropped at teardown):
  defence in depth, but it means the *role drop* alone isn't what the live test exercises — worth stating.
- A VM reboot leaves the retired (stopped) gen-1 containers around; they are evidence, not clutter, but
  the "never reuse numbers" audit trail lives in an `instances.conf` comment, which is weaker than a real
  status column (the Option B we deferred).

## Threat model (recap from the plan)
The attacker controls bob's password, a shell on an API with all its secrets, and the outside network.
They do **not** control the VM, Incus, the rotator, `db-01` or the build image. `/report` stays
vulnerable: re-entry is explicitly *not* prevented, only made worthless by expiry (see step 4).

## Step 1 — baseline: the foothold is durable without rotation (opo, DATE pending)
Goal: prove that, with no rotation, all three footholds keep working indefinitely. This is the control
case; step 2 shows rotation breaking the same three.

Setup needed for opo (the Project 1 script targeted avr):
- `apt_chain.py` must pivot to `db-01.opo.pt.ssle`, not avr (firewall + DNS), and hit `lb-02`
  (public `192.168.100.11`).
- A small helper forges a Flask session cookie from a stolen `SECRET_KEY`, to demonstrate the third
  foothold (the Project 1 chain captured `SECRET_KEY` but never used it).

Demonstrations:
1. Run the APT chain against opo. Confirm the reverse shell connects and stays up (foothold 1).
2. From the shell, read `DB_PASSWORD` and `SECRET_KEY` from `/proc/self/environ`, then connect to
   `db-01.opo` with the stolen password and read the `users` table (foothold 2).
3. Forge a `session` cookie for `alice` with the stolen `SECRET_KEY`; send it to a login-required
   endpoint through `lb-02` and get `200`, not `401` — an operator session with no password (foothold 3).
4. Wait / re-use the same three a few minutes later: all still work, because nothing rotates.

Results (31 Dec 2026, opo, no rotation):

| Foothold | How it was exercised | Result |
|---|---|---|
| 1 — shell | APT chain injects a reverse shell via `/report`; lands on `api-01` (10.10.3.21) as user `ssle` | works |
| 2 — `DB_PASSWORD` | over the shell, `psycopg2` connects to `db-01.opo` (10.10.3.41) as `api`, dumps `users` | works |
| 3 — `SECRET_KEY` cookie | `forge_cookie.py` mints an `alice` session offline; `/readings` via `lb-02` returns 200 (vs 401 with no cookie) | works |

Durability with no rotation: the stolen DB password is still accepted minutes later, and the forged
cookie keeps returning 200 (Flask sessions are non-permanent, so there is no max-age expiry; only a
`SECRET_KEY` change invalidates it). **Baseline foothold lifetime is unbounded** — this is the "before"
that step 2 is measured against. Evidence: `images/mtd/baseline_apt_transcript.txt`,
`images/mtd/baseline_foothold3_and_durability.txt`.

Tooling prepared for opo: `apt_chain.py` gained `--db-host` (pivot to `db-01.opo.pt.ssle`); new
`scripts/forge_cookie.py` reproduces Flask's cookie signing with the standard library only (verified
byte-for-byte against real Flask), so foothold 3 can be forged offline from a captured key.

Observed fragility (not part of the attack): on a VM reboot, nginx on `lb-02` fails to start because it
resolves its `upstream` names at load time and the API backends/DNS are not up yet (`host not found in
upstream`). A restart once DNS is ready fixes it. This is the same load-time name resolution that forces
an nginx reload during rotation.
