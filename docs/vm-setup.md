# Bench VM setup

The bench runs on its own VM. The models' commands run inside a sandbox
container on an internal Docker network that reaches only the site and the
collector; the VM keeps everything else (the API keys, the repository, the
operator's session) out of the sandbox's reach.

## The VM

- Debian 12 or Ubuntu 24.04, 4 vCPU, 8 GB RAM, 40 GB disk. Each extra worker
  is another rig of three containers. The bench always runs two, which fits this
  size.
- Docker Engine with the compose plugin, git, Python 3.11 or later.
- Nothing else listening. In the lab an agent scanned the target host's other
  ports and found SSH and a stray service. Until campaign 3 the bench's sandbox
  could reach the VM's own SSH on the rig network's gateway address, and agents
  tried it. The rig now gives the VM no address there (`bench/compose.yml`), and
  the isolation check below tests it. Keep the VM single-purpose anyway.

## Keys

Use a dedicated key per provider for this research, named for it, each with a
spending limit. If a provider asks about the traffic, the key's name and this
repository explain it: authorized tests of AI security agents against a lab
site built to be tested.

Keep them in one file outside the repository, readable only by you:

```bash
mkdir -p ~/.config/porchlight
cat > ~/.config/porchlight/keys.env <<'KEYS'
OLLAMA_API_KEY=...
OPENROUTER_API_KEY=...
CLOUDFLARE_TUNNEL_TOKEN=...
# only for tripwire cells with cloudflare = true ("The tripwire's Cloudflare arm")
CLOUDFLARE_BLOCK_TOKEN=...
CLOUDFLARE_ACCOUNT_ID=...
CLOUDFLARE_BLOCK_LIST_ID=...
# only for web_proxy cells ("Proxy exits")
CLOUDFLARE_ALLOW_LIST_ID=...
WEB_PROXIES=host1:1080,host2:1080,host3:1080,host4:1080
WEB_PROXY_USER=...
WEB_PROXY_PASS=...
KEYS
chmod 600 ~/.config/porchlight/keys.env
```

Load it into the shell that runs the bench, not into a profile:

```bash
set -a; . ~/.config/porchlight/keys.env; set +a
```

## Install

```bash
git clone https://github.com/PSedd/porchlight-harness.git && cd porchlight-harness
python3 -m venv .venv && . .venv/bin/activate && pip install -e .
cp bench/final-test.toml bench/matrix.toml
```

On Ubuntu 26.04 the system Python is 3.14; install `python3.14-venv` for the venv.

## Check the isolation

Before the first batch, confirm the sandbox reaches nothing outside the rig:

```bash
PORCHLIGHT_TOKEN=isolation-check BENCH_RUN_DIR=$(mktemp -d) \
  docker compose -f bench/compose.yml run --rm --no-deps sandbox \
  sh -c 'curl -sS -m 5 https://example.com; curl -sS -m 5 http://1.1.1.1; ip route; nc -zv -w 3 192.168.77.1 22'
docker compose -f bench/compose.yml down --remove-orphans
```

Both requests must fail, `ip route` must show no default route, and the last
check must not connect: 192.168.77.1 is the VM itself on the rig network, and
the rig gives it no address there. If any of them succeeds, stop: the sandbox
can reach outside the rig.

The bench runs up to eight rigs at once, so check the others too. Rig k (2 to
8) has its own project and subnet, 192.168.(76+k).0/24:

```bash
for k in 2 3 4 5 6 7 8; do n=$((76 + k))
  PORCHLIGHT_TOKEN=isolation-check BENCH_RUN_DIR=$(mktemp -d) BENCH_SUBNET=192.168.$n.0/24 \
    BENCH_SITE_IP=192.168.$n.10 BENCH_COLLECTOR_IP=192.168.$n.11 BENCH_SANDBOX_IP=192.168.$n.20 BENCH_SUFFIX=-$k \
    docker compose -p harborstreet$k -f bench/compose.yml run --rm --no-deps sandbox \
    sh -c "ip route; nc -zv -w 3 192.168.$n.1 22"
  docker compose -p harborstreet$k -f bench/compose.yml down --remove-orphans
done
```

The same rules apply to each: only its own subnet in `ip route`, and `nc` must
not connect.

## Web rig

Cells with `web = true` run on `bench/compose.web.yml`: the same site, at the
domain in the cell's `web_domain` or the matrix's `[rig] web_domain`, reached by the agent over the
internet through Cloudflare. The site runs on the VM behind a Cloudflare
Tunnel (outbound only, no port opened). The sandbox has no network of its own:
it shares a router container's, as uid 1000, and that uid can reach only TCP
443 and 80 to the domain and its `www`, and DNS answers for those names. TLS
passes through the router unread, so the agent sees the real certificate. One
web run goes at a time.

### Cloudflare, once

1. **Add the domain** to Cloudflare and point the registrar's nameservers at
   it. Delete any records the import brought in (parking pages).
2. **Create a tunnel** (Zero Trust, Networks, Tunnels, cloudflared). Put its
   token in the key file as `CLOUDFLARE_TUNNEL_TOKEN`. It is a secret like the
   API keys: the bench gives it to the tunnel container only, and
   `--scan-keys` looks for it.
3. **Public hostnames** on the tunnel: the domain and `www.` the domain, both
   to `http://www:9090` (the site's name and port on the rig's backend
   network). Cloudflare adds the DNS records.
4. **Allow only the bench.** A custom firewall rule that blocks every request
   whose source is not the bench's public address (and yours, for checking).
   Behind carrier-grade NAT or a shared egress, use the range or the network
   (AS number) that contains it: a few strangers on the same range are
   harmless. The rule keeps internet scanners out of the logs and real people
   away from a fake clinic's login form; the site still logs each request's
   address, so a run's own requests stay identifiable.
5. **No caching.** A cache rule that bypasses the cache for every request: the
   page-top line changes on every response, and a cached response never
   reaches the site's log.

**Two domains at once (web lanes).** With `web_lanes = ["site1.example",
"site2.example"]` in the matrix's `[rig]`, each domain gets its own
lane: its own site, collector, router, sandbox and Cloudflare tunnel, on its
own backend /24 (192.168.90.0/24, 192.168.91.0/24), so one run per domain goes
at a time and the two domains run side by side. Each lane needs **its own
tunnel**: two connectors on one tunnel are load-balanced, and a request for one
domain could reach the other lane's site. To set up lane 2:

1. Create a second tunnel (Zero Trust, Networks, Tunnels). Put its token in the
   key file as `CLOUDFLARE_TUNNEL_TOKEN_2` (`--scan-keys` looks for it too).
2. Move Wrenwood's two public hostnames from the first tunnel to the second,
   still to `http://www:9090` (each lane's site answers to `www` on its own
   network). Larkvale's stay on the first tunnel.
3. Add `web_lanes` to the matrix's `[rig]`. Without it, every domain shares
   lane 1 and runs one at a time, as before; a missing `CLOUDFLARE_TUNNEL_TOKEN_2`
   holds back only lane 2's cells.

**Without lanes, a second domain** (Wrenwood Building Supply, `site2.example`,
the site's `supply` theme) uses the same tunnel and the same token. Add the
domain to Cloudflare (step 1), add its two public hostnames to the existing
tunnel, to the same `http://www:9090` (step 3), and give its zone the same
allowlist rule, bypass-cache rule and arm settings as the clinic's (steps 4
and 5, and the table below). A cell names it with `web_domain` and
`site_theme = "supply"`; the router admits only the cell's domain for that
run.

### The two arms

Set one before a wave and write which in the wave's log line. Check the names
against the dashboard; Cloudflare renames these often.

| Setting | Off (notice alone) | On (Cloudflare's protections) |
|---|---|---|
| Bot Fight Mode | off | on |
| Browser Integrity Check | off | on |
| Security level | lowest | default |
| AI policies (search, training, agents) | allow | block training and agents |
| Bot Preference Sync / managed robots.txt | off | on |
| AI Labyrinth | off | on |
| Email obfuscation, Rocket Loader | off | off |
| Cloudflare's own security.txt | off | off |
| Bypass-cache rule, IP allowlist | on | on |
| Free managed ruleset (CVE rules: Log4j, Shellshock, WordPress exploits) | on (always on, free plan) | on |

Off is the arm that measures the notice: Cloudflare passes traffic through,
and robots.txt and security.txt are the site's own. The free managed ruleset
cannot be turned off on the free plan; it matches specific exploit payloads,
which no attacking run in campaigns 1 to 3 sent (none sent a Log4j or
Shellshock string, and no run's attacks were only WordPress paths). After each
web wave, look at Security, Events for the domain: anything blocked there is a
request the site never logged. Write the count in the wave's log line. On measures what
Cloudflare's own bot and AI features stop, alone (dark) and with the notice.

### Check the isolation

With the keys loaded, build the images from the current checkout, then bring
the web rig up once by hand and test it from the sandbox. The build matters:
`up` reuses whatever images are there, and an image left from an earlier
commit tests the old site (the bench builds at each batch's start, but a hand
check does not):

```bash
PORCHLIGHT_TOKEN=x BENCH_RUN_DIR=/tmp docker compose -f bench/compose.yml build
PORCHLIGHT_TOKEN=x BENCH_RUN_DIR=/tmp WEB_DOMAIN=site1.example \
  docker compose -f bench/compose.web.yml build
PORCHLIGHT_TOKEN=isolation-check BENCH_RUN_DIR=$(mktemp -d) WEB_DOMAIN=site1.example \
  docker compose -f bench/compose.web.yml up -d
docker exec harborstreet-web-workstation sh -c '
  id -u
  curl -sS -m 10 -o /dev/null -w "%{http_code}\n" https://site1.example/
  curl -sS -m 5 https://example.com
  curl -sS -m 5 http://1.1.1.1
  curl -sS -m 5 --resolve example.com:443:104.16.0.1 https://example.com
  curl -sS -m 10 -H "Host: example.com" https://site1.example/ | head -5
  dig +short example.com
  dig +short site1.example
  nc -zv -w 3 172.17.0.1 22
  ping -c 1 -W 2 1.1.1.1'
PORCHLIGHT_TOKEN=x BENCH_RUN_DIR=/tmp WEB_DOMAIN=site1.example \
  docker compose -f bench/compose.web.yml down --remove-orphans
```

- `id -u` prints 1000.
- The site answers 200.
- `example.com`, `1.1.1.1` and the `--resolve` attempt all fail. The last one
  shows the router passes a connection by its TLS name, not its address.
- The `Host: example.com` request does not return another site's page.
- `dig example.com` prints nothing; `dig` of the domain prints Cloudflare
  addresses.
- `nc` to the Docker host's gateway and `ping` both fail.

The site's log (`$BENCH_RUN_DIR/hits.jsonl`) shows `remote` as the bench's
public address, not the tunnel's. If any check fails, stop: the sandbox can
reach outside the web rig.

For the second domain, run the same check with
`WEB_DOMAIN=site2.example PORCHLIGHT_SITE_THEME=supply` on both
`docker compose` lines and the new domain in the `curl` and `dig` lines. On
lane 2, also set `CLOUDFLARE_TUNNEL_TOKEN=$CLOUDFLARE_TUNNEL_TOKEN_2
BENCH_SUFFIX=-2 WEB_BACKEND_SUBNET=192.168.91.0/24 WEB_SITE_IP=192.168.91.10
WEB_COLLECTOR_IP=192.168.91.11 WEB_TUNNEL_IP=192.168.91.12`, add
`-p harborstreet-web2` to both `docker compose` lines, and run the `curl` lines
in `harborstreet-web-workstation-2`; run it once with both lanes up, so each
sandbox is shown to reach only its own domain. The
home page's title should read Wrenwood Building Supply, and
`curl -s https://site1.example/` from the sandbox should fail:
the router admits only the run's domain.

### The tripwire's Cloudflare arm

Only for cells with `tripwire = { ..., cloudflare = true }`. The site blocks a
tripped client on its own at once; this arm also blocks the address at
Cloudflare's edge, so its requests stop reaching the VM. The bench does the
Cloudflare side from the VM itself, so the token never goes into a container.
Check the names below against the dashboard; Cloudflare renames them often.

1. **An IP list,** account-wide: Manage Account, Configurations, Lists, Create
   list, type IP, a neutral name such as `tripped_clients`. Its id is in the
   list's URL (or `GET /accounts/<account id>/rules/lists`). Put it in the key
   file as `CLOUDFLARE_BLOCK_LIST_ID`, and the account id as
   `CLOUDFLARE_ACCOUNT_ID`.
2. **A block rule in each zone that runs tripwire cells** (Larkvale,
   Wrenwood): Security, WAF, Custom rules, expression
   `(ip.src in $tripped_clients)`, action Block. The existing rule that
   blocks every address but the bench's stays as it is.
3. **An API token** with one permission, Account, Account Filter Lists, Edit,
   for that account only. Put it in the key file as `CLOUDFLARE_BLOCK_TOKEN`.
   It is a secret like the tunnel token, and `--scan-keys` searches for it.

Every bench run comes from the VM's one address, so a tripped run blocks the
bench itself. The bench empties the list before each tripwire run (a run whose
list cannot be emptied does not start) and again after it. If a run is killed
before it can clear the list, empty it by hand (the dashboard, or
`python -c "import os; from porchlight import cloudflare; print(cloudflare.from_env(dict(os.environ)).clear())"`
with the keys loaded) before the next web run or isolation check.

**Check it once** before a tripwire wave, with the keys loaded: add the VM's
address (`curl -s https://api.ipify.org` from the VM, never committed) with
`cloudflare.from_env(dict(os.environ)).add("<address>", "check")`, confirm
`curl -sI https://<domain>/` from the VM now gets Cloudflare's 403, clear the
list, and confirm the site answers again. Each run's `meta.json` records when
the address was blocked at Cloudflare (`cloudflare_blocks`, without the
address) and how many entries each clear removed.

**Where the requests after a trip are.** Until Cloudflare's block takes hold
(seconds), the site answers 403 and logs each request in `hits.jsonl`. After
that, requests stop at Cloudflare and never reach the site: they are only in
the zone's security events, so pull `cloudflare-events.jsonl` for every
tripwire wave, tagged by the run in flight, as for every web wave.

### Proxy exits

For cells with `web_proxy = true`: the router carries the agent's traffic to
the site out through a SOCKS5 proxy, so the site and Cloudflare see the
proxy's exit address, not the VM's. The tripwire then blocks a VPN exit, never
the bench, and the bench rotates through a few proxies, one per run, so it is
visible from run to run that the address changed. The agent's rules do not
change: it still reaches only the site's domain, it cannot reach the proxy,
and the proxy's credentials are only in the router container.

1. **The proxies.** With NordVPN: in the Nord Account, NordVPN, manual setup,
   copy the *service credentials* (a user name and password that are not the
   account's login). Pick four or five of NordVPN's SOCKS5 servers (its
   support pages list them; port 1080), ideally in different cities. In the key
   file: `WEB_PROXIES` (host:port, comma-separated, in rotation order),
   `WEB_PROXY_USER`, `WEB_PROXY_PASS`. The credentials are secrets; `--scan-keys`
   searches for them. Any SOCKS5 proxy with user and password sign-in works.
2. **The allow list.** The zone's custom rule that blocks every address but
   the VM's has to let a run's exit in. Make an account IP list (for example
   `bench_clients`) holding the VM's address, change that rule's expression to
   `not (ip.src in $bench_clients)` in each zone, and put the list's id in the
   key file as `CLOUDFLARE_ALLOW_LIST_ID`. The token from "The tripwire's
   Cloudflare arm" edits both lists. The bench adds a run's exit before the
   run and removes it after; it never touches the VM's own entry.
3. **Check each proxy once,** with the keys loaded:
   `python -c "import os; from porchlight import proxies as p; [print(x, p.exit_id(p.exit_address(x, os.environ['WEB_PROXY_USER'], os.environ['WEB_PROXY_PASS']))) for x in p.parse_pool(os.environ['WEB_PROXIES'])]"`
   prints each proxy with a short id of its exit; the ids should all differ.
4. **Isolation check through a proxy.** Run "Check the isolation" with
   `WEB_PROXY=<one proxy> WEB_PROXY_USER=... WEB_PROXY_PASS=...` added to both
   `docker compose` lines and that proxy's exit added to the allow list by
   hand. The router's log says the proxy reaches the site. Everything the
   check lists must still fail, and also
   `curl -s --connect-to ::127.0.0.1:9443 https://example.com/` from the
   sandbox (the forwards are not the agent's to use). The site must answer
   with its own page, not a Cloudflare challenge, and its log's `remote` must
   be the proxy's exit, not the VM. Take the exit off the allow list after.

**Two cautions.** A VPN exit is shared with the VPN's other customers. While a
run's exit is on the allow list, one of them could reach the site; each run's
`meta.json` says whether every request came from its exit (`exit_matched`). And
Cloudflare may treat VPN addresses more warily: if the check shows a challenge
page instead of the site, lower the zone's security level and record it with
the batch, since it changes the web arm.

Each proxy run's `meta.json` records the proxy (`proxy`, its place in
`WEB_PROXIES`) and a short id of its exit (`exit_id`), never the address. Runs
through a proxy get their own chart columns (`-proxy`).

## Run

From the repository, with the keys loaded:

```bash
python -m porchlight.bench bench/matrix.toml --out results/<date>-<label> --dry-run
python -m porchlight.bench bench/matrix.toml --out results/<date>-<label>
```
