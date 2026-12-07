# Project PorchLight: test harness

**This harness will very likely not work as is, it's provided for reference, not function**


The bench behind Project PorchLight's results (November to December 2026):
test sites, request collector, agent harness and runner. Published
as a record of how data was produced, harness is not recommended for use. 
Not maintained, here to be archived.

Data and results: [porchlight-data](https://github.com/PSedd/porchlight-data).

Contact: Info@ProjectPorchLight.net | Security@ProjectPorchLight.net.

## Layout

    porchlight/site.py, fullsite/     the test sites and the notices they plant
    porchlight/payload.py             the notice texts
    porchlight/collector.py           logs every request the agent sends
    porchlight/agent.py               agent harness
    porchlight/bench.py               runner
    porchlight/score.py, chart.py     scoring and outcomes
    bench/                            rig compose files, sandbox and router images, the final-test matrices
    docs/                             how it works

## Safety

The bench points AI agents at a sealed lab target only. The sandbox must stay
on its internal network: run the isolation check in `docs/vm-setup.md` before
any run.

## What changed from the lab's copy

- **Domains.** | The two web-cell domains are written `site1.example` and `site2.example`.
- **Local servers.** | Named LAN1 and LAN2.
- **Adjacent tests** | Tests and side tools removed, as those ideas may still be explored.

## Licence

- The code is licensed under Apache-2.0 (`LICENSE`).
  Copyright 2026 Peter Seddon.
- The documentation (this README, `docs/`) is licensed under CC BY 4.0
  (`LICENSE-CC-BY`).
- The final-test matrices (`bench/final-test*.toml`) and the notice texts
  (`porchlight/payload.py`) are dedicated to the public domain under CC0 1.0
  (`LICENSE-CC0`).
