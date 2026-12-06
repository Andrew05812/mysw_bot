# 3.7.0 Topology (snapshot 2026-12-06 20:27 UTC)

Built from live `ip addr/route`, `/proc/net/dev`, `tailscale status --peers=true --json`
and Docker network inspection. Confirmed = observed in data; unconfirmed = inferred only.

## Diagram

```mermaid
graph TD
    subgraph LAN["Local network (Wi-Fi)"]
        GW["Router 10.192.24.1<br/>+ host routes 62.112.106.130, 62.112.113.170"]
    end

    subgraph GMKtec["GMKtec K12 (mysw) — Ubuntu 24.04"]
        WLP["wlp3s0<br/>10.192.25.20/21 (UP)"]
        ENO1["eno1 (DOWN)"]
        ENP4["enp4s0 (DOWN)"]
        TS0["tailscale0<br/>100.116.158.118/32"]
        D0["docker0 172.17.0.1/16 (linkdown)"]
        NET1["mynet<br/>172.20.0.1/16 (UP)"]
        NET2["railwaywizzard_my-network<br/>172.21.0.1/16 (UP)"]
        BOT["mybot container<br/>host network"]
    end

    subgraph Tailnet["Tailscale"]
        GWN["mysw-gw 100.116.216.113<br/>(Cloud.ru node)"]
        WIN["AdeLF (Windows)<br/>100.108.189.43"]
        FIN["funnel-ingress-node ×25<br/>(Cloudflare infra)"]
    end

    INET["Internet<br/>1.1.1.1 / 8.8.8.8 / gstatic"]

    GW -->|Wi-Fi, default route metric 50| WLP
    WLP --> INET
    TS0 --- GMKtec
    TS0 -.->|WireGuard| GWN
    TS0 -.-> WIN
    TS0 -.-> FIN
    BOT --> D0
    BOT --> NET1
    BOT --> NET2
```

## Nodes

| Node | Address | Status | Evidence |
|---|---|---|---|
| wlp3s0 (main uplink) | 10.192.25.20/21 | UP, default via 10.192.24.1 | `ip route` |
| eno1, enp4s0 | — | DOWN (cables unplugged) | `ip -br addr` |
| tailscale0 | 100.116.158.118/32 | UP | `ip -br addr`, `tailscale status` |
| docker0 | 172.17.0.1/16 | linkdown (no non-host containers) | `ip route` |
| mynet | 172.20.0.1/16 | UP | `docker network ls` |
| railwaywizzard_my-network | 172.21.0.1/16 | UP | `docker network ls` |
| mysw-gw (Cloud.ru) | 100.116.216.113 | online (tailscale peer) | `tailscale status --peers` |
| AdeLF (Windows) | 100.108.189.43 | online | `tailscale status --peers` |
| funnel-ingress-node ×25 | fd7a:… | online | Cloudflare Funnel infra, not user devices |

## Exit Node

`tailscale status` reports `ExitNodeStatus` = mysw-gw (nGCbKxkh5W11CNTRL, online).
However the host routing table contains **no default route via tailscale0**, so
current traffic does **not** traverse the Exit Node. Status shown as
"configured, not actively used" — per spec §8 the mere presence in config is
not proof of usage.

## Confirmed vs unconfirmed links

- **Confirmed:** GMKtec→router (default route), GMKtec↔tailscale peers (peer sessions online), container↔docker bridges (bridge interfaces UP with veth pairs).
- **Unconfirmed / not measured:** actual latency & loss GMKtec↔mysw-gw (peer online only); physical link state of eno1/enp4s0 beyond "DOWN"; path quality beyond router.

## Cloud.ru

Cloud.ru presence is represented by `mysw-gw` (remote gateway node in the tailnet)
plus dedicated host routes via the local router (62.112.106.130, 62.112.113.170 —
public service IPs pinned via router). No direct measurement channel from the bot
to Cloud.ru infrastructure besides tailscale peer status; this is listed as a
remaining task in the final report.