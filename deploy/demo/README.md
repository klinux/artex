# Demo deployment (artex.fuseone.io)

```
browser -> Cloudflare (proxy + Access) -> host:2053 (nft: Cloudflare only)
        -> caddy (Cloudflare origin cert, requires Cf-Access-Jwt-Assertion)
        -> artex:8787 (private Docker network)
```

The demo host is shared with other services, so:
- only port 2053 is published;
- the recording proxy (:8788) and Postgres stay inside Docker networks;
- ARTEX's containers cannot reach the host or private ranges (`firewall/apply.sh`);
- CPU, memory and pids are capped (`compose.yml`).

Scans run by the agents leave from the host's public IP. Check that the VPS
provider's terms allow it.

## Deploying

Run the **deploy-demo** workflow, either from the Actions tab ("Run workflow") or by
pushing a `v*` tag. It does the following:
1. Builds the image and pushes `ghcr.io/klinux/artex:sha-<commit>` (private).
2. Connects over SSH with a key that can only run `/opt/artex/deploy.sh`.
3. `deploy.sh` reads a short-lived registry token from stdin and pulls the image
   with a throwaway Docker config. It pins the image digest in `.env`, runs
   `docker compose up -d` and waits for `/api/health`. If the health check fails,
   it rolls back to the previous digest.

## One-time host setup (as root)

```sh
mkdir -p /opt/artex/certs && cd /opt/artex
# copy compose.yml, Caddyfile, deploy.sh and firewall/ from this directory
install -m 600 /path/to/cloudflare-origin.pem  certs/origin.pem   # *.fuseone.io
install -m 600 /path/to/cloudflare-origin.key  certs/origin.key
chmod 700 deploy.sh firewall/apply.sh
umask 077; printf 'POSTGRES_PASSWORD=%s\n' "$(head -c 32 /dev/urandom | base64 | tr -dc A-Za-z0-9 | head -c 32)" > .env
./firewall/apply.sh
```

With task isolation in `audit` or `on`, task uids need the others' search bit
(`x`) on `data/`. The server adds it to `data/` when missing; keep it if you
create the directory yourself (`install -d -m 711 data`), since `umask 077`
above would create it `0700`.

Add the deploy key to `/root/.ssh/authorized_keys`:

```
command="/opt/artex/deploy.sh",restrict ssh-ed25519 AAAA... artex-gha-deploy
```

`restrict` turns off port, agent and X11 forwarding and the PTY. The forced
command means the key can do nothing but `deploy <tag>`.

## GitHub settings (environment `demo`)

| Name | Kind | Value |
|---|---|---|
| `DEMO_SSH_KEY` | secret | private half of the deploy key |
| `DEMO_SSH_KNOWN_HOSTS` | secret | `<origin-ip> ssh-ed25519 AAAA...` (pinned host key) |
| `DEMO_HOST` | secret | `<origin-ip>` (a secret, not a variable: variables are printed unmasked in the public workflow logs) |

Add required reviewers to the `demo` environment if a deploy should need approval.

## Cloudflare (dashboard)

1. DNS: `artex` A `<origin-ip>`, proxied (orange cloud).
2. SSL/TLS mode: Full (strict). The origin uses the Cloudflare origin certificate.
3. Zero Trust, Access, Applications: add a self-hosted app for `artex.fuseone.io`
   with an Allow policy for your e-mails.

Caddy rejects requests without the `Cf-Access-Jwt-Assertion` header. It checks that
the header is present, not its signature. Together with the Cloudflare-only firewall,
this stops requests that skip Access. A stronger setup is a Cloudflare Tunnel
(`cloudflared`): no inbound port at all.

## First login

On the first start ARTEX prints a setup token. Read it with:
`cd /opt/artex && docker compose logs artex | grep "Setup token"`.
Then open https://artex.fuseone.io/setup.

To reset the admin password: `docker compose exec -T postgres psql -U artex -d artex`
with the SQL in `reset-password.sh` at the repository root, or run that script from
a checkout with `-m docker` and the same compose project.
