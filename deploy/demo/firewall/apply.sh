#!/usr/bin/env bash
# ARTEX demo firewall, in its own nftables table (inet artex_demo), so Docker's
# rules and every other table on the host stay untouched.
#
# 1. Port 2053 (Caddy) accepts only Cloudflare's ranges.
# 2. ARTEX's containers (bridge br-artex) cannot open connections to the host
#    itself, nor to private, CGNAT or link-local ranges (other Docker networks,
#    the LAN, cloud metadata). Traffic inside br-artex (caddy <-> artex) and
#    replies are unaffected. Internet egress, which the agents need, stays open.
#
# Also writes generated/cloudflare-ips.caddy for the Caddyfile.
set -euo pipefail

cd "$(dirname "$0")/.."
port="${CADDY_PORT:-2053}"
bridge="${ARTEX_BRIDGE:-br-artex}"
iface="${WAN_IFACE:-$(ip -o route get 1.1.1.1 | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}')}"
out=generated
mkdir -p "$out"

fetch() {
	local list
	list=$(curl -fsS --max-time 20 "https://www.cloudflare.com/$1") || return 1
	grep -Eq '^[0-9a-f:.]+/[0-9]+$' <<<"$list" || return 1
	tr '\n' ' ' <<<"$list"
}

v4=$(fetch ips-v4) || { echo "could not fetch Cloudflare IPv4 ranges" >&2; exit 1; }
v6=$(fetch ips-v6) || { echo "could not fetch Cloudflare IPv6 ranges" >&2; exit 1; }

cat >"$out/artex.nft" <<EOF
table inet artex_demo
delete table inet artex_demo
table inet artex_demo {
	set cloudflare_v4 {
		type ipv4_addr
		flags interval
		elements = { $(sed 's/ $//; s/ /, /g' <<<"$v4") }
	}
	set cloudflare_v6 {
		type ipv6_addr
		flags interval
		elements = { $(sed 's/ $//; s/ /, /g' <<<"$v6") }
	}
	set blocked_v4 {
		type ipv4_addr
		flags interval
		elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
			172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4 }
	}
	chain prerouting {
		type filter hook prerouting priority -150; policy accept;
		iifname "$iface" tcp dport $port ip saddr @cloudflare_v4 accept
		iifname "$iface" tcp dport $port ip6 saddr @cloudflare_v6 accept
		iifname "$iface" tcp dport $port drop
	}
	chain input {
		type filter hook input priority -10; policy accept;
		iifname "$bridge" ct state established,related accept
		iifname "$bridge" counter drop
	}
	chain forward {
		type filter hook forward priority -10; policy accept;
		iifname "$bridge" oifname "$bridge" accept
		iifname "$bridge" ct state established,related accept
		iifname "$bridge" ip daddr @blocked_v4 counter drop
		iifname "$bridge" meta nfproto ipv6 counter drop
	}
}
EOF
echo "trusted_proxies static $v4$v6" >"$out/cloudflare-ips.caddy"

nft -c -f "$out/artex.nft"
nft -f "$out/artex.nft"

unit=/etc/systemd/system/artex-demo-firewall.service
sed "s#@NFT_FILE@#$PWD/$out/artex.nft#" firewall/artex-demo-firewall.service >"$unit"
systemctl daemon-reload
systemctl enable artex-demo-firewall.service >/dev/null
echo "port $port on $iface: Cloudflare only; $bridge: no host or private-range access"
