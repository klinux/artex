#!/bin/sh
# Checks that bbot, called the way an agent calls it (through artex-toolwrap,
# as a non-root uid with a fresh HOME), starts a scan without fetching its
# start-up data: the cloudcheck provider list, the public suffix list and
# the Ansible collection come from the image's pinned seed (Dockerfile,
# /opt/bbot-seed).
#
# Run it in the final image with the network disabled and a task-like uid:
#   docker run --rm --network none --user 20001:20001 -v "$PWD":/src:ro \
#     --entrypoint sh <image> /src/scripts/toolwrap/lab/check-bbot-offline.sh
# Three runs: one with the proxy variables set to a lab proxy (a start-up
# fetch would show up in its log), one with no proxy (it would show up as a
# failed request in bbot's debug log), and one with XDG_CACHE_HOME set, as
# the agents run (server/execenv_unix.go).
set -u
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'kill "$pp" 2>/dev/null; rm -rf "$work"' EXIT
pp=
port=18129
fail=0
startup='raw\.githubusercontent\.com|publicsuffix\.org|galaxy\.ansible\.com|cloud_providers_v3|public_suffix_list'

run() { # run NAME PROXY [XDG]: a passive one-module scan in a fresh HOME
	name=$1 proxy=$2 xdg=${3:-}
	home=$work/home-$name
	mkdir -p "$home"
	cd "$home" || exit 1
	if [ -n "$xdg" ]; then
		set -- XDG_CACHE_HOME="$home/$xdg"
	else
		set -- -u XDG_CACHE_HOME
	fi
	env "$@" HOME="$home" HTTP_PROXY="$proxy" HTTPS_PROXY="$proxy" \
		http_proxy="$proxy" https_proxy="$proxy" \
		timeout 180 bbot -s example.com -m crt -y --no-deps -n offline -o out -d \
		</dev/null >"$work/bbot-$name.log" 2>&1
	rc=$?
	log=$work/bbot-$name.log
	started=$(grep -c 'modules started' "$log")
	ansible=$(grep -c 'Installing Ansible' "$log")
	fetches=$(grep -cE "$startup" "$log")
	echo "bbot ($name): exit $rc, scan started $started, ansible install $ansible, start-up URLs in the log $fetches"
	if [ "$started" -lt 1 ] || [ "$ansible" -ne 0 ] || [ "$fetches" -ne 0 ]; then
		grep -E "$startup|Installing Ansible" "$log" | head -5 | sed 's/^/     /'
		fail=1
	fi
}

echo "uid $(id -u), HOME fresh, network: $(ip -o link 2>/dev/null | grep -vc ' lo:') non-loopback link(s)"
[ "$(id -u)" -ne 0 ] || { echo "FAIL: run it as a non-root uid" >&2; fail=1; }

python3 "$here/labproxy.py" "$port" >"$work/proxy.log" 2>&1 &
pp=$!
sleep 0.5
run proxied "http://pace:pace@127.0.0.1:$port"
kill "$pp" 2>/dev/null
wait "$pp" 2>/dev/null
pp=
other=$(grep -v 'crt\.sh' "$work/proxy.log" | grep -c '^PROXY')
echo "lab proxy: $(grep -c '^PROXY' "$work/proxy.log") request(s), $other not to the scan's module (crt.sh)"
if [ "$other" -ne 0 ]; then
	grep -v 'crt\.sh' "$work/proxy.log" | sed 's/^/     /'
	fail=1
fi
run direct ""
run xdg "" .xdg-cache

[ $fail -eq 0 ] && echo "bbot starts offline: ok"
exit $fail
