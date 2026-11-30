#!/bin/sh
# Checks that each recon tool of the image reaches a lab target only through
# the agent's proxy when called the way an agent calls it: through
# artex-toolwrap, with nothing but HTTP(S)_PROXY set (D8).
#
# Run it inside a network namespace that has only loopback, so a direct
# connection to the lab address fails at once and only the proxy path works:
#   unshare -rn sh check-tool-proxy.sh TOOLS_DIR SQLMAP_DIR   (rootless)
#   sudo unshare -n sh check-tool-proxy.sh TOOLS_DIR SQLMAP_DIR  (CI runner)
# TOOLS_DIR holds the real binaries (the image's /usr/local/lib/artex-tools),
# SQLMAP_DIR the sqlmap checkout (/opt/sqlmap). Needs python3 and ip.
set -u
tools=$(cd "$1" && pwd)
sqlmap=$(cd "$2" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
wrap=$here/../artex-toolwrap
work=$(mktemp -d)
trap 'kill "$pp" 2>/dev/null; rm -rf "$work"' EXIT
pp=
ip link set lo up

mkdir -p "$work/bin" "$work/home"
for t in nuclei httpx katana subfinder ffuf dalfox; do
	ln -s "$wrap" "$work/bin/$t"
done
cat >"$work/lab.yaml" <<'YAML'
id: artex-lab-probe
info:
  name: artex lab probe
  author: artex
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/nuclei-probe"
    matchers:
      - type: word
        words: ["LABOK"]
YAML
printf 'admin\nlogin\n' >"$work/words.txt"

port=18128
P=http://pace:pace@127.0.0.1:$port
T=http://192.0.2.10
export ARTEX_TOOLWRAP_DIR="$tools" HOME="$work/home"
fail=0

# probe NAME PATTERN MIN CMD...: runs CMD with the proxy variables and a fresh
# lab proxy; passes when at least MIN logged requests match PATTERN and none
# went to the ProjectDiscovery update service.
probe() {
	name=$1 pattern=$2 min=$3
	shift 3
	log=$work/proxy-$name.log
	python3 "$here/labproxy.py" "$port" >"$log" 2>&1 &
	pp=$!
	sleep 0.5
	env HTTP_PROXY="$P" HTTPS_PROXY="$P" http_proxy="$P" https_proxy="$P" \
		timeout 60 "$@" </dev/null >"$work/out-$name.txt" 2>&1
	rc=$?
	kill "$pp" 2>/dev/null
	wait "$pp" 2>/dev/null
	pp=
	hits=$(grep -c -- "$pattern" "$log")
	pdtm=$(grep -c 'pdtm' "$log")
	if [ "$hits" -ge "$min" ] && [ "$pdtm" -eq 0 ]; then
		echo "ok   $name: $hits request(s) through the proxy (exit $rc)"
	else
		echo "FAIL $name: $hits matching request(s), $pdtm update check(s) (exit $rc)"
		sed 's/^/     proxy: /' "$log"
		tail -5 "$work/out-$name.txt" | sed 's/^/     out: /'
		fail=1
	fi
}

probe nuclei "GET $T/nuclei-probe" 1 "$work/bin/nuclei" -u "$T" -t "$work/lab.yaml" -ni -silent -nc -timeout 3 -retries 0
probe httpx "GET $T/httpx" 1 "$work/bin/httpx" -u "$T/httpx" -silent -timeout 3 -retries 0
probe katana "GET $T/katana" 1 "$work/bin/katana" -u "$T/katana" -silent -d 1 -timeout 3 -retry 0
probe subfinder "CONNECT " 1 "$work/bin/subfinder" -d example.com -silent -timeout 5 -max-time 1
probe ffuf "GET $T/" 2 "$work/bin/ffuf" -u "$T/FUZZ" -w "$work/words.txt" -s -timeout 3
probe dalfox "GET $T/dalfox" 1 "$work/bin/dalfox" url "$T/dalfox?q=1" -S --timeout 3 --scan-timeout 10
# sqlmap is not wrapped: it honours the proxy variables (verified here).
probe sqlmap "GET $T/sqlmap" 1 python3 "$sqlmap/sqlmap.py" -u "$T/sqlmap?id=1" --batch --flush-session \
	--level 1 --risk 1 --technique B --timeout 3 --retries 0 --output-dir "$work/home/sqlmap"

exit $fail
