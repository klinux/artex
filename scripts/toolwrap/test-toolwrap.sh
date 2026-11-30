#!/usr/bin/env bash
# Tests artex-toolwrap with fake tools that print their arguments.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/real" "$work/bin"
for t in nuclei httpx katana subfinder ffuf dalfox bbot; do
	printf '#!/bin/sh\nprintf "%%s|" "$@"\n' >"$work/real/$t"
	chmod +x "$work/real/$t"
	ln -s "$here/artex-toolwrap" "$work/bin/$t"
done
export ARTEX_TOOLWRAP_DIR="$work/real" ARTEX_TOOLWRAP_BBOT="$work/real/bbot"
P='http://pace:pace@127.0.0.1:8788'
fail=0
check() { # check WANT TOOL ARGS... (with the proxy variables set)
	want=$1
	tool=$2
	shift 2
	got=$(env -u HTTP_PROXY -u http_proxy -u https_proxy HTTPS_PROXY="$P" "$work/bin/$tool" "$@")
	if [ "$got" != "$want" ]; then
		echo "FAIL: $tool $*: got '$got', want '$want'" >&2
		fail=1
	fi
}
check "-proxy|$P|-duc|-u|http://t|" nuclei -u http://t
check "-u|http://t|-proxy|http://other:1|-duc|" nuclei -u http://t -proxy http://other:1 -duc
check "-duc|-p|http://other:1|" nuclei -p http://other:1
check "-proxy|$P|-u|t|-disable-update-check|" nuclei -u t -disable-update-check
check "-http-proxy|$P|-duc|-u|t|" httpx -u t
check "-duc|-u|t|-proxy=http://x:1|" httpx -u t -proxy=http://x:1
check "-proxy|$P|-duc|-u|t|" katana -u t
check "-proxy|$P|-duc|-d|example.com|" subfinder -d example.com
check "-x|$P|-u|http://t/FUZZ|-w|w|" ffuf -u http://t/FUZZ -w w
check "-u|http://t/FUZZ|-x|http://o:1|" ffuf -u http://t/FUZZ -x http://o:1
check "-c|web.http_proxy=$P|-t|example.com|-y|" bbot -t example.com -y
check "-t|e|-c|web.http_proxy=http://o:1|" bbot -t e -c web.http_proxy=http://o:1
check "url|http://t/?q=1|--proxy|$P|" dalfox url "http://t/?q=1"
check "http://t/?q=1|-S|--proxy|$P|" dalfox "http://t/?q=1" -S
check "payload|--enum-common|" dalfox payload --enum-common
check "server|" dalfox server
check "--version|" dalfox --version
check "url|t|--proxy|http://o:1|" dalfox url t --proxy http://o:1
check "url|--|t|" dalfox url -- t
# Arguments with blanks survive untouched.
check "-x|$P|-H|X-A: b c|" ffuf -H "X-A: b c"
check "-u|a b|-x|$P|" ffuf -u "a b" -x "$P"
# No proxy variable: arguments passed unchanged.
got=$(env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy "$work/bin/nuclei" -u t)
[ "$got" = "-u|t|" ] || { echo "FAIL: no proxy: got '$got'" >&2; fail=1; }
# The lower-case and HTTP_ variables count too.
got=$(env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy http_proxy="$P" "$work/bin/ffuf" -u t)
[ "$got" = "-x|$P|-u|t|" ] || { echo "FAIL: http_proxy: got '$got'" >&2; fail=1; }
# An unknown name is refused.
ln -s "$here/artex-toolwrap" "$work/bin/other"
if "$work/bin/other" >/dev/null 2>&1; then echo "FAIL: unknown name accepted" >&2; fail=1; fi
[ $fail -eq 0 ] && echo "artex-toolwrap: all checks passed"
exit $fail
