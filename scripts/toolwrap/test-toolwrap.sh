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
# dalfox: --proxy only in scan mode, after the other arguments, before "--".
check "url|http://t/?q=1|--proxy|$P|" dalfox url "http://t/?q=1"
check "scan|http://t/|--proxy|$P|" dalfox scan http://t/
check "file|urls.txt|--proxy|$P|" dalfox file urls.txt
check "pipe|--proxy|$P|" dalfox pipe
check "sxss|http://t/|--proxy|$P|" dalfox sxss http://t/
check "http://t/?q=1|" dalfox "http://t/?q=1"
check "url|t|--proxy|http://o:1|" dalfox url t --proxy http://o:1
check "url|--proxy|$P|--|t|" dalfox url -- t
check "-S|scan|-b|x|--proxy|$P|--|http://t/|" dalfox -S scan -b x -- http://t/
# Global options before the subcommand, with --config's value skipped.
check "--config|/tmp/empty.yaml|server|--host|127.0.0.1|--port|19090|" dalfox --config /tmp/empty.yaml server --host 127.0.0.1 --port 19090
check "--config|/tmp/c.toml|url|http://t/|--proxy|$P|" dalfox --config /tmp/c.toml url http://t/
check "--config=/tmp/c.toml|--debug|scan|t|--proxy|$P|" dalfox --config=/tmp/c.toml --debug scan t
check "--no-color|-S|url|t|--proxy|$P|" dalfox --no-color -S url t
# Other subcommands, bare options and unknown words are left alone.
check "payload|--json|" dalfox payload --json
check "server|" dalfox server
check "mcp|" dalfox mcp
check "completion|bash|" dalfox completion bash
check "version|" dalfox version
check "help|scan|" dalfox help scan
check "--version|" dalfox --version
check "-h|" dalfox -h
check "example.com|" dalfox example.com
check "|" dalfox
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
# bbot: the pinned start-up data is copied into a fresh HOME.
seed=$work/seed
mkdir -p "$seed/cache/cloudcheck" "$seed/cache/python-tldextract/v" "$seed/home/.bbot/cache/depsinstaller"
echo pinned >"$seed/cache/cloudcheck/cloud_providers_v3.json"
echo psl >"$seed/cache/python-tldextract/v/data"
printf '{"ansible:community.general": true}\n' >"$seed/home/.bbot/cache/depsinstaller/setup_status.json"
export ARTEX_TOOLWRAP_BBOT_SEED=$seed ARTEX_TOOLWRAP_BBOT_PYTHON=python3
h=$work/taskhome
mkdir -p "$h"
bbot_run() { env -u XDG_CACHE_HOME -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy HOME="$h" "$work/bin/bbot" "$@"; }
got=$(bbot_run -t e)
[ "$got" = "-t|e|" ] || { echo "FAIL: bbot args with seeding: got '$got'" >&2; fail=1; }
cc=$h/.cache/cloudcheck/cloud_providers_v3.json
st=$h/.bbot/cache/depsinstaller/setup_status.json
[ "$(cat "$cc" 2>/dev/null)" = pinned ] || { echo "FAIL: cloudcheck data not seeded" >&2; fail=1; }
[ "$(cat "$h/.cache/python-tldextract/v/data" 2>/dev/null)" = psl ] || { echo "FAIL: tldextract cache not seeded" >&2; fail=1; }
grep -q '"ansible:community.general": true' "$st" || { echo "FAIL: setup status not seeded" >&2; fail=1; }
# cloudcheck refreshes a file older than 24 h: every run copies it afresh.
echo stale >"$cc"
touch -d '3 days ago' "$cc"
bbot_run >/dev/null
[ "$(cat "$cc")" = pinned ] && [ -z "$(find "$cc" -mmin +60)" ] || { echo "FAIL: cloudcheck data not renewed" >&2; fail=1; }
# An existing tldextract cache is kept; an existing status gains the flag.
echo own >"$h/.cache/python-tldextract/v/data"
printf '{"other": true}' >"$st"
bbot_run >/dev/null
[ "$(cat "$h/.cache/python-tldextract/v/data")" = own ] || { echo "FAIL: tldextract cache overwritten" >&2; fail=1; }
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d=={"other":True,"ansible:community.general":True}, d' "$st" ||
	{ echo "FAIL: setup status not merged" >&2; fail=1; }
# XDG_CACHE_HOME, when set, is where tldextract's cache goes; cloudcheck
# always reads $HOME/.cache.
x=$work/xdg
h3=$work/xdghome
mkdir -p "$h3"
env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy HOME="$h3" XDG_CACHE_HOME="$x" "$work/bin/bbot" >/dev/null
[ -d "$x/python-tldextract" ] && [ ! -e "$x/cloudcheck" ] && [ -f "$h3/.cache/cloudcheck/cloud_providers_v3.json" ] ||
	{ echo "FAIL: cache locations with XDG_CACHE_HOME" >&2; fail=1; }
# A HOME that cannot be written: bbot still runs, unchanged.
got=$(env -u XDG_CACHE_HOME -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy HOME=/nonexistent/home "$work/bin/bbot" -t e 2>&1)
[ "$got" = "-t|e|" ] || { echo "FAIL: unwritable HOME: got '$got'" >&2; fail=1; }
# Other tools never seed.
h2=$work/other
mkdir -p "$h2"
HOME=$h2 "$work/bin/nuclei" -version >/dev/null
[ -z "$(ls -A "$h2")" ] || { echo "FAIL: nuclei seeded bbot data" >&2; fail=1; }

[ $fail -eq 0 ] && echo "artex-toolwrap: all checks passed"
exit $fail
