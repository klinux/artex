#!/usr/bin/env bash
# Forced command for the GitHub Actions deploy key (see README.md):
#
#   command="/opt/artex/deploy.sh",restrict ssh-ed25519 AAAA... artex-gha-deploy
#
# The key can only run this script. SSH_ORIGINAL_COMMAND must be
# "deploy <tag>"; the first line of stdin is a short-lived registry token
# (the workflow's GITHUB_TOKEN), used with a throwaway Docker config and never
# written to disk.
set -euo pipefail
umask 077
cd "$(dirname "$0")"

log() { printf '%s [deploy] %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a deploy.log >&2; }
die() { log "error: $*"; exit 1; }

read -r verb tag extra <<<"${SSH_ORIGINAL_COMMAND:-}" || true
[[ "${verb:-}" == deploy && -n "${tag:-}" && -z "${extra:-}" ]] || die "usage: deploy <tag>"
[[ "$tag" =~ ^(sha-[0-9a-f]{7,40}|v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?)$ ]] || die "invalid tag"

IFS= read -r token || die "registry token expected on stdin"
[[ -n "$token" ]] || die "empty registry token"

repo="ghcr.io/klinux/artex"
image="$repo:$tag"
cfg="$(mktemp -d)"
trap 'rm -rf "$cfg"' EXIT

log "pulling $image"
printf '%s' "$token" | DOCKER_CONFIG="$cfg" docker login ghcr.io -u klinux --password-stdin >/dev/null
unset token
DOCKER_CONFIG="$cfg" docker pull -q "$image" >/dev/null
digest="$(docker image inspect --format '{{index .RepoDigests 0}}' "$image")"
[[ "$digest" == "$repo@sha256:"* ]] || die "unexpected image digest: $digest"

previous="$(sed -n 's/^ARTEX_IMAGE=//p' .env)"
tmp="$(mktemp .env.XXXX)"
grep -v '^ARTEX_IMAGE=' .env >"$tmp" || true
echo "ARTEX_IMAGE=$digest" >>"$tmp"
chmod 600 "$tmp"
mv "$tmp" .env

log "starting $digest (previous: ${previous:-none})"
docker compose up -d --remove-orphans

for _ in $(seq 1 60); do
	if docker compose exec -T artex curl -fsS -o /dev/null http://127.0.0.1:8787/api/health 2>/dev/null; then
		log "healthy: $tag"
		docker image prune -f --filter "label=org.opencontainers.image.title=ARTEX" >/dev/null || true
		exit 0
	fi
	sleep 3
done

log "health check failed for $tag"
if [[ -n "$previous" ]]; then
	log "rolling back to $previous"
	sed -i "s#^ARTEX_IMAGE=.*#ARTEX_IMAGE=$previous#" .env
	docker compose up -d --remove-orphans
fi
exit 1
