# Disabled workflows

Moved out of `.github/workflows/` when this fork was created, so GitHub does not run them.

- `bot.yml`: upstream LLM bot (DeepSeek) triggered by issues, comments and PRs from
  any user. Untrusted text reaches an LLM with write access to issues/PRs (prompt
  injection risk). Review before re-enabling, and restrict it to members.
- `release.yml`: publishes images to ghcr.io/Docker Hub using the upstream
  maintainer setup. Adapt the registry, secrets and tags before re-enabling.
