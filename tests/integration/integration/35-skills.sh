#!/usr/bin/env bash
# Built-in skills are enabled by default and configurable via CLI flags and
# TOML ([skills] in AGENTS.md and --config), while preserving user skill mounts.
source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"
require_image

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# 1. Default: all built-in skills are staged and compatibility symlinks exist.
out="$(sandbox_run -- bash -c 'ls -1 /home/user/.agents/skills | tr "\n" " " && echo && readlink /home/user/.claude/skills')"
assert_contains "$out" "agent-sandbox" "default stages agent-sandbox skill"
assert_contains "$out" "commit" "default stages commit skill"
assert_contains "$out" "screencast" "default stages screencast skill"
assert_contains "$out" "/home/user/.agents/skills" "default creates tool compatibility symlink"

# 2. --no-skills leaves /home/user/.agents/skills empty and does not create new symlinks.
out="$(sandbox_run --no-skills -- bash -c 'count=$(ls -1A /home/user/.agents/skills | wc -l); echo "count=$count"; test ! -e /home/user/.cursor/skills && echo no-symlink')"
assert_contains "$out" "count=0" "--no-skills stages no built-in skills"
assert_contains "$out" "no-symlink" "--no-skills skips empty compatibility symlinks"

# 3. --skills=... allowlist accumulates across repeated flags.
out="$(sandbox_run --skills=nix --skills=devenv -- bash -c 'ls -1 /home/user/.agents/skills | sort | tr "\n" ","')"
assert_eq "devenv,nix," "$out" "--skills=nix --skills=devenv"

# 4. --no-skills=... removes specific built-in skills while keeping the rest.
out="$(sandbox_run --no-skills=commit --no-skills=mailpit -- bash -c 'ls -1 /home/user/.agents/skills')"
assert_contains "$out" "nix" "--no-skills=commit keeps other skills"
assert_not_contains "$out" "commit" "--no-skills=commit omits commit"
assert_not_contains "$out" "mailpit" "--no-skills=mailpit omits mailpit"

# 5. TOML [skills] in AGENTS.md and --config applies, and CLI overrides it.
ws="$tmp/ws"
mkdir -p "$ws"
cat >"$ws/AGENTS.md" <<'EOF'
```toml agent-sandbox
[skills]
enabled = ["agent-sandbox", "nix"]
```
EOF
cat >"$ws/extra.toml" <<'EOF'
[skills]
disabled = ["nix"]
EOF

out="$(cd "$ws" && sandbox_run -- bash -c 'ls -1 /home/user/.agents/skills | sort | tr "\n" ","')"
assert_eq "agent-sandbox,nix," "$out" "AGENTS.md [skills] allowlist"

out="$(cd "$ws" && sandbox_run --config extra.toml -- bash -c 'ls -1 /home/user/.agents/skills | sort | tr "\n" ","')"
assert_eq "agent-sandbox," "$out" "--config narrows AGENTS.md [skills]"

out="$(cd "$ws" && sandbox_run --skills -- bash -c 'ls -1 /home/user/.agents/skills')"
assert_contains "$out" "commit" "CLI --skills overrides AGENTS.md [skills]"

# 6. User-mounted child skill coexists with --no-skills and overrides a built-in skill.
custom="$tmp/custom-skill"
mkdir -p "$custom"
echo "custom-marker" >"$custom/SKILL.md"
out="$(sandbox_run --no-skills -v "$custom:/home/user/.agents/skills/custom:ro" -- bash -c 'cat /home/user/.agents/skills/custom/SKILL.md && readlink /home/user/.cursor/skills')"
assert_contains "$out" "custom-marker" "child mount works under --no-skills"
assert_contains "$out" "/home/user/.agents/skills" "child mount still gets compatibility symlinks"

out="$(sandbox_run --skills=nix -v "$custom:/home/user/.agents/skills/nix:ro" -- bash -c 'cat /home/user/.agents/skills/nix/SKILL.md')"
assert_eq "custom-marker" "$out" "child mount overrides built-in skill of the same name"

# 7. Nested mounts under ~/.gemini (as used by antigravity) keep parent dirs
#    writable so .gemini/skills and .gemini/config/skills symlinks succeed.
gemini_cli="$tmp/antigravity-cli"
gemini_projects="$tmp/projects"
mkdir -p "$gemini_cli" "$gemini_projects"
out="$(sandbox_run \
  -v "$gemini_cli:/home/user/.gemini/antigravity-cli" \
  -v "$gemini_projects:/home/user/.gemini/config/projects" \
  -- bash -c 'readlink /home/user/.gemini/skills && readlink /home/user/.gemini/config/skills')"
assert_eq $'/home/user/.agents/skills\n/home/user/.agents/skills' "$out" "nested .gemini mounts still get skill symlinks"
