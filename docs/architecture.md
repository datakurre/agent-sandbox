# Architecture

`agent-sandbox` is a Nix flake that produces a rootless Podman container image
("agent-sandbox") together with a launcher binary (`agent-sandbox`) and a
management multiplexer (`agent-sandbox ctl`, with the subcommands `load`,
`list`, `status`, `net`, `logs`, `tui`, `policy`, `mount`, `attach`, `relay`,
`browser` and `purge`).

This page describes the internal structure. For security implications of individual flags, see [Trust Model](trust-model.md).

## What's in the image

| Category      | Tools                                                |
| ------------- | ---------------------------------------------------- |
| AI coding     | opencode, claude-code (claude), github-copilot-cli (copilot), antigravity-cli (agy), codex, pi |
| Shell / tools | bash, coreutils, ripgrep, fd, jq, curl, wget, …     |
| Languages     | python3, uv, nodejs, gnumake, gcc libs               |
| Git / GitHub  | git, gh                                              |
| Nix           | nix, devenv                                          |
| Containers    | podman, crun, conmon, skopeo, slirp4netns,           |
|               | fuse-overlayfs, docker→podman alias                  |
| Editor        | vim                                                  |

Podman container config files (`containers.conf`, `storage.conf`,
`registries.conf`, `policy.json`) are baked in at `/etc/containers/`, so
nested rootless podman is pre-configured when the sandbox is launched with
`--privileged`.

## Image (`image` attr in `default.nix`)

Built with `pkgs.dockerTools.streamLayeredImage` (`maxLayers = 2`).  All tools are baked into a
`buildEnv` and compressed into a minimal number of layers (2) to optimize `podman load` speed and container
startup latency. They are registered in the Nix store database so `nix` / `devenv` / Nix
builtins inside the container work without re-substituting store paths.

Key layers:

| Path                  | Purpose                                                |
| --------------------- | ------------------------------------------------------ |
| `/etc/nix/nix.conf`   | `sandbox = false`, `flakes` enabled, `cache.numtide.com` substituter |
| `/etc/nix/registry.json` | System flake registry mapping `nixpkgs` to baked source |
| `/etc/containers/*`   | Pre-configured rootless podman (crun, overlay driver)  |
| `/usr/bin/env`        | Symlink to coreutils `env` for generic shebangs        |
| `/lib64/ld-linux-*`   | ELF interpreter for prebuilt npm binaries              |
| `/home/user`          | Home directory (uid/gid mapped at runtime)             |
| `/share/agent-sandbox/skills` | Immutable built-in `agent-sandbox`, `browser`, `commit`, `devenv`, `mailpit`, `nix`, `nix-flake`, and `screencast` skills |
| `/home/user/.agents/skills` | Staging directory populated at startup with the enabled built-in skills (or left untouched when user-mounted) |
| `/workspace`          | Default working directory                              |

The built-in skills ship in the image under `/share/agent-sandbox/skills` and
are staged into `/home/user/.agents/skills` by the entrypoint according to
`AGENT_SANDBOX_SKILLS`, with compatibility symlinks created for each tool's own
discovery path. See [Usage](usage.md#bundled-opencode-skills) for how to
select, disable, or replace them.

## Entrypoint (`agent-sandbox-entrypoint`)

1. Loads the image's Nix store registration on first start, unless
   `AGENT_SANDBOX_SKIP_NIX_INIT=1` (set on sidecar launches, which do not need
   Nix bootstrap). `--nix` does not replace the image store or skip this step.
   When the launcher has started the host cache server, the entrypoint adds its
   loopback URL and signing key to `NIX_CONFIG`, so in-container Nix can use it
   as a substituter.
2. Seeds `~/.ssh/known_hosts`, unconditionally, so a non-interactive `ssh`
   neither prompts nor fails. Under `--proxy` the source is the file the
   launcher bound in from `trusted.toml` (`AGENT_SANDBOX_KNOWN_HOSTS`);
   otherwise it is the published keys for the common git forges. This is the
   sandbox's copy, and it is the one `ssh` uses when the sandbox runs `ssh`
   itself; under `--proxy --ssh` the real `ssh` runs in the sidecar instead and
   reads the same file from `/sidecar_policy` (see *Relay Architecture* below).
3. When `AGENT_SANDBOX_GPG_AGENT=1`, symlinks the forwarded host gpg-agent
   socket into `~/.gnupg/S.gpg-agent`.
4. When `HTTP_PROXY` is set, compensates for tools that don't honor it on
   their own: dynamically generates `~/.ssh/config` to route SSH through the
   proxy, and sets `NODE_USE_ENV_PROXY=1` so Node's core `http`/`https` and
   built-in `fetch` (undici) stop dialing out directly — this also covers
   the bundled Node-based agent CLIs, which share Node's runtime. An
   operator's own explicit `NODE_USE_ENV_PROXY` setting is left alone.
   Maven gets its own treatment, described in [Maven](#maven) below.
5. Starts the host-loopback bridge: a copy of itself that listens on TCP and
   on a unix socket for each `--host-loopback-port` mapping, because the
   clients that want them speak TCP and the launcher reaches in over the
   socket. This is
   also what makes `AGENT_SANDBOX_BROWSER_CDP_PORT` (set by `--browser`)
   reachable from inside — see [Cooperative Browser](browser.md).
6. Stages the enabled built-in skills from `/share/agent-sandbox/skills` into
   `/home/user/.agents/skills` according to `AGENT_SANDBOX_SKILLS` (unset or
   `all` copies every built-in skill; `none` copies none; a comma-separated
   list copies only those names). Copies real directories rather than symlinks
   so tools that scan skills via `dirent.isDirectory()` see them reliably,
   skips `/home/user/.agents/skills` completely if it is a host bind mount
   (`on_home_device`), preserves any user child mount at
   `/home/user/.agents/skills/<name>`, and creates the tool compatibility
   symlinks when at least one skill is present or the directory is user-mounted.
   Skipped on sidecar launches (`AGENT_SANDBOX_SKIP_NIX_INIT=1`).
7. `exec "$@"`.

## Launcher (`agent-sandbox`)

A Rust binary (`cli/src/bin/agent-sandbox.rs`) that wraps `podman run`; the
per-integration fragments it assembles live in `cli/src/launch.rs`, where they
are unit-tested without a podman.  Call flow:

1. Parse flags: consume known flags (`--ssh`, `--no-git`, `--no-workspace`,
   etc.), collect `--podman-args` up to the `--` sentinel, stop at `--`.
 2. Build the mounts array from toggles (ssh socket, gpg socket, devenv dir,
    podman host socket, CWD workspace) plus the state dirs of whichever agents
    are selected — the positionally-launched one by default, or the set chosen
    via `--agent-mounts`/`--agent-mounts=…` — sourced from `agents.nix`
    (opencode, claude, copilot, antigravity, codex, pi).
3. Build the env array from toggles, configured `[env]` values, and resolved
   `[skills]` / `--skills` selection (`AGENT_SANDBOX_SKILLS`, omitted when all
   built-in skills are enabled) alongside `SSH_AUTH_SOCK`, the flattened git
   config and identity, `CONTAINER_HOST`, `DOCKER_HOST`, `TERM`, and
   `COLORTERM`.
4. Add `[ports]` and `[mounts]` declared in workspace configuration
   (`AGENTS.md` plus any `--config` TOML files, unless `--no-agents-md` is
   passed) under `--ports`/`--mounts`. The same sources supply `[network]`
   under `--proxy`. An invalid active declaration refuses the launch.
5. Create ephemeral `/etc/passwd` and `/etc/group` with the host user's uid/gid,
   and name the container `agent-sandbox-<workspace>-<selector>`, where the
   selector is the random session word unless `--name NAME` supplies a
   validated, collision-free custom name. The selector is what every `ctl`
   command accepts.
6. For `--nix`, generate or reuse a host signing key and start a per-session
   `nix-serve` against the host's existing store. The launcher connects it to
   the container through the same named loopback-port socket bridge used by
   `--host-loopback-port`; the image gets only the public key and local Nix
   substituter settings, never the store or daemon socket (see
   [`--nix` is a binary cache, not a shared store](#-nix-is-a-binary-cache-not-a-shared-store)).
   The launcher stops the server process group on normal cleanup, launch
   failures, and termination signals (see the cleanup paragraph below).
7. Call `podman run` with `--userns=keep-id`, tmpfs for `~/.config`,
   `~/.cache`, `~/.local`, all mounts and env vars, then the image and the
   final command (`bash` by default, the selected agent's command when one is
   named positionally, and anything after `--` overrides both).

For interactive terminals the launcher renders one animated spinner/status line
on standard error. It replaces the line as phases change: `starting sandbox`,
then (with `--proxy`) `starting proxy`, `proxy ready` only after the sidecar
readiness marker, `configuring network`, and `starting command`. The
entrypoint pauses after writing its readiness marker until the launcher
acknowledges that it has cleared the status line; only then does it exec the
command. This handshake ensures the command's own prompt cannot overwrite or
be overwritten by the spinner. The entrypoint readiness wait has no time
limit: it ends only when the marker appears, the Podman process exits, or
readiness checking fails.
When the command exits, `CleanupGuard` renders `closing sandbox`,
`stopping proxy` when a sidecar exists, and `removing resources` before the
potentially slow cleanup; it finishes with `closed (proxy stopped, resources
released)` after the sidecar, network, and temporary directories have been
reclaimed. Non-interactive launches do not receive this status line.

The same cleanup runs when the launcher is stopped by SIGINT, SIGTERM or
SIGHUP. Once there is anything to clean up, the launcher handles these itself:
the first signal removes the sandbox container by name (`podman rm -f`), which
makes `podman run` return, and the launcher then unwinds through
`CleanupGuard` and exits with 128 + the signal number. A signal that arrives
during startup is honoured before `podman run` is spawned, so the sandbox is
never created after its launcher has given up on it. A second signal exits at
once, without cleanup; `agent-sandbox ctl purge` reclaims what that leaves.

`--git` passes the host's *effective* configuration as `GIT_CONFIG_*`
environment variables rather than mounting `.gitconfig`: `[include]` directives
are evaluated on the host, and keys naming a host-only path (`gpg.*.program`,
credential helpers, `core.excludesFile`, `core.hooksPath`) are dropped, since
inside the container they would resolve to nothing.  The variables are passed
indirectly, as `AGENT_SANDBOX_GIT_CONFIG_*`, so the entrypoint can append its
own entry after them — which is how a signing override wins over the host's
`commit.gpgsign`.

## Loader (`agent-sandbox ctl load`)

`podman load < ${image}`

## Proxy sidecar (`--proxy`)

`--proxy` makes the launcher start a second container from the same image,
running `agent-sandbox-sidecar`, and put the sandbox on a `podman network create
--internal --disable-dns` network with no route off-host.  The sidecar is
dual-homed on that network and on `bridge`, so it is the sandbox's only path to
the internet, and the sandbox gets `HTTP_PROXY`/`HTTPS_PROXY` pointing at its
**address**.  It also gets `NO_PROXY=localhost,127.0.0.1,::1`, because the
baseline denies `127.0.0.0/8`: without the exemption a client that does not
special-case loopback -- curl and requests do not -- would send a request aimed
at a server in this very container to the sidecar and collect a `403`.  The
exemption grants nothing, since the sandbox already owns its own netns.

The launcher also runs a per-session host DNS relay while the sandbox is alive.
The proxy asks it to resolve request destinations over a private Unix socket in
the sidecar's shared directory; the sandbox does not mount that directory and
gets no DNS or host-network access. The relay uses the host's ordinary OS
resolver, so systemd-resolved can apply VPN and per-link DNS routing. If the
socket is unavailable, the proxy reports a DNS failure rather than trying the
sidecar's upstream nameservers. Resolved addresses still pass through the
proxy's existing `deny_ip` check before it connects. The sidecar's configured
nameservers remain available to its SSH relay subprocess.

**`--disable-dns` is load-bearing.**  Podman routes a container's whole resolver
through aardvark-dns as soon as *any* of its networks has `dns_enabled` --
`podman-run(1)`, under `--dns`: "passing a custom network whose `dns_enabled` is
set to `true` to `--network` will result in `/etc/resolv.conf` only referring to
the aardvark-dns server".  And aardvark has refused to serve `--internal`
networks since 1.11.0 ("Do not allow 'internal' networks to access DNS"), so the
sidecar's only nameserver would answer NXDOMAIN to every external name: every
request 502s with `dns: Name or service not known`.  Passing `--dns` does not
help, because those servers are demoted to an aardvark upstream that aardvark
then declines to use -- which is why that fix looked right and did nothing.  This
has now been diagnosed three times; with DNS off on both of the sidecar's
networks there is no aardvark in the path and `--dns` lands in `resolv.conf`
verbatim.

The corollary is that `HTTP_PROXY` names an IP, not the sidecar's container name:
without aardvark there is nothing to resolve that name.  That also retires a race
nothing ever gated on -- the readiness handshake never proved aardvark had
published the sidecar's record before the sandbox started.

### Transparent listeners, for clients that cannot be pointed at a proxy

Everything above assumes a client that reads `HTTPS_PROXY`.  One does not, and
cannot be made to: the libgit2 inside `nix` -- and so inside `devenv` -- fetches
a flake input through `git_remote_connect` with a null `git_proxy_options`,
which is `GIT_PROXY_NONE`.  That consults neither the proxy environment nor
`http.proxy`, and it runs on a *detached* remote, which has no repository and
therefore no git config to consult at all.  Nix has no proxy setting of its own
to bridge the gap either -- `http-proxy` is not a `nix.conf` key, and putting it
in `NIX_CONFIG` earns an "unknown setting" warning and nothing else.  (Nix's
plain downloads are libcurl and do read the environment; only its git fetches
take this path.)

So the launcher gives those clients somewhere to land.  Every name the policy
allows is passed to `podman run` as `--add-host NAME:<sidecar>`, and the proxy
binds `:80` and `:443` on that same address under `--transparent`.  A "direct"
connection then arrives at the proxy, which recovers the destination from the
TLS SNI or the `Host` header instead of from a request line, and runs the
identical policy, address re-check, interception and logging path a `CONNECT`
would.  On the TLS path the ClientHello is peeked, not terminated: its bytes are
replayed to the origin verbatim, or handed to rustls through `PrefixedStream`
when an L7 rule means the connection has to be intercepted anyway.

This widens nothing.  Only names already in the allow list are mapped; a
wildcard pattern is not (`/etc/hosts` has no wildcards, and mapping the apex
would assert an allowance the policy never made); and the mapping is inert for
every client that does use the proxy, since such a client never resolves the
name.  A transparent client that is denied gets a closed socket rather than a
`403`, because it is mid-handshake and would read the status line as a TLS
record.

### Maven

Maven's resolver reads neither the proxy environment nor the JVM's
`https.proxyHost` property, only `<proxies>` in its settings. So under
`--proxy` the entrypoint writes `~/.config/agent-sandbox/maven-settings.xml`,
with an `http` and an `https` proxy entry, and passes it as Maven's *global*
settings (`-gs`). It leaves `~/.m2/settings.xml` to the operator: Maven merges
the two files with the user's dominant, so one the operator mounts -- even
read-only -- keeps its mirrors and servers and still gains the proxy. A proxy
that file declares itself, active for the same protocol, wins. `-gs` *replaces*
the Maven installation's own `conf/settings.xml`, which is empty in a stock
Maven but may hold mirrors in a distribution's or a company's build.

The entrypoint also exports the sidecar's address as
`AGENT_SANDBOX_PROXY_HOST`, so a settings file the operator keeps can point at
it although the address changes with every launch. Maven interpolates `${env.*}`
in settings; the port has to be written out, because Maven 3.9 parses `<port>`
as a number before it interpolates anything, and the sidecar's is always 8888:

```xml
<proxy>
  <id>agent-sandbox</id>
  <active>true</active>
  <protocol>https</protocol>
  <host>${env.AGENT_SANDBOX_PROXY_HOST}</host>
  <port>8888</port>
</proxy>
```

Outside a sandbox that variable is unset and the proxy unresolvable, so such an
entry belongs in a settings file used only in the sandbox.

The flag is handed over twice, because there are two launchers and each reads
only its own variable:

| Launcher | Reads | Gets |
| --- | --- | --- |
| `mvn` 3.9+ and 4, script-only `mvnw` (which execs `mvn`) | `MAVEN_ARGS` | `-gs <settings>` |
| jar-based `mvnw` (`.mvn/wrapper/maven-wrapper.jar`) | `MAVEN_CONFIG` | `-gs <settings>` |
| Maven JVM (including the wrapper's Maven download) | `MAVEN_OPTS` | `-Dhttp(s).proxyHost`/`proxyPort`, for plugins that download through `java.net` themselves |
| Every JVM, including direct Java tools | `JAVA_TOOL_OPTIONS` | the same JVM proxy properties, plus the session truststore under L7 |

When the policy has an L7 rule, so the proxy terminates TLS, the JVM needs the
session CA too, and it ignores `SSL_CERT_FILE`. The entrypoint therefore also
writes the merged CA bundle as a JKS keystore,
`~/.cache/agent-sandbox-ca-bundle.jks`, and adds `-Djavax.net.ssl.trustStore`
for it to `MAVEN_OPTS` and `JAVA_TOOL_OPTIONS`. The latter reaches Java tools
that start their own JVM, such as mvn2nix. The JVM prints a `Picked up
JAVA_TOOL_OPTIONS` notice to stderr when it uses those options. Each
certificate is parsed before it goes in, because a single one Java cannot read
would fail the whole keystore and with it every TLS connection; one that does
not parse is left out, with a warning.

An operator-specified proxy host or port in `JAVA_TOOL_OPTIONS`,
`JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS`, or `MAVEN_OPTS` suppresses the generated
host **and** port for that scheme in both generated option variables. A
partial override is warned about; supply both properties (`proxyHost` and
`proxyPort`) rather than relying on one generated half.

For truststores, a path set in `JAVA_TOOL_OPTIONS` suppresses the generated
session-store pair, and a path set in `MAVEN_OPTS` or `_JAVA_OPTIONS` can
override it for Maven. `_JAVA_OPTIONS` can override it for direct Java too. A
path in `JDK_JAVA_OPTIONS` can override the generated path for direct Java, so
the entrypoint warns that the selected store may omit the session CA; Maven
still gets the generated path and JKS type in its later `MAVEN_OPTS`. Any
operator-selected store must contain the session CA for intercepted hosts to
work. A type-only override does not remove the generated path. JKS is
recognized case-insensitively. The generated store is JKS, and
the supported JDK's PKCS12 implementation can read JKS keystores through its
keystore-compatibility mode; other non-JKS types that cannot read JKS produce a
warning for direct Java. `_JAVA_OPTIONS` is processed late enough to override
Maven's generated truststore type too, so an incompatible type there is warned
about for Maven as well.

We put generated flags first in `MAVEN_OPTS` and `JAVA_TOOL_OPTIONS`, ahead of
anything the operator set there. Proxy pairs are the exception: when either
member is operator-set, neither generated member is added. For other repeated
properties, later JVM arguments win; proxy properties set in
`JDK_JAVA_OPTIONS` and `_JAVA_OPTIONS` are therefore not reintroduced in
`MAVEN_OPTS`. Settings are the opposite: of two `-gs`, Maven keeps the *first*,
so an operator
`MAVEN_ARGS` or `MAVEN_CONFIG` that already names global settings (`-gs`,
`--global-settings`, or Maven 4's `-is`/`--install-settings`) is left alone
instead.

For Maven, a truststore type in `JAVA_TOOL_OPTIONS` or `JDK_JAVA_OPTIONS` is
followed by the generated JKS type in `MAVEN_OPTS`, keeping Maven's generated
path/type pair readable. Direct Java receives the generated path/type through
`JAVA_TOOL_OPTIONS`, but later `JDK_JAVA_OPTIONS` or `_JAVA_OPTIONS` can
override one member; unsupported type overrides are warned about because they
can make the generated JKS unreadable and omit the session CA.

Maven 4's `mvn` runs `MAVEN_OPTS` through `eval`. So every path and address
that goes into these variables must stay one word, unchanged, through word
splitting and `eval` -- no spaces, quotes, `$`, globs or `|`. That is why
`MAVEN_OPTS` carries no `http.nonProxyHosts`: its `|` list would be read as a
pipe. It needs none, since the JDK never proxies loopback.

**The fallback.** When some launcher cannot be given the global settings --
the operator's variable already names their own, a path is not shell-safe, or
the file could not be written -- the proxy goes into `~/.m2/settings.xml`
instead, but only if there is no such file yet and `~/.m2` is on the
container's own filesystem. A `~/.m2` bound in from the host is never written
to: the file would outlive the session and send the host's own builds to a
sidecar that no longer exists. The fallback starts with a marker comment, so a
later run of the entrypoint replaces or removes it, again only on the
container's own filesystem.

Otherwise the entrypoint prints a warning saying how to wire the operator's
file to `AGENT_SANDBOX_PROXY_HOST`, as above -- unless one of the settings files
in play already mentions that variable, or the operator's `-s`/`--settings`
means Maven would not read `~/.m2/settings.xml` at all, which the warning then
says instead.

Nothing in this step can stop the sandbox from starting. A failure -- a CA
bundle with no usable certificate, a file that cannot be written -- is printed
as an `entrypoint: --proxy and Maven:` warning, and the rest goes ahead.

What is left over:

- A `-gs` typed on the `mvn` command line, or kept in a project's
  `.mvn/maven.config`, loses to ours. Put it in `MAVEN_ARGS` instead, or, on
  Maven 4, use `-is`, which takes precedence over `-gs`.
- Maven 4 prints a deprecation warning for `-gs` on every run. It still honours
  the flag, and Maven 3.9 knows no other spelling, so the warning is the price
  of one value that works for both.
- `mvn` older than 3.9 reads no `MAVEN_ARGS`, and the entrypoint cannot tell
  which Maven will run. Such a Maven is proxied through a jar-based `mvnw`,
  which passes `MAVEN_CONFIG` to any Maven, or through user settings the
  operator wires to `AGENT_SANDBOX_PROXY_HOST`.
- A Maven that ignores every one of these still reaches a host the policy names
  exactly, though not one matched only by a wildcard, through the
  [transparent listeners](#transparent-listeners-for-clients-that-cannot-be-pointed-at-a-proxy).
- An operator `MAVEN_CONFIG` holding a directory, as the official Maven
  container images set it (`/root/.m2`), gets `-gs <settings>` in front of it.
  `mvn` never passes `MAVEN_CONFIG` on as arguments, and a jar-based `mvnw` was
  already reading that directory as a goal.

### The proxy

The proxy itself is Rust (`proxy/src/main.rs`; `ipnet` for CIDR matching,
`rustls`/`rcgen`/`webpki-roots` for the MITM path, `ratatui`/`crossterm` for the
TUI): a thread-per-connection HTTP forward proxy handling `CONNECT` and
absolute-form requests, terminating TLS for the hosts that carry an L7 rule.
Policy decisions happen once per connection, before the byte pumps start; an
established tunnel is never re-evaluated.

A cleartext request arrives in absolute-form -- addressed to the proxy -- and
leaves in origin-form, as RFC 9112 §3.2.1 requires of a request to an origin
server. Only the request line's target changes; the path and query are copied
across verbatim rather than taken from the normalized path the L7 check uses,
since that normalization exists to keep `/a/../b` off a rule it does not match.
Most servers accept either form, but not all: `python3 -m http.server` treats
the absolute target as a path and answers 404 for a file it holds.

Three directories, and which side can see them is the design:

| Path | Mounted into | Contents |
| --- | --- | --- |
| `/sidecar_policy` | sidecar, **read-only** | `policy`, `policy.base`, `policy.baseline`, `known_hosts` |
| `/sidecar_shared` | sidecar only | `proxy-ready`, `ready`, `egress-degraded`, `ca.pem`, `connections.jsonl`, `denied-requests.jsonl`, `relay.jsonl` |
| `/sidecar_secrets` | sidecar, **read-only** | `bindings` (host dir created `0700`, file `0600`, neither reused) |
| (host temp dirs) | — | removed by the launcher's `CleanupGuard` on the way out |

### Host loopback ports are a mount, not a relay

`--host-loopback-port` reaches a named host service without going through the
sidecar. The launcher mounts a runtime directory at `/run/agent-sandbox-host`;
the entrypoint starts a bridge process that listens on `127.0.0.1:PORT` and on
a unix socket per mapping in that directory. The launcher dials each socket
from the host and keeps a few connections parked there; when a client connects
inside, the bridge claims one and signals it, and only then does the launcher
open `127.0.0.1:PORT` on the host and splice the two. The sandbox listens and
the host connects because enforcing SELinux denies the opposite direction (see
[SELinux and host-loopback sockets](browser.md#selinux-and-host-loopback-sockets)).
`--nix` uses the same bridge for its private read-only cache endpoint, without
adding that endpoint to the user's `AGENT_SANDBOX_HOST_PORTS` list.

It is a mount rather than a route because a route would have to be a network
mode, and the sandbox's is always already taken -- pasta by default, the
`--internal` network under `--proxy`, a bridge under `--shared-network`.  Podman
takes one network mode, which is why the pasta `--map-host-loopback` mapping this
replaced could never be had together with `--proxy`.  A bind mount is orthogonal
to all three.

Explicit host-loopback mappings are deliberately *not* sidecar relays, unlike
`--ssh` and `--gpg` under `--proxy`. Those are relayed so their egress stays
policed; there is no equivalent for what a host browser does, since
`Page.navigate` to a denied host is not an HTTP request the proxy could see or
refuse. The automatic `--nix` mapping is narrower: it exposes only the signed,
read-only cache server, which serves existing store content and makes no
outbound requests. Both capabilities are documented in [Trust model](trust-model.md).

The bridge process reports each port to the entrypoint as it binds it, before
the command starts. A port that could not be served, for example because
something inside already holds it, is named at startup, not left for a client
to discover.

### `--nix` is a binary cache, not a shared store

`--nix` used to mount the host's `/nix/store` at its canonical path and, on a
multi-user install, forward the host Nix daemon socket. Both are gone.

The store mount broke the sandbox on an enforcing SELinux host. The image's own
executables, the entrypoint included, resolve through symlinks into
`/nix/store`, so mounting the host store over the image's made startup execute
host-labeled files under `container_t`. `execve` returned `EACCES`, crun's
failed-init path then crashed with status 139, and the same container ran
under `label=disable`. Relabeling was no way out either, since recursive
relabeling fails on the immutable store files. The relabel exclusion for
`/nix/store` stays, for a caller who mounts one explicitly. The daemon socket
went because it hands the container a root-owned build service on the host.

What is kept is the part worth having: paths already built on the host. Nix's
`substituters` take a binary-cache store, not a raw store tree, so the launcher
runs `nix-serve` to expose the host store as a signed HTTP binary cache:

- **Key.** Generated on first use under
  `~/.local/share/agent-sandbox/nix-serve/`: the directory is `0700`, the
  secret key `0600`, and a lock file serialises concurrent first launches. The
  public key goes to the sandbox by value, in `AGENT_SANDBOX_NIX_SERVE_PUBKEY`,
  because a file under `~/.local/share` carries `data_home_t`, which
  `container_t` cannot read without relabeling.
- **Server.** One per session, bound to an ephemeral port on host loopback.
  The launcher waits for a valid `/nix-cache-info` before it configures the
  sandbox, and stops the whole process group (Starman's workers included) on
  exit, on a failed launch and on a signal.
- **Transport.** The [host-loopback bridge](#host-loopback-ports-are-a-mount-not-a-relay),
  on a sandbox port that is not added to `AGENT_SANDBOX_HOST_PORTS`.
- **Configuration.** The entrypoint adds `extra-substituters` and
  `extra-trusted-public-keys` to `NIX_CONFIG`, and `ctl attach` restores that
  multi-line value. It does so only once the bridge has reported the port up
  and the launcher has parked a connection on it. Nix does not skip an
  unreachable substituter, so a cache added before then would make every Nix
  command retry it.

Nix copies matching paths into the container's own store and verifies their
signatures. Builds and execution stay in the container. When the key, the
server or the bridge is unavailable, the launch continues without the cache.

### The cooperative browser is a second proxy, not a relay

`agent-sandbox browser` runs the same `agent-sandbox-proxy` binary on the host,
outside the sidecar entirely.  That is what the proxy's `--shared-dir` and
`--no-egress-probe` options are for: the three files it writes (`proxy-ready`,
`ca.pem`, `egress-degraded`) were fixed at `/sidecar_shared`, and the readiness
probe is a 30s ceiling that only makes sense when a container's network is still
coming up.

Each invocation owns a mode-0700 directory under `$XDG_RUNTIME_DIR`, named
`agent-sandbox-browser-<session>` -- `--name`'s value, or a uuid8 when it was
left out -- the same shape as the host-port directory:

| File | What it is |
| --- | --- |
| `policy`, `policy.base`, `policy.baseline` | the same trio as `/sidecar_policy` |
| `connections.jsonl`, `denied-requests.jsonl` | the proxy's own logs |
| `policies/managed/agent-sandbox.json` | the Chromium managed policy, bound into place by bwrap |
| `profile/` | Chromium's `--user-data-dir` |
| `meta.json` | session name, CDP port, proxy port and pid, so `ctl policy --browser` and the launcher's `--browser` can find it |

Reusing the policy file trio rather than inventing a format is what makes
`agent-sandbox ctl policy allow --browser` work with no new machinery:
`install_policy` validates and swaps the file atomically, and the proxy's
existing watcher picks it up within a second.  The managed policy is rewritten
by the same command, in place and by rename, so the two layers never hold
different permissions -- it was written once at launch, which left every
runtime widening applied to the proxy and refused by the browser.  `--browser` resolves through
`meta.json` instead of a sidecar mount, and sweeps directories whose pid is gone
-- `Drop` does not run on SIGKILL, and a stale directory would otherwise look
like a second running browser.

It is deliberately *not* the sidecar's proxy.  The sandbox's policy governs what
the sandbox connects to; the browser is a separate principal on the host, and
merging the two would mean a rule added for a page the user is looking at also
widens what the agent can fetch directly.  Two policies, one command to change
either.

None of them is mounted into the sandbox — `ca.pem` is bound in as a single
file, not by exposing its directory. That is deliberate and load-bearing: the
agent must not be able to widen the firewall that contains it, nor rewrite the
log of what it did. Changing policy is therefore a host-side operation
(`agent-sandbox ctl policy`), which is why the old in-container
`agent-sandbox-allow` was deleted rather than repaired.

**Policy format.** The proxy enforces the merged declarative `[network]` blocks
from `AGENTS.md` and any `--config` TOML files (unless `--no-agents-md` skips
the workspace file), any explicitly selected host-owned policies (`--policy`), and
the launched agent's own policy file if one exists
(`~/.config/agent-sandbox/policies/<agent>.toml`).
`[network].allow` (with `allowed_hosts` accepted as a legacy synonym) contains domains, wildcard domains, IPs, or CIDR blocks, each
with a port, a port range, or a comma-separated list of both; an entry written
without one is matched against the compiled-in `DEFAULT_ALLOW_PORTS`
(80, 443, 22) instead, which is also what `allow_port` defaults to when the
policy declares none. A host entry carries its whole port list on one line;
the standalone `allow_port` key takes a single port or range, so a wildcard
entry like `"*:80,443"` compiles to one `allow_port` line per element.
`[[network.allowed_routes]]` configures L7 routes and optional secret injection.
A comma-separated `method` field expands to one compiled rule per method, with
secret bindings expanded the same way after the trusted route is matched.
An `allow` entry carrying a method list or a path
(`"GET,POST api.example.com:443/v1/**"`) is a route in short form, which the
launcher compiles exactly as the tables it stands for, one per method.
Non-secret domain routes prefer short form directly in `allow`.
These keys (`allow`, legacy `allowed_hosts`, and `allowed_routes`) are the whole surface: an unknown key under `[network]` refuses
the launch rather than being ignored.

The launcher merges and compiles those blocks into the flat, line-oriented policy file the
proxy reads (`allow_host`, `allow_ip`, `allow_port`, `allow_route`,
`secret_route`, `allow_signing`, `deny_ip`, `default`), which is also the
format `agent-sandbox ctl policy` edits in place. `signing_enabled` is a ninth
key in that same file, but it is never compiled from `AGENTS.md` -- the
launcher writes it directly whenever `--gpg` is passed, independent of any
`[network]` content (see Relay Architecture below).  `secret_route` records a
*route* -- `domain<TAB>method<TAB>path`, like `allow_route` -- not a domain, and
`deny_ip` is written only by the launcher: there is no domain deny list, and
`install_policy` refuses a live edit that changes the deny set.  One host on two
ports is two `allow_host` lines carrying the same pattern; the proxy unions the
ports of every line tied at the winning specificity, so both are in force --
unless one of the lines carries no port, which makes the union the global
`allow_port` set alone (80, 443 and 22 unless the policy names others, and every
port under a bare `"*"`; see `union_ports` in `proxy/src/policy.rs`).
`agent-sandbox-proxy --check-policy FILE` validates it: the launcher writes the
file, the proxy reads it, and the host-side `proxy` command vets its own writes
with the same parser, so there is no second implementation to drift.

`agent-sandbox ctl policy export` prints that policy back as a fenced
```` ```toml agent-sandbox ```` block, since the launcher parses configuration
only inside that fence; `--plain` drops it for a `--policy` file, which is
plain TOML.  `ctl mounts export` emits the same fence.

The two JSONL streams under `/sidecar_shared` are bounded — `connections.jsonl`
at 16 MiB, `denied-requests.jsonl` at 4 MiB.  `rotate_if_needed` drops the
*oldest* records to get back under the cap and cuts at a record boundary: every
reader parses one JSON object per line, so a fragment at the top of the file
would fail the first line of every trimmed log.

**Secret Injection.** `--secrets` triggers secret injection via `secretspec`.
The source of authority is a host-controlled TOML file
(`~/.config/agent-sandbox/trusted.toml`), which defines the exact bindings --
host and port, method, path, secret, header, prefix. The launcher calls the
resolver in `cli/src/secrets.rs`, which cross-references that config with the
policy's `secret_route` routes from `AGENTS.md`, explicit `--config` files,
and selected host-owned policies, and then runs `secretspec export` on the host
to fetch the values. The filtered bindings are written 0600 into
`/sidecar_secrets/bindings`, which only the sidecar mounts, as
`domain<TAB>method<TAB>path<TAB>header<TAB>value`.

The route travels with the binding, and that is the design.  `AGENTS.md` is
untrusted and controls the *other* rules on a host, so recording only the
domain -- verifying the operator's method and path host-side and then throwing
them away -- meant a second, secret-less rule (`method = "*", path = "/**"`)
collected the same token.  `inject::proxy_http1_with_injection` now resolves the
binding *per request*, after the L7 check and against the same normalized path,
so a keep-alive connection carrying several requests is several decisions and
`/user/repos/../../zen` cannot carry the token to `/zen`.

**Host-key trust.** The same host-controlled file carries
`[[network.known_hosts]]`, and the same shape of check applies: `cli/src/trusted.rs`
compares the compiled policy's `allow_signing` entries against it, and a host
authorized for SSH with no key declared for it refuses the launch before any
container exists -- earlier than the secrets check, which has to wait on a
written policy file and a `secretspec` call.  The authorized keys are rendered
to `known_hosts` syntax beside the policy and mounted read-only into the sidecar
(where `relay-server` points `ssh` at them) and, one file at a time, into the
sandbox (where the entrypoint seeds `~/.ssh/known_hosts` from them).  The
built-in forge keys in `proxy/src/known_hosts.rs` are not a trust anchor under
`--proxy`; they only fill in the refusal's suggested block, and they still seed
an unproxied session, which has no policy to authorize against.

**CA trust.** The proxy terminates TLS for any host carrying an L7 rule, using a
CA it generates per session and writes to `/sidecar_shared/ca.pem`. The launcher
binds *that file alone* into the sandbox and points
`AGENT_SANDBOX_PROXY_CA_FILE` at it; the entrypoint merges it with the image's
bundle into `~/.cache` and exports the result under every variable the usual
clients read. The image bundle comes from `pkgs.cacert` with NixOS's CA
blacklist applied, so `Comodo AAA Services root`, `emSign ECC Root CA - G3`,
`emSign Root CA - C1`, and `emSign ECC Root CA - C3` are not accepted as trust
anchors for TLS connections. The directory itself is never mounted into the
sandbox — the connection log lives there.

The mount is gated on the launch policy actually carrying an `allow_route` line.
With none, `skip_l7` is true for every host and the leaf issuer is never
reached, so a CA in the sandbox's trust store would grant the proxy the ability
to intercept anything for no purpose. The cost is that an L7 rule added
mid-session has no CA behind it; `ctl policy allow --method` and the TUI's `h` warn
rather than failing later at certificate validation.

The launcher appends a baseline `deny_ip` list (loopback, RFC1918, link-local,
CGNAT, ULA) to every policy it writes, under `--proxy`.

**Relay Architecture.** When `--ssh` or `--gpg` are used with `--proxy`, the sandbox cannot mount the host sockets directly (they bypass the proxy firewall). Instead, the sidecar runs `relay-server`, exposing a TCP port to the sandbox. Inside the sandbox, `relay-ssh` and `relay-gpg` binaries forward requests to the sidecar over a custom binary protocol. The relay authorizes the two independently: `relay-gpg` requests are allowed whenever `signing_enabled` is `true` in the policy file — a flag the launcher writes unconditionally whenever `--gpg` wires up the relay, with no host to name, since gpg has no destination of its own. `relay-ssh` requests are allowed only when the destination host matches an `allow_signing` entry, which an `allow` entry on port 22 is what populates — so `git push` still needs an explicit `"host:22"` declaration even though signing does not.

Because the relay runs the real `ssh` in the sidecar, host-key verification has
to be solved there too. `relay-server` reads `/sidecar_policy/known_hosts` —
the keys the operator authorized, written there by the launcher — and prepends
`-o UserKnownHostsFile=… -o GlobalKnownHostsFile=/dev/null` to the ssh it
spawns. Both halves are necessary: the sandbox's own `known_hosts` is on the
far side of the boundary, and an implicit `~/.ssh/known_hosts` would not be
found either, since the sidecar runs as uid 0 and OpenSSH expands `~` from
`getpwuid` — `/root` — rather than from the image's `HOME=/home/user`. Options
are prepended rather than appended because ssh keeps the first value it sees
for a keyword and stops reading options at the destination.

The injection is unconditional, because argv that would work around it is
refused: `refused_ssh_option` rejects the four host-key options, `-F`, `-J` /
`ProxyJump`, and the four exec options, and it scans the same walk of argv that
finds the destination (`split_ssh_args`) so an option cannot be acted on by ssh
without having been seen by the check. Both run over the caller's argv alone,
so the options the relay prepends are not themselves scanned. See
[Trust model](trust-model.md) for what each of those would otherwise buy.
The sidecar sits on the default bridge as well as the sandbox's internal network,
so without it a policy with no rules -- which is exactly what a bare `--proxy` runs -- could
be asked to reach the host and its LAN on the sandbox's behalf.  Writing it as
ordinary `deny_ip` entries rather than compiling it into the proxy means one
list, visible in `policy show`, restored by `reset`, and mirrored into the
kernel routes by the same `sync_routes` that handles user rules.
An `allow_ip` entry of equal or greater specificity overrides one of them; that
is why `is_denied_address` breaks prefix ties toward allow.

`sync_routes` mirrors that whole rule, not `deny_ip` alone.  The kernel's
longest-prefix match *is* the specificity comparison the proxy makes, so every
`allow_ip` entry gets a route via the default gateway and beats a shorter
blackhole by itself; the one case a routing table cannot express is the
equal-prefix tie, there being room for a single route per prefix, and that is
handled by not installing the blackhole at all.  Until it did this, a re-allowed
range -- including the documented `allow = ["10.0.0.0/8"]` for corporate
git over a VPN, which compiles to `allow_ip` against the baseline -- was
permitted by the proxy and then dropped on the floor by the route, with
`policy show` reporting the rule as in force.

The sidecar's nameservers, read from its own `/etc/resolv.conf`, are exempted
unconditionally because the SSH relay subprocess uses them. A `deny_ip` range
containing a resolver would otherwise blackhole its name lookups, and the
baseline's `192.168.0.0/16` does exactly that to a home router. This is not a
way out: the sandbox has no route into this netns, its only egress is CONNECT to
the proxy, and `is_denied_address` still runs over every resolved proxy
destination, so a CONNECT aimed at the resolver stays refused.

Because the sidecar is on that bridge, the proxy binds only the address it holds
on the internal network, selected by subnet membership from `SIDECAR_SUBNET`
rather than by interface name -- podman's eth0/eth1 assignment follows the order
of the `--network` flags and is not something to depend on.

**Startup ordering** matters and is why there are two readiness markers: the
proxy validates policy, probes egress and writes `proxy-ready`; the sidecar then
installs the routes and writes `ready`; only then does the launcher start the
sandbox.  So routes are in place before any traffic can exist, and a bad policy
exits 2 before touching the kernel table.

The readiness probe uses the host resolver relay before the routes exist. The
nameserver exemption remains unconditional for SSH relay lookups, which happen
after `sync_routes` installs the blackholes.

The egress probe is never fatal -- a degraded launch beats a hung one -- but it
is no longer silent: when it gives up it writes `egress-degraded` with the
resolver's own error, and the launcher prints that on the terminal.  Without it
the session looks healthy for 30 seconds and then 502s, which is exactly how the
aardvark problem above stayed hidden.

**Runtime changes.** The proxy polls the policy file's `(mtime, size)` once a
second and swaps an `Arc<ProxyConfig>` under an `RwLock`, clearing the DNS cache
with it; the sidecar reconciles the blackhole routes against the kernel on the
same interval.  A rejected or vanished policy keeps the one already in force.
New connections see the change within a second; established ones do not.
