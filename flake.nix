{
  description = "Sandboxed AI coding environment via podman";

  nixConfig = {
    extra-substituters = [ "https://cache.numtide.com" ];
    extra-trusted-public-keys = [
      "niks3.numtide.com-1:DTx8wZduET09hRmMtKdQDxNNthLQETkc/yaX7M4qK0g="
    ];
  };

  inputs.nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
  inputs.llm-agents.url = "github:numtide/llm-agents.nix";

  outputs =
    {
      self,
      nixpkgs,
      llm-agents,
      ...
    }:
    let
      lib = nixpkgs.lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      forAllSystems =
        f:
        lib.genAttrs systems (
          system:
          f (
            import nixpkgs {
              inherit system;
              # Keep unfree enabled for downstream catalog overrides that pull
              # unfree agents from nixpkgs directly.
              config.allowUnfree = true;
              overlays = [
                # Expose numtide/llm-agents.nix's pre-evaluated package set under
                # `pkgs.llm-agents` (matching `llm-agents.overlays.shared-nixpkgs`'s
                # attribute path) while keeping its own pinned nixpkgs so builds
                # hit https://cache.numtide.com instead of rebuilding from source.
                (final: _prev: {
                  llm-agents = llm-agents.packages.${final.stdenv.hostPlatform.system};
                })
              ];
            }
          )
        );

      packageFor = system: self.packages.${system}.default;

    in
    {
      packages = forAllSystems (pkgs: rec {
        default = lib.makeOverridable (import ./default.nix) { inherit pkgs lib; };
        # The image itself, for `nix build .#image` and for shipping it
        # somewhere other than the local podman store.
        image = default.passthru.image;
        # The cooperative host browser, with a pinned Chromium.  Kept out of
        # `default` so a plain install does not carry a browser closure;
        # `agent-sandbox browser` from that install uses a Chromium on PATH.
        browser = default.passthru.browserLauncher;
        # Bundled agents from numtide/llm-agents.nix, exposed standalone so they
        # can be verified or built without a full image rebuild.
        opencode = pkgs.llm-agents.opencode;
        claude-code = pkgs.llm-agents.claude-code;
        copilot-cli = pkgs.llm-agents.copilot-cli;
        antigravity-cli = pkgs.llm-agents.antigravity-cli;
        codex = pkgs.llm-agents.codex;
        pi = pkgs.llm-agents.pi;
      });

      apps = lib.genAttrs systems (
        system:
        let
          package = packageFor system;
        in
        {
          default = {
            type = "app";
            program = "${package}/bin/agent-sandbox";
            meta = {
              description = "Sandboxed AI coding environment via podman";
            };
          };
          browser = {
            type = "app";
            program = "${package.passthru.browserLauncher}/bin/agent-sandbox-browser";
            meta = {
              description = "Throwaway host browser behind a deny-by-default allow list";
            };
          };
        }
      );

      # `nix flake check` builds the Rust workspace, which runs `cargo test`
      # over the launcher, parser and policy suites, without building the
      # container image.
      checks = lib.genAttrs systems (system: (packageFor system).passthru.checks);

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
