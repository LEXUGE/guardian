{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay.url = "github:oxalica/rust-overlay";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
      flake-utils,
      ...
    }:
    flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" ] (
      system:
      let
        overlays = [ (import rust-overlay) ];
        pkgs = import nixpkgs {
          inherit system overlays;
        };
        rust = pkgs.rust-bin.stable.latest.default.override {
          extensions = [
            "rust-src"
            "rust-analyzer"
          ];
        };
        rustPlatform = pkgs.makeRustPlatform {
          cargo = rust;
          rustc = rust;
        };
        # Work around missing gVisor sidecars (NixOS/nixpkgs#596344).
        gvisor =
          let
            inherit (pkgs) lib;
            base = pkgs.gvisor;
          in
          if
            lib.versionOlder base.version "20261116.0"
            || !(base ? subPackages)
            || lib.elem "runsc/cmd/sentry" base.subPackages
          then
            base
          else
            base.overrideAttrs (old: {
              subPackages = old.subPackages ++ [
                "runsc/cmd/sentry"
                "runsc/cmd/metricserver"
                "runsc/cmd/netgofer"
                "runsc/checkpointgofer"
              ];
              postInstall = (old.postInstall or "") + ''
                bin="$out/bin/gvisor-bin"
                mkdir -p "$bin"
                mv "$out/bin/sentry" "$bin/gvisor_sentry"
                mv "$out/bin/metricserver" "$bin/runsc-metric-server"
                mv "$out/bin/netgofer" "$bin/runsc-netgofer"
                mv "$out/bin/checkpointgofer" "$bin/checkpointgofer"

                buildSidecar() {
                  local component="$1" name="$2"
                  shift 2
                  NIX_HARDENING_ENABLE= "$CC" -Os -ffreestanding -fno-stack-protector \
                    -fno-pie -no-pie -static -nostdlib -nostartfiles "$@" \
                    -o "$bin/$name" "runsc/$component/$component.c"
                }
                # The prewarmer must fit in one page.
                buildSidecar prewarmer gvisor-sentry-prewarmer \
                  -fno-asynchronous-unwind-tables -fno-unwind-tables \
                  -Wl,--build-id=none,--gc-sections,-s,-n
                buildSidecar fdparking runsc-fd-parking
                buildSidecar procumounter gvisor-proc-umounter
              '';
            });
        runtimeDependencies = [
          gvisor
          pkgs.podman
        ];
        guardian-cli = rustPlatform.buildRustPackage {
          pname = "guardian-cli";
          version = "0.1.0";
          src = ./.;

          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [
            "--package"
            "guardian-cli"
          ];

          # The test suite contains a live Podman integration test.
          doCheck = false;

          nativeBuildInputs = [ pkgs.makeWrapper ];
          # installPhase = ''
          #   install -Dm755 target/release/guardian $out/bin/guardian
          # '';
          postInstall = ''
            wrapProgram "$out/bin/guardian" \
              --prefix PATH : "${pkgs.lib.makeBinPath runtimeDependencies}"
          '';

          meta = {
            description = "Secure, auditable computing environment for AI agents";
            mainProgram = "guardian";
            platforms = pkgs.lib.platforms.linux;
          };
        };
      in
      {
        packages = {
          default = guardian-cli;
          inherit guardian-cli;
        };

        devShells.default =
          with pkgs;
          mkShell {
            buildInputs = [
              openssl
              pkg-config
              eza
              fd
              rust
            ]
            ++ runtimeDependencies;

            shellHook = ''
              alias ls=eza
              alias find=fd
            '';
          };
      }
    );
}
