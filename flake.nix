{
  description = "secret-broker: let AI agents use secrets through allowlisted commands without reading them";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      # macOS: the broker, secret-run, ai-run (Seatbelt backend) and their
      # tests/clippy, plus darwinModules (launchd daemon). No dialog; see
      # "macOS" in README.md.
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      linuxOnly = pkgs: attrs: nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux attrs;
    in
    {
      packages = forAll (
        pkgs:
        rec {
          secret-broker = pkgs.callPackage ./nix/package.nix { };
          default = secret-broker;
        }
        // linuxOnly pkgs {
          secret-broker-dialog = pkgs.callPackage ./nix/dialog.nix { };
        }
      );

      overlays.default = final: _prev: {
        secret-broker = final.callPackage ./nix/package.nix { };
        secret-broker-dialog = final.callPackage ./nix/dialog.nix { };
      };

      nixosModules.default = ./nix/nixos-module.nix;
      nixosModules.secret-broker = ./nix/nixos-module.nix;
      darwinModules.default = ./nix/darwin-module.nix;
      darwinModules.secret-broker = ./nix/darwin-module.nix;
      homeManagerModules.default = ./nix/hm-module.nix;
      homeManagerModules.secret-broker = ./nix/hm-module.nix;

      # { lib, pkgs } -> { package, name, projectDir, harness, commandName, prefixScript, ... } -> script
      lib.mkAiEffectCommand = import ./nix/ai-effect-command.nix;
      # Local `<runtime> exec`. runtime is one command with podman/docker exec flags.
      lib.mkAiEffectLocalCommand = import ./nix/ai-effect-local.nix;
      # ssh + `<runtime> exec` for a container that is already running.
      lib.mkAiEffectRemoteCommand = import ./nix/ai-effect-remote.nix;
      # ssh to a directory. No container.
      lib.mkAiEffectSshCommand = import ./nix/ai-effect-ssh.nix;
      # The runtime is part of the name. A passed `runtime` attribute is dropped.
      lib.mkAiEffectPodmanCommand =
        { lib, pkgs }:
        args:
        import ./nix/ai-effect-local.nix { inherit lib pkgs; } (
          builtins.removeAttrs args [ "runtime" ] // { runtime = "podman"; }
        );
      lib.mkAiEffectDockerCommand =
        { lib, pkgs }:
        args:
        import ./nix/ai-effect-local.nix { inherit lib pkgs; } (
          builtins.removeAttrs args [ "runtime" ] // { runtime = "docker"; }
        );
      lib.mkAiEffectSshPodmanCommand =
        { lib, pkgs }:
        args:
        import ./nix/ai-effect-remote.nix { inherit lib pkgs; } (
          builtins.removeAttrs args [ "runtime" ] // { runtime = "podman"; }
        );
      lib.mkAiEffectSshDockerCommand =
        { lib, pkgs }:
        args:
        import ./nix/ai-effect-remote.nix { inherit lib pkgs; } (
          builtins.removeAttrs args [ "runtime" ] // { runtime = "docker"; }
        );
      # `<name>-grok` and `<name>-opencode` for one local container.
      lib.mkAiEffectHarnessCommands =
        { lib, pkgs }:
        (import ./nix/ai-effect-harnesses.nix { inherit lib pkgs; }).local;
      # `<name>-grok` and `<name>-opencode` for one remote container.
      lib.mkAiEffectSshHarnessCommands =
        { lib, pkgs }:
        (import ./nix/ai-effect-harnesses.nix { inherit lib pkgs; }).ssh;

      checks = forAll (
        pkgs:
        {
          package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
          clippy = pkgs.callPackage ./nix/clippy.nix {
            secret-broker = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
          };
          # Non-test code must not panic or exit after initiation.
          no-halt = pkgs.callPackage ./nix/no-halt.nix { };
        }
        // linuxOnly pkgs {
          dialog = self.packages.${pkgs.stdenv.hostPlatform.system}.secret-broker-dialog;
          vm = pkgs.testers.runNixOSTest (import ./nix/vm-test.nix { inherit self; });
        }
      );

      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages =
            with pkgs;
            [ cargo rustc clippy rustfmt rust-analyzer sops gnupg age jq pkg-config libfido2 ]
            ++ lib.optionals stdenv.hostPlatform.isLinux [ libxkbcommon linux-pam ]
            ++ lib.optionals stdenv.hostPlatform.isDarwin [ openpam ];
        };
      });

      # nix run .#release -- 0.3.0
      # Rewrites both crate versions, commits, and tags v0.3.0.
      # --dry-run writes nothing. --push sends the branch and the tag.
      apps = forAll (pkgs: {
        release = {
          type = "app";
          meta.description = "Bump the crate version, commit, and tag";
          program = pkgs.lib.getExe (
            pkgs.writeShellApplication {
              name = "secret-broker-release";
              runtimeInputs = [
                pkgs.git
                pkgs.gnupg
                pkgs.cargo
                pkgs.rustc
                pkgs.gawk
                pkgs.gnused
              ];
              text = ''
                exec bash ${./scripts/release.sh} "$@"
              '';
            }
          );
        };
      });

      formatter = forAll (pkgs: pkgs.nixfmt-tree);
    };
}
