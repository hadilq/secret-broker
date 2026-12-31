# `<name>-grok` and `<name>-opencode` for one container.
#
# Grok keeps the socket name `name`, which is what the existing
# `<name>-grok` launchers use. OpenCode uses `name-opencode`, so both
# commands can run at the same time. Each command is one call to
# `mkAiEffectLocalCommand` or `mkAiEffectRemoteCommand`.
#
# The jail home is `/tmp/grok-home` when the root is a container
# filesystem. OpenCode's state directories are bind-mounted there from
# `homeDirectory`. Grok still uses only `~/.grok/auth.json`, which the
# launcher binds on its own. The caller passes the grok binary.
# OpenCode defaults to `pkgs.opencode`, and that package's closure is
# mounted so the dynamic binary can start.
{ lib, pkgs }:
let
  mkLocal = import ./ai-effect-local.nix { inherit lib pkgs; };
  mkRemote = import ./ai-effect-remote.nix { inherit lib pkgs; };
  jailHome = "/tmp/grok-home";
  opencodeDirs = [
    ".opencode"
    ".config/opencode"
    ".local/share/opencode"
    ".local/state/opencode"
    ".cache/opencode"
  ];
  abs = s: builtins.match "/.+" s != null && s != "/";
  opencodeBinds = homeDirectory:
    map (rel: {
      src = "${homeDirectory}/${rel}";
      dst = "${jailHome}/${rel}";
      create = true;
    }) opencodeDirs;
  harnesses =
    { homeDirectory, grok, opencode, opencodePackage }:
    [
      {
        id = "grok";
        bin = grok;
        runtimePaths = [ ];
        binds = [ ];
        effectName = name: name;
      }
      {
        id = "opencode";
        bin = opencode;
        runtimePaths = [ opencodePackage ];
        binds = opencodeBinds homeDirectory;
        effectName = name: "${name}-opencode";
      }
    ];
  checkCommon =
    { homeDirectory, grok, opencode, name }:
    assert lib.assertMsg (abs homeDirectory)
      "mkAiEffectHarnessCommands: homeDirectory must be an absolute path other than /";
    assert lib.assertMsg (abs grok) "mkAiEffectHarnessCommands: grok must be an absolute program";
    assert lib.assertMsg (abs opencode) "mkAiEffectHarnessCommands: opencode must be an absolute program";
    assert lib.assertMsg (builtins.match "[A-Za-z0-9._-]+" name != null)
      "mkAiEffectHarnessCommands: name must be a single path segment";
    true;
  one =
    mk: h: name: args:
    mk (
      args
      // {
        name = h.effectName name;
        harness = h.bin;
        commandName = "${name}-${h.id}";
        runtimePaths = h.runtimePaths;
        binds = h.binds;
      }
    );
in
{
  # A container on this machine. `runtime` is `podman` or `docker`.
  local =
    {
      package,
      homeDirectory,
      grok,
      opencode ? "${pkgs.opencode}/bin/opencode",
      opencodePackage ? pkgs.opencode,
      sftpServer,
      name,
      projectDir,
      container,
      directory,
      shell ? "/bin/sh",
      runtime ? "podman",
      user ? null,
      home ? null,
      forwardEnv ? [ ],
      prepare ? null,
    }:
    assert checkCommon { inherit homeDirectory grok opencode name; };
    assert lib.assertMsg (runtime == "podman" || runtime == "docker")
      "mkAiEffectHarnessCommands: runtime must be podman or docker";
    map (
      h:
      one mkLocal h name {
        inherit
          package
          projectDir
          runtime
          container
          directory
          shell
          user
          home
          forwardEnv
          prepare
          sftpServer
          ;
      }
    ) (harnesses { inherit homeDirectory grok opencode opencodePackage; });

  # A container that is already running on another machine.
  ssh =
    {
      package,
      homeDirectory,
      grok,
      opencode ? "${pkgs.opencode}/bin/opencode",
      opencodePackage ? pkgs.opencode,
      sftpServer,
      name,
      target,
      container,
      directory,
      shell ? "zsh",
      runtime ? "podman",
      connectTimeout ? 10,
    }:
    assert checkCommon { inherit homeDirectory grok opencode name; };
    assert lib.assertMsg (runtime == "podman" || runtime == "docker")
      "mkAiEffectSshHarnessCommands: runtime must be podman or docker";
    map (
      h:
      one mkRemote h name {
        inherit
          package
          target
          container
          directory
          shell
          runtime
          sftpServer
          connectTimeout
          ;
      }
    ) (harnesses { inherit homeDirectory grok opencode opencodePackage; });
}
