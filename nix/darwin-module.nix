# nix-darwin module: secret-broker as a launchd daemon.
#
# Same `services.secret-broker` options as the NixOS module (nix/options.nix).
# macOS has no capabilities, so the daemon starts as root, starts its exec
# helper (which keeps root only to switch to the sb-<profile> users), then
# drops to `agent-secrets` (`--drop-to`) before it binds the sockets or holds
# any secret. Running it as yourself (a LaunchAgent) would not protect
# anything against an agent running as you.
#
# Users and groups get static ids (nix-darwin needs them) from a documented
# block: 410-429 by default (395-400 are Apple's com.apple.access_* groups,
# nixbld is 350):
#   410  user + group agent-secrets
#   411  group secret-broker (the users allowed to connect)
#   412+ user + group sb-<profile> (sorted by name, or `profiles.<name>.uid`)
# Pin `profiles.<name>.uid` once you rely on a profile, so adding another
# profile never renumbers it.
{ config, lib, pkgs, ... }:
let
  cfg = config.services.secret-broker;
  dcfg = cfg.darwin;
  inherit (lib) mkOption mkIf types;
  inherit (import ./common.nix { inherit lib pkgs cfg; })
    enabledProfiles
    acfg
    configFile
    ;
  auditCfg = cfg.audit;

  runDir = "/var/run/secret-broker";
  stateDir = "/var/lib/secret-broker";
  brokerUser = "agent-secrets";

  profileNames = lib.attrNames enabledProfiles;
  indexOf = name: lib.lists.findFirstIndex (n: n == name) 0 profileNames;
  profileId = name: p: if p.uid != null then p.uid else dcfg.firstProfileId + indexOf name;
  profileIds = lib.mapAttrs profileId enabledProfiles;
  allIds = [ dcfg.brokerId dcfg.groupId ] ++ lib.attrValues profileIds;

  # mkdir/chown/chmod by numeric id: right after `dscl` created the users,
  # name lookups may still miss.
  dirs = ''
    sb_dir() { /bin/mkdir -p "$4" && /usr/sbin/chown "$2:$3" "$4" && /bin/chmod "$1" "$4"; }
    sb_dir 0711 ${toString dcfg.brokerId} ${toString dcfg.brokerId} ${stateDir}
    sb_dir 0700 ${toString dcfg.brokerId} ${toString dcfg.brokerId} ${stateDir}/auth
    sb_dir 0711 ${toString dcfg.brokerId} ${toString dcfg.brokerId} ${stateDir}/home
    ${lib.concatStringsSep "\n" (
      lib.mapAttrsToList (
        name: id: "sb_dir 0700 ${toString id} ${toString id} ${stateDir}/home/${name}"
      ) profileIds
    )}
    # Sockets: only the broker user and the secret-broker group can enter.
    # BSD gives new files the directory's group; the daemon's umask 0117
    # makes them 0660.
    sb_dir 2770 ${toString dcfg.brokerId} ${toString dcfg.groupId} ${runDir}
    ${lib.optionalString auditCfg.enable ''
      sb_dir 2750 ${toString dcfg.brokerId} ${toString dcfg.groupId} ${auditCfg.directory}
      if [ -e ${auditCfg.directory}/audit.jsonl ]; then
        /usr/sbin/chown ${toString dcfg.brokerId}:${toString dcfg.groupId} ${auditCfg.directory}/audit.jsonl
        /bin/chmod 0640 ${auditCfg.directory}/audit.jsonl
      fi
    ''}
  '';

  # /var/run is emptied at boot, so launchd recreates the directories (as
  # root) before every start, then the daemon drops to agent-secrets.
  start = pkgs.writeShellScript "secret-broker-start" ''
    set -eu
    ${dirs}
    exec ${cfg.package}/bin/secret-broker daemon \
      --config ${configFile} \
      --socket ${runDir}/broker.sock \
      --agent-socket ${runDir}/agent.sock \
      --drop-to ${brokerUser}
  '';
in
{
  imports = [ ./options.nix ];

  options.services.secret-broker = {
    profiles = mkOption {
      type = types.attrsOf (
        types.submodule (
          { name, ... }:
          {
            options.uid = mkOption {
              type = types.nullOr types.ints.positive;
              default = null;
              description = ''
                macOS: uid and gid of `sb-${name}`. null: the next free id
                after `darwin.firstProfileId`, by profile name. Pin it once
                the profile is in use.
              '';
            };
          }
        )
      );
    };
    darwin = {
      brokerId = mkOption {
        type = types.ints.positive;
        default = 410;
        description = "uid and gid of `agent-secrets`.";
      };
      groupId = mkOption {
        type = types.ints.positive;
        default = 411;
        description = "gid of `services.secret-broker.group`.";
      };
      firstProfileId = mkOption {
        type = types.ints.positive;
        default = 412;
        description = "First uid/gid for `sb-<profile>` users without an explicit `uid`.";
      };
      logFile = mkOption {
        type = types.str;
        default = "/var/log/secret-broker.log";
        description = "The daemon's stderr (startup messages, warnings; never secret values).";
      };
    };
  };

  config = mkIf cfg.enable {
    # macOS defaults: no journald, no Wayland approval dialog. The prompter
    # path matches no binary, so nothing can register as the approval
    # dialog (null would let any process); approve with `secret-broker
    # unlock` in a terminal.
    services.secret-broker = {
      audit.journal = lib.mkDefault false;
      approval.prompterExe = lib.mkDefault "/var/empty/secret-broker-dialog-unsupported-on-macos";
    };

    assertions = [
      {
        assertion = !acfg.fingerprint.enable;
        message = "services.secret-broker.approval.fingerprint is fprintd-based (Linux only); use a PIN or a FIDO2 key on macOS.";
      }
      {
        assertion = lib.all (m: m.text == null) (lib.attrValues acfg.pam);
        message = "services.secret-broker.approval.pam.<name>.text is not supported on macOS: point `service` at an existing /etc/pam.d file.";
      }
      {
        assertion = lib.length (lib.unique allIds) == lib.length allIds;
        message = "services.secret-broker: uid/gid clash between agent-secrets (${toString dcfg.brokerId}), the group (${toString dcfg.groupId}) and the profile users (${
          lib.concatStringsSep ", " (lib.mapAttrsToList (n: id: "sb-${n}=${toString id}") profileIds)
        }).";
      }
      {
        assertion = !(lib.elem cfg.group ([ brokerUser ] ++ map (n: "sb-${n}") profileNames));
        message = "services.secret-broker.group must not be the broker's or a profile's own group.";
      }
    ];

    users.users = {
      ${brokerUser} = {
        uid = dcfg.brokerId;
        gid = dcfg.brokerId;
        home = stateDir;
        createHome = false;
        isHidden = true;
        description = "secret-broker daemon";
      };
    }
    // lib.mapAttrs' (
      name: id:
      lib.nameValuePair "sb-${name}" {
        uid = id;
        gid = id;
        home = "${stateDir}/home/${name}";
        createHome = false;
        isHidden = true;
        description = "secret-broker profile ${name}";
      }
    ) profileIds;

    users.groups = {
      ${brokerUser} = {
        gid = dcfg.brokerId;
        description = "secret-broker daemon";
      };
      ${cfg.group} = {
        gid = dcfg.groupId;
        members = cfg.users;
        description = "users allowed to talk to secret-broker";
      };
    }
    // lib.mapAttrs' (
      name: id:
      lib.nameValuePair "sb-${name}" {
        gid = id;
        description = "secret-broker profile ${name}";
      }
    ) profileIds;

    users.knownUsers = [ brokerUser ] ++ map (n: "sb-${n}") profileNames;
    users.knownGroups = [ brokerUser cfg.group ] ++ map (n: "sb-${n}") profileNames;

    # Right after nix-darwin creates the users, before launchd (re)starts
    # the daemon.
    system.activationScripts.users.text = lib.mkAfter ''
      echo "setting up secret-broker directories..." >&2
      ${dirs}
    '';

    environment.systemPackages = [ cfg.package ];
    # `secret-broker log` reads the file directly (group read).
    environment.variables.SECRET_BROKER_AUDIT_DIR = mkIf auditCfg.enable auditCfg.directory;

    launchd.daemons.secret-broker.serviceConfig = {
      Label = "org.nixos.secret-broker";
      ProgramArguments = [ "${start}" ];
      RunAtLoad = true;
      KeepAlive = true;
      ThrottleInterval = 10;
      # Root only until the daemon drops to agent-secrets (see header).
      Umask = 63; # 0077
      SoftResourceLimits.Core = 0;
      HardResourceLimits.Core = 0;
      StandardErrorPath = dcfg.logFile;
      EnvironmentVariables = {
        PATH = "/usr/bin:/bin:/usr/sbin:/sbin";
      };
    };
  };
}
