{ config, lib, pkgs, ... }:
let
  cfg = config.services.secret-broker;
  inherit (import ./common.nix { inherit lib pkgs cfg; })
    enabledProfiles
    acfg
    pamMethods
    fido2Enabled
    configFile
    ;
  auditCfg = cfg.audit;

  # The broker allows exactly one dialog binary. Home Manager builds its own
  # copy (a different store path) and is refused, so no approval popup appears.
  # This root-owned symlink is the path the broker trusts. It is resolved on
  # every registration. The user service execs it.
  prompterLink = "/run/secret-broker/prompter";
in
{
  imports = [ ./options.nix ];

  config = lib.mkIf cfg.enable {
    users.users = {
      agent-secrets = {
        isSystemUser = true;
        group = "agent-secrets";
        home = "/var/lib/secret-broker";
        description = "secret-broker daemon";
      };
    }
    // lib.mapAttrs' (
      name: _:
      lib.nameValuePair "sb-${name}" {
        isSystemUser = true;
        group = "sb-${name}";
        home = "/var/lib/secret-broker/home/${name}";
        createHome = false;
        description = "secret-broker profile ${name}";
      }
    ) enabledProfiles;
    users.groups = {
      agent-secrets = { };
      ${cfg.group}.members = cfg.users;
    }
    // lib.mapAttrs' (name: _: lib.nameValuePair "sb-${name}" { }) enabledProfiles;

    environment.systemPackages = [ cfg.package ];
    # `secret-broker log` reads the file directly (group read).
    environment.variables.SECRET_BROKER_AUDIT_DIR = lib.mkIf auditCfg.enable auditCfg.directory;

    # Schema default is the dialog's store path. That path changes whenever
    # home-manager rebuilds the dialog, and the broker then refuses it.
    services.secret-broker.approval.prompterExe = lib.mkDefault prompterLink;

    systemd.tmpfiles.rules =
      [
        # Root-owned. The user service execs the symlink; the accounts that
        # talk to the broker must not be able to replace it.
        "d /run/secret-broker 0755 root root - -"
        "L+ ${prompterLink} - - - - ${cfg.dialogPackage}/bin/secret-broker-dialog"
        # Traverse-only state dir so sb-* can reach their home, not list siblings
        # or open auth/. The broker has no CAP_CHOWN; these directories must
        # already be owned correctly. `z` fixes a leftover 0700 from older units.
        "d /var/lib/secret-broker 0711 agent-secrets agent-secrets - -"
        "z /var/lib/secret-broker 0711 agent-secrets agent-secrets - -"
        "d /var/lib/secret-broker/auth 0700 agent-secrets agent-secrets - -"
        "z /var/lib/secret-broker/auth 0700 agent-secrets agent-secrets - -"
        "d /var/lib/secret-broker/home 0711 agent-secrets agent-secrets - -"
        "z /var/lib/secret-broker/home 0711 agent-secrets agent-secrets - -"
      ]
      ++ lib.concatLists (
        lib.mapAttrsToList (name: _: [
          "d /var/lib/secret-broker/home/${name} 0700 sb-${name} sb-${name} - -"
          "z /var/lib/secret-broker/home/${name} 0700 sb-${name} sb-${name} - -"
        ]) enabledProfiles
      )
      ++ lib.optionals auditCfg.enable [
        "d ${auditCfg.directory} 2750 agent-secrets ${cfg.group} - -"
        "z ${auditCfg.directory}/audit.jsonl 0640 agent-secrets ${cfg.group} - -"
      ];

    systemd.sockets.secret-broker = {
      description = "secret-broker socket";
      wantedBy = [ "sockets.target" ];
      # fd 3: full socket. fd 4: restricted socket for ai-run sandboxes (run
      # profiles, status, lock; never unlock/approve/set-pin/dialog).
      listenStreams = [
        "/run/secret-broker/broker.sock"
        "/run/secret-broker/agent.sock"
      ];
      socketConfig = {
        SocketUser = "root";
        SocketGroup = cfg.group;
        SocketMode = "0660";
        DirectoryMode = "0755";
        RemoveOnStop = true;
      };
    };

    systemd.services.secret-broker = {
      description = "secret-broker: run allowlisted commands with secrets";
      requires = [ "secret-broker.socket" ];
      after = [ "secret-broker.socket" ];
      restartTriggers = [ configFile ];
      serviceConfig = {
        ExecStart = "${cfg.package}/bin/secret-broker daemon --config ${configFile}";
        Environment = "SECRET_BROKER_NONDUMP_SO=${cfg.package}/lib/libsb_nondump.so";
        User = "agent-secrets";
        Group = "agent-secrets";
        StateDirectory = "secret-broker";
        # 0711: sb-* can traverse to home/<profile>, not list or read auth/.
        StateDirectoryMode = "0711";
        UMask = "0077";
        KillMode = "control-group";
        Restart = "on-failure";

        # Secrets live only in this process' memory.
        LimitCORE = 0;
        LimitMEMLOCK = "64M";
        NoNewPrivileges = true;
        # Ambient so the proc/exec helpers inherit them; the daemon drops
        # every capability before it serves (secrets stay in an unprivileged
        # process). SETUID/SETGID live only in exec-helper.
        CapabilityBoundingSet = lib.concatStringsSep " " (
          [
            "CAP_SETUID"
            "CAP_SETGID"
            "CAP_KILL"
          ]
          ++ lib.optionals cfg.callerDetails [ "CAP_SYS_PTRACE" ]
        );
        AmbientCapabilities = lib.concatStringsSep " " (
          [
            "CAP_SETUID"
            "CAP_SETGID"
            "CAP_KILL"
          ]
          ++ lib.optionals cfg.callerDetails [ "CAP_SYS_PTRACE" ]
        );
        PrivateTmp = true;
        # FIDO2 keys are /dev/hidraw*: only those, through the device cgroup.
        PrivateDevices = !fido2Enabled;
        DevicePolicy = "closed";
        DeviceAllow = lib.optionals fido2Enabled [ "char-hidraw rw" ];
        ProtectSystem = "strict";
        ProtectHome = true;
        ProtectProc = "invisible";
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        RestrictSUIDSGID = true;
        RestrictRealtime = true;
        RestrictNamespaces = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = cfg.memoryDenyWriteExecute;
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" "prctl" "~ptrace process_vm_readv process_vm_writev" ];
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" "AF_NETLINK" ];
        KeyringMode = "private";
        RemoveIPC = true;
        ReadWritePaths = lib.optionals auditCfg.enable [ "-${auditCfg.directory}" ];
      } // cfg.serviceConfig;
    };

    assertions = [
      {
        assertion = lib.all (m: m.service != "" && !(lib.hasInfix "/" m.service)) (lib.attrValues pamMethods);
        message = "services.secret-broker.approval.pam: invalid service name";
      }
    ];

    # Point the link at this generation before the broker restarts, and
    # restart a running user dialog so it is not still the previous binary.
    system.activationScripts.secret-broker-prompter = {
      deps = [ "etc" "users" ];
      text = ''
        mkdir -p /run/secret-broker
        ln -sfn ${lib.escapeShellArg "${cfg.dialogPackage}/bin/secret-broker-dialog"} ${prompterLink}
        target=$(readlink -f ${prompterLink} 2>/dev/null || true)
        stamp=/var/lib/secret-broker/prompter-target
        prev=
        if [ -f "$stamp" ]; then prev=$(cat "$stamp"); fi
        if [ -n "$target" ] && [ "$target" != "$prev" ]; then
          mkdir -p /var/lib/secret-broker
          printf '%s\n' "$target" > "$stamp"
          chmod 644 "$stamp"
          ${lib.concatMapStrings (u: ''
            uid=$(id -u ${lib.escapeShellArg u} 2>/dev/null || true)
            if [ -n "$uid" ] && [ -S "/run/user/$uid/systemd/private" ]; then
              XDG_RUNTIME_DIR="/run/user/$uid" ${pkgs.systemd}/bin/systemctl --user --machine=${lib.escapeShellArg "${u}@"} try-restart secret-broker-dialog.service || true
            fi
          '') cfg.users}
        fi
      '';
    };

    # Security keys: give the broker's group access next to systemd's uaccess
    # ACL (your desktop session keeps access through the ACL).
    services.udev.extraRules = lib.mkIf fido2Enabled ''
      ACTION=="add|change", SUBSYSTEM=="hidraw", ENV{ID_FIDO_TOKEN}=="1", GROUP="agent-secrets", MODE="0660"
    '';

    security.pam.services = lib.mapAttrs' (_: m: lib.nameValuePair m.service { inherit (m) text; })
      (lib.filterAttrs (_: m: m.text != null) pamMethods);

    services.fprintd.enable = lib.mkIf acfg.fingerprint.enable (lib.mkDefault true);

    # pam_fprintd in the broker's helper verifies *your* finger on behalf of
    # agent-secrets.
    security.polkit.extraConfig = lib.mkIf acfg.fingerprint.enable ''
      polkit.addRule(function(action, subject) {
        if ((action.id == "net.reactivated.fprint.device.verify" ||
             action.id == "net.reactivated.fprint.device.setusername") &&
            subject.user == "agent-secrets") {
          return polkit.Result.YES;
        }
      });
    '';
  };
}
