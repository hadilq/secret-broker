# Values derived from services.secret-broker that both service modules need:
# the daemon's JSON config and the enabled profiles / approval methods.
{ lib, pkgs, cfg }:
let
  enabledProfiles = lib.filterAttrs (_: p: p.enable) cfg.profiles;

  acfg = cfg.approval;

  fingerprintMethod = {
    service = "secret-broker-fingerprint";
    label = acfg.fingerprint.label;
    retries = acfg.fingerprint.retries;
    text = ''
      auth    required ${acfg.fingerprint.package}/lib/security/pam_fprintd.so max-tries=1 timeout=${toString acfg.fingerprint.timeout}
      account required pam_permit.so
    '';
  };

  pamMethods = acfg.pam // lib.optionalAttrs acfg.fingerprint.enable { fingerprint = fingerprintMethod; };

  fido2Enabled = acfg.fido2.credentials != [ ];

  configFile = pkgs.writeText "secret-broker.json" (builtins.toJSON {
    secrets_file = if builtins.isPath cfg.secretsFile then "${cfg.secretsFile}" else cfg.secretsFile;
    state_dir = "/var/lib/secret-broker";
    allowed_users = cfg.users;
    default_ttl_seconds = cfg.defaultTtl;
    max_ttl_seconds = cfg.maxTtl;
    redact_output = cfg.redactOutput;
    gpg_cache_limits = {
      default_cache_ttl = cfg.gpgCacheLimits.defaultCacheTtl;
      max_cache_ttl = cfg.gpgCacheLimits.maxCacheTtl;
    };
    profiles = lib.mapAttrs (name: p: {
      inherit (p) description command env allow deny;
      deny_tokens = p.denyTokens;
      allow_flags = p.allowFlags;
      fixed_args = p.fixedArgs;
      extra_env = p.extraEnv;
      path = lib.makeBinPath p.path;
      timeout_seconds = p.timeout;
      user = "sb-${name}";
    }) enabledProfiles;
    approval = {
      timeout_seconds = acfg.timeout;
      deny_cooldown_seconds = acfg.denyCooldown;
      sealed_max_seconds = acfg.sealedTimeout;
      prompter_exe = if acfg.prompterExe == null then "" else acfg.prompterExe;
      client_exe = if acfg.clientExe == null then "" else acfg.clientExe;
      pin = {
        inherit (acfg.pin) enable;
        min_length = acfg.pin.minLength;
        max_attempts = acfg.pin.maxAttempts;
        argon2_memory_kib = acfg.pin.argon2.memoryKiB;
        argon2_iterations = acfg.pin.argon2.iterations;
        argon2_parallelism = acfg.pin.argon2.parallelism;
      };
      fido2 = {
        rp_id = acfg.fido2.rpId;
        tools_dir = "${acfg.fido2.package}/bin";
        credentials = map (c: {
          inherit (c) name id type;
          public_key_file = "${pkgs.writeText "secret-broker-fido2-${c.name}.pem" c.publicKey}";
        }) acfg.fido2.credentials;
      };
      pam = lib.mapAttrsToList (name: m: {
        inherit name;
        inherit (m) service label retries;
      }) pamMethods;
    };
    audit = {
      inherit (cfg.audit) enable directory journal;
      max_file_bytes = cfg.audit.maxFileSize;
      keep_files = cfg.audit.keepFiles;
    };
  });
in
{
  inherit enabledProfiles acfg pamMethods fido2Enabled configFile;
}
