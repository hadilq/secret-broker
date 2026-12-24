# Scan non-test Rust for calls that panic or exit. Initiation may still
# stop the process by returning an error; this fails the build when a halt
# is reachable after that.
{ runCommand, python3, lib }:
runCommand "secret-broker-no-halt"
  {
    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../src
        ../dialog/src
        ../scripts/no-halt.py
      ];
    };
  }
  ''
    ${python3}/bin/python3 $src/scripts/no-halt.py --self-test $src/src $src/dialog/src
    touch $out
  ''
