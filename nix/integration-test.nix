{ package, pkgs }:

let
  secret = "YmluYXJ5LXRlc3Qtc2VjcmV0LTAxMjM0NTY3ODk=";
  config = pkgs.writeText "ddns-gateway.json" ''
    {
      "zones": ["example.com."],
      "tsigs": {
        "binary-key": {
          "secret": "${secret}",
          "algorithm": "hmac-sha256."
        }
      },
      "rules": [
        {
          "key": "binary-key",
          "name": "host.example.com.",
          "type": ["A"],
          "action": ["add"]
        }
      ]
    }
  '';
in
pkgs.testers.runNixOSTest {
  name = "ddns-gateway";

  containers.gateway =
    { pkgs, ... }:
    {
      environment.systemPackages = [ pkgs.bind ];

      systemd.services.ddns-gateway = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig = {
          DynamicUser = true;
          ExecStart = "${package}/bin/ddns-gateway -config ${config} -provider log -addr 127.0.0.1:8053";
        };
      };
    };

  testScript = ''
    def update(ip, options=""):
        return (
            "printf '%s\\n' "
            "'server 127.0.0.1 8053' "
            "'zone example.com' "
            f"'update add host.example.com 300 A {ip}' "
            "'send' "
            f"| nsupdate {options} -p 8053 "
            "-y hmac-sha256:binary-key:${secret}"
        )

    start_all()
    gateway.wait_for_unit("ddns-gateway.service")
    gateway.wait_for_open_port(8053)

    with subtest("authenticated UDP update"):
        gateway.succeed(update("192.0.2.10"))

    with subtest("authenticated TCP update"):
        gateway.succeed(update("192.0.2.11", "-v"))

    with subtest("unsigned update is rejected"):
        status, output = gateway.execute(
            "printf '%s\\n' "
            "'server 127.0.0.1 8053' "
            "'zone example.com' "
            "'update add host.example.com 300 A 192.0.2.20' "
            "'send' | nsupdate -p 8053"
        )
        assert status != 0, output
        gateway.wait_until_succeeds(
            "journalctl -u ddns-gateway.service | grep -F 'TSIG is required'"
        )

    with subtest("invalid startup arguments are rejected"):
        gateway.fail("${package}/bin/ddns-gateway -addr 127.0.0.1:0")
        gateway.succeed(
            "printf '%s' '{\"zones\":[\"example.com.\"],\"unknown\":true}'"
            " > /tmp/invalid.json"
        )
        gateway.fail(
            "${package}/bin/ddns-gateway "
            "-config /tmp/invalid.json -addr 127.0.0.1:0"
        )

    gateway.succeed(
        "journalctl -u ddns-gateway.service | "
        "grep -F 'Apply zone=\"example.com.\" operations=1'"
    )
  '';
}
