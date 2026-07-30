{
  description = "TSIG-authenticated RFC 2136 gateway";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "aarch64-linux"
        "x86_64-linux"
      ];
      eachSystem = nixpkgs.lib.genAttrs systems;
      pkgsFor = system: import nixpkgs { inherit system; };
      packageFor =
        pkgs:
        pkgs.buildGoModule {
          pname = "ddns-gateway";
          version = "0.1.0";
          src = nixpkgs.lib.fileset.toSource {
            root = ./.;
            fileset = nixpkgs.lib.fileset.gitTracked ./.;
          };
          vendorHash = "sha256-ptzwUZxI6xbimHcMfUR6KG+xRLkeXp0E3liWOH5CuAk=";
          meta = {
            description = "TSIG-authenticated RFC 2136 gateway";
            homepage = "https://github.com/Skyb0rg007/ddns-gateway";
            license = nixpkgs.lib.licenses.bsd3;
            mainProgram = "ddns-gateway";
          };
        };
    in
    {
      packages = eachSystem (
        system:
        let
          package = packageFor (pkgsFor system);
        in
        {
          default = package;
          ddns-gateway = package;
        }
      );

      apps = eachSystem (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/ddns-gateway";
          meta.description = "Run ddns-gateway";
        };
      });

      devShells = eachSystem (
        system:
        let
          pkgs = pkgsFor system;
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              go
              just
              nixfmt
              treefmt
            ];
          };
        }
      );

      formatter = eachSystem (system: (pkgsFor system).nixfmt);

      checks = eachSystem (
        system:
        let
          pkgs = pkgsFor system;
          package = packageFor pkgs;
        in
        {
          inherit package;
          integration = import ./nix/integration-test.nix {
            inherit package pkgs;
          };
        }
      );
    };
}
