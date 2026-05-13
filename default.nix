{ pkgs ? import <nixpkgs> {} }:
let
  inherit (pkgs) lib;
in
pkgs.buildGoModule {
  pname = "ddns-gateway";
  version = "0.1.0";
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.gitTracked ./.;
  };
  vendorHash = "sha256-J+ttv9Ptfoxg0rNmFS9jqLv5xbzCQy+7HfA2qOUloG0=";
  meta = {
    description = "Dynamic DNS Gateway";
    homepage = "https://github.com/Skyb0rg007/ddns-gateway";
    license = lib.licenses.bsd3;
    maintainers = [ "skye@soss.website" ];
  };
}
