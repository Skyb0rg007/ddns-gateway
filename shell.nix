{
  pkgs ? import <nixpkgs> { },
}:
pkgs.mkShell {
  packages = [
    pkgs.go
    pkgs.treefmt
    pkgs.nixfmt
    pkgs.just
    pkgs.squashfsTools
    pkgs.powershell
  ];
}
