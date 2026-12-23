{
  description = "Nix flake for rbw-enhanced fork";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs?ref=nixpkgs-unstable";
    utils.url = "github:numtide/flake-utils";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      utils,
      rust-overlay,
      ...
    }:
    utils.lib.eachDefaultSystem (
      system:
      let
        overlays = [ (import rust-overlay) ];
        pkgs = import nixpkgs {
          inherit system overlays;
        };
        rust = pkgs.rust-bin.stable.latest.default;
      in
      {
        packages = {
          default =
            let
              rustPlatform = pkgs.makeRustPlatform {
                cargo = rust;
                rustc = rust;
              };
            in
            rustPlatform.buildRustPackage {
              name = "rbw-enhanced";
              src = ./.;
              cargoLock = {
                lockFile = ./Cargo.lock;
              };
            };
        };
        devShells = {
          default =
            with pkgs;
            mkShell {
              buildInputs = [
                rust
                cargo-nextest
              ];

              shellHook = ''
                echo Entered Rust dev shell for project rbw-enhanced
              '';
            };
        };
      }
    );
}
