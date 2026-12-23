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
              pname = "rbw-enhanced";
              version = (pkgs.lib.importTOML ./Cargo.toml).package.version;
              src = ./.;
              cargoLock = {
                lockFile = ./Cargo.lock;
              };

              nativeBuildInputs = [ pkgs.installShellFiles ];
              postInstall =
                pkgs.lib.optionalString (pkgs.stdenv.buildPlatform.canExecute pkgs.stdenv.hostPlatform)
                  ''
                    installShellCompletion --cmd rbw \
                      --bash <($out/bin/rbw gen-completions bash) \
                      --fish <($out/bin/rbw gen-completions fish) \
                      --zsh <($out/bin/rbw gen-completions zsh)
                  '';

              meta = {
                description = "Unofficial Bitwarden client: TUI, full editing, face/fingerprint/PIN unlock";
                homepage = "https://github.com/rylos/rbw";
                license = pkgs.lib.licenses.mit;
                mainProgram = "rbw";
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
