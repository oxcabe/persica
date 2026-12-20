{
  description = "Reproducible development environment, Crane build, and hermetic checks for Persica";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    crane.url = "github:ipetkov/crane";
    mr-boxington = {
      url = "github:jdx/mr-boxington";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
      crane,
      mr-boxington,
    }:
    let
      systems = [
        "aarch64-darwin"
        "x86_64-linux"
        "aarch64-linux"
      ];

      forAllSystems =
        f:
        nixpkgs.lib.genAttrs systems (
          system:
          f (
            import nixpkgs {
              inherit system;
              overlays = [ rust-overlay.overlays.default ];
            }
          )
        );

      workspaceVersion = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;

      toolchainComponents =
        (builtins.fromTOML (builtins.readFile ./rust-toolchain.toml)).toolchain.components;

      mkRustToolchain = pkgs: pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;

      mkRustToolchainIde =
        pkgs:
        (mkRustToolchain pkgs).override {
          extensions = toolchainComponents ++ [
            "rust-src"
            "rust-analyzer"
          ];
        };

      mkCraneEnv =
        pkgs:
        let
          craneLib = (crane.mkLib pkgs).overrideToolchain (
            p: p.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml
          );
          pname = "persica";
          version = workspaceVersion;
          cargoVendorDir = craneLib.vendorCargoDeps { cargoLock = ./Cargo.lock; };

          buildFileset = pkgs.lib.fileset.unions [
            ./Cargo.toml
            ./Cargo.lock
            ./.cargo/config.toml
            ./crates
          ];

          buildSrc = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = buildFileset;
          };

          testSrc = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              buildFileset
              ./clippy.toml
              ./.config/nextest.toml
              ./config
              ./fixtures
            ];
          };

          denySrc = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              buildFileset
              ./deny.toml
            ];
          };

          commonArgs = {
            inherit pname version cargoVendorDir;
            src = buildSrc;
            strictDeps = true;
            cargoExtraArgs = "--locked --workspace";
          };

          cargoArtifacts = craneLib.buildDepsOnly commonArgs;

          persica = craneLib.buildPackage (
            commonArgs
            // {
              inherit cargoArtifacts;
              cargoExtraArgs = "--locked -p persica-server --bin persica";
              doCheck = false;
              meta = {
                description = "Pure-Rust OAuth 2.1 and OpenID Connect identity and access management server";
                license = pkgs.lib.licenses.asl20;
                mainProgram = "persica";
              };
            }
          );

          xtask = craneLib.buildPackage (
            commonArgs
            // {
              inherit cargoArtifacts;
              pname = "persica-xtask";
              cargoExtraArgs = "--locked -p xtask --bin xtask";
              doCheck = false;
            }
          );
        in
        {
          inherit
            craneLib
            pname
            version
            cargoVendorDir
            buildSrc
            testSrc
            denySrc
            commonArgs
            cargoArtifacts
            persica
            xtask
            ;
        };

      mkMbxPackage = pkgs: mr-boxington.packages.${pkgs.stdenv.hostPlatform.system}.mbx;

      processTools = pkgs: pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.procps ];

      commonTools =
        pkgs:
        (with pkgs; [
          postgresql_18
          prometheus
          prometheus.cli
          opentelemetry-collector
          openssl
          curl
          jq
          grpcurl
          nodejs
          kubectl
          protobuf
          python3
          cargo-nextest
          cargo-deny
          cargo-audit
          cargo-sweep
          gitleaks
          nixfmt
        ])
        ++ processTools pkgs
        ++ [ (mkMbxPackage pkgs) ];

      mkApp =
        pkgs:
        {
          name,
          description,
          runtimeInputs,
          text,
        }:
        let
          program = pkgs.writeShellApplication {
            inherit name runtimeInputs text;
          };
        in
        {
          type = "app";
          program = "${program}/bin/${name}";
          meta.description = description;
        };
    in
    {
      formatter = forAllSystems (
        pkgs:
        pkgs.writeShellApplication {
          name = "nixfmt-repo";
          runtimeInputs = [ pkgs.nixfmt ];
          text = ''
            has_path=0
            for arg in "$@"; do
              case "$arg" in
                -*) ;;
                *) has_path=1 ;;
              esac
            done
            if [ "$has_path" -eq 0 ]; then
              exec nixfmt "$@" flake.nix
            fi
            exec nixfmt "$@"
          '';
        }
      );

      packages = forAllSystems (
        pkgs:
        let
          env = mkCraneEnv pkgs;
          persica = env.persica;
          persica-oci = pkgs.dockerTools.buildLayeredImage {
            name = "persica";
            tag = "latest";
            contents = [
              persica
              pkgs.cacert
            ];
            enableFakechroot = true;
            fakeRootCommands = ''
              mkdir -p ./var/lib/persica
              chown 65532:65532 ./var/lib/persica
              chmod 0700 ./var/lib/persica
            '';
            config = {
              Entrypoint = [ "${persica}/bin/persica" ];
              Env = [ "PATH=/bin" ];
              Cmd = [ "--help" ];
              ExposedPorts = {
                "8080/tcp" = { };
                "8443/tcp" = { };
              };
              User = "65532:65532";
              WorkingDir = "/var/lib/persica";
            };
          };
        in
        {
          inherit persica;
          xtask = env.xtask;
          default = persica;
        }
        // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          inherit persica-oci;
        }
      );

      devShells = forAllSystems (
        pkgs:
        let
          rustToolchain = mkRustToolchain pkgs;
          rustToolchainIde = mkRustToolchainIde pkgs;
          mbxPackage = mkMbxPackage pkgs;
          mbxShellHook = ''
            export PATH="${mbxPackage}/libexec/mbx:$PATH"
          '';
          default = pkgs.mkShell {
            packages = [ rustToolchain ] ++ commonTools pkgs;
            shellHook = mbxShellHook;
          };
        in
        {
          inherit default;

          browser =
            let
              # Only the unmodified Mozilla build has the macOS passkey entitlement.
              # Limit the exception for its distribution terms to this shell.
              macFirefox =
                (import nixpkgs {
                  inherit (pkgs.stdenv.hostPlatform) system;
                  config.allowUnfreePredicate = pkg: pkg.pname == "firefox-bin-unwrapped";
                }).firefox-bin-unwrapped;
            in
            pkgs.mkShell {
              inputsFrom = [ default ];
              packages = [ pkgs.nss.tools ];
              PERSICA_FIREFOX =
                if pkgs.stdenv.hostPlatform.isDarwin then
                  "${macFirefox}/Applications/Firefox.app/Contents/MacOS/firefox"
                else
                  "${pkgs.firefox}/bin/firefox";
            };

          ide = pkgs.mkShell {
            packages = [ rustToolchainIde ] ++ commonTools pkgs;
            RUST_SRC_PATH = "${rustToolchainIde}/lib/rustlib/src/rust/library";
            shellHook = mbxShellHook;
          };
        }
      );

      checks = forAllSystems (
        pkgs:
        let
          env = mkCraneEnv pkgs;
          flakeSrc = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = ./flake.nix;
          };
        in
        {
          nixfmt = pkgs.runCommand "check-nixfmt" { nativeBuildInputs = [ pkgs.nixfmt ]; } ''
            nixfmt --check ${flakeSrc}/flake.nix
            touch "$out"
          '';

          fmt = env.craneLib.cargoFmt {
            inherit (env) pname version;
            src = env.buildSrc;
            cargoExtraArgs = "--all";
            doInstallCargoArtifacts = false;
          };

          clippy = env.craneLib.cargoClippy (
            env.commonArgs
            // {
              inherit (env) cargoArtifacts;
              src = env.testSrc;
              cargoClippyExtraArgs = "--all-targets -- -D warnings";
              doInstallCargoArtifacts = false;
            }
          );

          rustdoc = env.craneLib.cargoDoc (
            env.commonArgs
            // {
              inherit (env) cargoArtifacts;
              RUSTDOCFLAGS = "-D warnings";
            }
          );

          nextest = env.craneLib.cargoNextest (
            env.commonArgs
            // {
              inherit (env) cargoArtifacts;
              src = env.testSrc;
              cargoNextestExtraArgs = "--profile ci";
              doInstallCargoArtifacts = false;
            }
          );

          doctest = env.craneLib.cargoDocTest (
            env.commonArgs
            // {
              inherit (env) cargoArtifacts;
              src = env.testSrc;
              doInstallCargoArtifacts = false;
            }
          );

          # cargo-deny 0.21.0 reports false-positive `unused-workspace-dependency`
          # errors when Cargo source replacement (`replace-with`) vendors crates-io.
          # Keep `unused = "deny"` strict in `cargo xtask gate` and allow only
          # that single false positive under Nix vendoring.
          deny = env.craneLib.cargoDeny {
            inherit (env) pname version cargoVendorDir;
            src = env.denySrc;
            cargoDenyExtraArgs = "--locked --offline";
            cargoDenyChecks = "-A unused-workspace-dependency bans licenses sources";
          };

          gate-deps = env.craneLib.mkCargoDerivation {
            inherit (env) pname version cargoVendorDir;
            pnameSuffix = "-gate-deps";
            src = env.buildSrc;
            cargoArtifacts = null;
            doInstallCargoArtifacts = false;
            doCheck = false;
            CARGO_NET_OFFLINE = "true";
            nativeBuildInputs = [ env.xtask ];
            buildPhaseCargoCommand = "xtask gate-deps --root .";
          };

          docs = pkgs.runCommand "check-docs" { nativeBuildInputs = [ env.xtask ]; } ''
            xtask docs --root ${self}
            touch "$out"
          '';
        }
      );

      apps = forAllSystems (
        pkgs:
        let
          rustToolchain = mkRustToolchain pkgs;
          verificationTools = [
            rustToolchain
            pkgs.cargo-nextest
            pkgs.cargo-deny
            pkgs.postgresql_18
            pkgs.opentelemetry-collector
            pkgs.prometheus
            pkgs.prometheus.cli
            pkgs.openssl
            pkgs.grpcurl
            pkgs.protobuf
            pkgs.nodejs
            pkgs.kubectl
          ]
          ++ processTools pkgs;
          xtaskGuard = name: ''
            if [ ! -f Cargo.toml ] || [ ! -d crates/xtask ]; then
              printf '%s: FAILED: run this command from the repository root\n' "${name}" >&2
              exit 1
            fi
          '';
        in
        {
          gate = mkApp pkgs {
            name = "persica-gate";
            description = "Run fmt, clippy, rustdoc, tests, offline cargo-deny, gate-deps, and docs via cargo xtask gate";
            runtimeInputs = [
              rustToolchain
              pkgs.cargo-nextest
              pkgs.cargo-deny
            ];
            text = ''
              ${xtaskGuard "persica-gate"}
              exec cargo xtask gate "$@"
            '';
          };

          verify-all = mkApp pkgs {
            name = "persica-verify-all";
            description = "Run all per-change gates, PostgreSQL suites, external interop, cloud-scale, packaging, load, and fuzz checks";
            runtimeInputs = verificationTools;
            text = ''
              ${xtaskGuard "persica-verify-all"}
              exec cargo xtask verify-all "$@"
            '';
          };

          verify-evidence = mkApp pkgs {
            name = "persica-verify-evidence";
            description = "Alias for verify-all running all pure-Rust xtask verification suites";
            runtimeInputs = verificationTools;
            text = ''
              ${xtaskGuard "persica-verify-evidence"}
              exec cargo xtask verify-all "$@"
            '';
          };

          verify-postgres = mkApp pkgs {
            name = "persica-verify-postgres";
            description = "Run all PostgreSQL 18 conformance, persistence, replica, MFA, workload, and MCP suites";
            runtimeInputs = [
              rustToolchain
              pkgs.cargo-nextest
              pkgs.postgresql_18
            ]
            ++ processTools pkgs;
            text = ''
              ${xtaskGuard "persica-verify-postgres"}
              exec cargo xtask verify-postgres "$@"
            '';
          };

          verify-interop = mkApp pkgs {
            name = "persica-verify-interop";
            description = "Check discovery, JWKS, OpenSSL, gRPC, Prometheus, and the browser client";
            runtimeInputs = [
              rustToolchain
              pkgs.openssl
              pkgs.grpcurl
              pkgs.protobuf
              pkgs.nodejs
              pkgs.prometheus
              pkgs.prometheus.cli
            ]
            ++ processTools pkgs;
            text = ''
              ${xtaskGuard "persica-verify-interop"}
              exec cargo xtask verify-interop "$@"
            '';
          };

          verify-cloud-scale = mkApp pkgs {
            name = "persica-verify-cloud-scale";
            description = "Run Kubernetes, PostgreSQL 18, reconciliation, rotation, branding, OTLP, and Prometheus checks";
            runtimeInputs = [
              rustToolchain
              pkgs.postgresql_18
              pkgs.opentelemetry-collector
              pkgs.prometheus
              pkgs.prometheus.cli
              pkgs.kubectl
              pkgs.openssl
            ]
            ++ processTools pkgs;
            text = ''
              ${xtaskGuard "persica-verify-cloud-scale"}
              exec cargo xtask verify-cloud-scale "$@"
            '';
          };

          check-package = mkApp pkgs {
            name = "persica-check-package";
            description = "Run crate publishability, offline cargo package, zero-C tree, and live TLS rotation checks";
            runtimeInputs = [ rustToolchain ] ++ processTools pkgs;
            text = ''
              ${xtaskGuard "persica-check-package"}
              exec cargo xtask package "$@"
            '';
          };

          check-fuzz = mkApp pkgs {
            name = "persica-check-fuzz";
            description = "Run parser property tests and regressions in persica-testkit and persica-server";
            runtimeInputs = [ rustToolchain ];
            text = ''
              ${xtaskGuard "persica-check-fuzz"}
              exec cargo xtask fuzz "$@"
            '';
          };

          check-load = mkApp pkgs {
            name = "persica-check-load";
            description = "Run release-mode TLS 1.3 and HTTP/2 load benchmarks";
            runtimeInputs = [
              rustToolchain
              pkgs.postgresql_18
            ]
            ++ processTools pkgs;
            text = ''
              ${xtaskGuard "persica-check-load"}
              exec cargo xtask load "$@"
            '';
          };

          check-release = mkApp pkgs {
            name = "persica-check-release";
            description = "Run gate-deps, cargo-deny, and cargo-audit release checks";
            runtimeInputs = [
              rustToolchain
              pkgs.cargo-deny
              pkgs.cargo-audit
            ];
            text = ''
              ${xtaskGuard "persica-check-release"}
              exec cargo xtask release "$@"
            '';
          };

          sweep = mkApp pkgs {
            name = "persica-sweep";
            description = "Prune stale Cargo build artifacts older than 7 days (or pass custom cargo-sweep flags)";
            runtimeInputs = [
              rustToolchain
              pkgs.cargo-sweep
            ];
            text = ''
              if [ ! -f Cargo.toml ]; then
                printf 'persica-sweep: FAILED: run this command from the repository root\n' >&2
                exit 1
              fi
              if [ "$#" -eq 0 ]; then
                exec cargo sweep --time 7
              fi
              exec cargo sweep "$@"
            '';
          };
        }
      );
    };
}
