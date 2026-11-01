{
  description = "headscale - Open Source Tailscale Control server";

  # Pins live in .tack/pins.toml; `tack update` moves them. These placeholders
  # only let a plain flake `follows` a pin (manic-systems/tack#260).
  inputs = {
    empty = {
      url = "file+https://raw.githubusercontent.com/NixOS/nixpkgs/619c39f6eac5d1ed6b8f073a9414baf7034b2356/nixos/tests/empty-file";
      flake = false;
    };
    nixpkgs.follows = "empty";
    go.follows = "empty";
    flake-utils.follows = "empty";
  };

  outputs =
    { self, ... }@args:
    let
      inputs = (import ./.tack) {
        overrides = args.tackOverrides or { };
        flakeInputs = args;
      };
      inherit (inputs) nixpkgs flake-utils kranix;
      kn = kranix.lib;
      # The one build of headscale, on whichever nixpkgs it is given, so the
      # overlay, packages, module default and checks are one derivation.
      callApp = pkgs: kn.callGoApp pkgs inputs.go ./package.nix { };
    in
    {
      # NixOS module
      nixosModules = rec {
        # Defaults the package to this flake's: the pre-switch checks need
        # `headscale check`. Priority 1001 sits just below mkDefault, so a
        # user's mkDefault wins instead of conflicting. The host's pkgs, not
        # self.packages, so every system nixpkgs supports evaluates.
        headscale =
          { lib, pkgs, ... }:
          {
            # Dedupes importing it twice, directly and via testkit.
            key = "${toString ./flake.nix}#nixosModules.headscale";
            _file = "${toString ./flake.nix}#nixosModules.headscale";
            imports = [ ./nix/module.nix ];
            services.headscale.package = lib.mkOverride 1001 (callApp pkgs);
          };
        default = headscale;
        # Control node for NixOS VM tests of Tailscale clients, and a peer
        # that joins it; nix/README.md.
        testkit = import ./nix/testkit.nix self;
        testkit-peer = ./nix/testkit-peer.nix;
      };

      # Builds with the consumer's nixpkgs; only Go comes from this flake.
      overlays.default = final: _: {
        headscale = callApp final;
        hi = (callApp final).overrideAttrs {
          pname = "hi";
          subPackages = [ "cmd/hi" ];
          meta.mainProgram = "hi";
        };
      };
    }
    # Explicit: nixpkgs no longer evaluates x86_64-darwin, which
    # eachDefaultSystem still lists.
    // flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ] (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        headscale = callApp pkgs;
        debug-graph = pkgs.callPackage ./hscontrol/assets/debug-graph { };
        headscale-debug = headscale.overrideAttrs (old: {
          pname = "headscale-debug";
          tags = (old.tags or [ ]) ++ [ "headscale_debug" ];
          # Share vendoring without pulling the frontend into that derivation.
          goModules = headscale.goModules;
          postConfigure = (old.postConfigure or "") + ''
            install -m644 ${debug-graph}/elm.js hscontrol/assets/debug-graph/elm.js
          '';
        });
        devTools = kn.goDevTools common;
        golangci-lint = pkgs.callPackage ./nix/golangci-lint.nix {
          inherit (devTools) golangci-lint;
        };
        elmDeps = with pkgs; [
          elmPackages.elm
          elmPackages.elm-format
          elm2nix
          nixfmt
        ];
        buildDeps = with pkgs; [
          git
          devTools.go
          gnumake
        ];
        devDeps =
          with pkgs;
          buildDeps
          ++ elmDeps
          ++ [
            golangci-lint
            devTools.gofumpt
            devTools.gopls
            devTools.gotools
            # Generates tests by parsing Go, so it needs the pinned Go's parser.
            ((kn.goToolchain pkgs inputs.go).withGo gotests)
            golangci-lint-langserver
            gotestsum
            prettier
            nixfmt
            goreleaser
            nfpm

            gh
            gh-actions-lock
            tack
            zizmor
            ksh
            ko
            yq-go
            ripgrep
            postgresql

            # External clients exercised by the Tailscale-compatible v2 API
            # roundtrip tests (TestAPIv2). Binaries: tofu, tscli.
            opentofu
            tscli
            python3Packages.mdformat
            python3Packages.mdformat-footnote
            python3Packages.mdformat-frontmatter
            python3Packages.mdformat-mkdocs
            prek

            # lints the generated man page, docs/ref/headscale.1
            mandoc

            # 'dot' is needed for pprof graphs
            # go tool pprof -http=: <source>
            graphviz
          ]
          ++ lib.optionals pkgs.stdenv.hostPlatform.isLinux [ traceroute ];

        # Add entry to build a docker image with headscale
        # caveat: only works on Linux
        #
        # Usage:
        # nix build .#headscale-docker
        # docker load < result
        headscale-docker = pkgs.dockerTools.buildLayeredImage {
          name = "headscale";
          tag = headscale.version;
          # CA certificates for outbound HTTPS, such as the DERP map.
          contents = [
            headscale
            pkgs.cacert
          ];
          config.Entrypoint = [ (headscale + "/bin/headscale") ];
          config.Env = [ "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt" ];
        };

        # Go flake checks from the kranix library. CI gates on
        # `nix build .#checks.<system>.<name>`; the logic lives here, not in
        # bespoke workflow steps. Linux-only: parts of the tree are
        # Linux-specific and the pure unit subset is validated by CI.
        common = {
          inherit pkgs;
          root = ./.;
          pname = "headscale";
          inherit (headscale) version;
          vendorHash = (builtins.fromJSON (builtins.readFile ./flakehashes.json)).vendor.sri;
          goSource = inputs.go;
          package = headscale;
          # //go:embed targets and test-read files outside the default whitelist.
          embedDirs = [
            ./hscontrol/assets
            ./hscontrol/db/schema.sql
          ];
          extraSrc = [
            ./hscontrol/testdata
            ./hscontrol/config/testdata
            ./hscontrol/db/testdata
            ./hscontrol/policy/v2/testdata
            # The corpus of parser edge cases and the fuzz seeds; the lines
            # of the real-shell Tab job.
            ./cmdline/command/testdata
            ./cmd/headscale/cli/testdata
            # The API v0 document and page of codes, compared with the code.
            ./docs/ref/api/headscale-v0.yaml
            ./docs/ref/api/problems.md
            # The reference page and the man page, compared with the tree.
            ./docs/ref/cli.md
            ./docs/ref/headscale.1
            # The heading MigrationGuide links to (TestMigrationGuideAnchor).
            ./CHANGELOG.md
            # MIN_PROPERTIES, held to the tree's count (TestSoakFindsEveryProperty).
            ./.github/workflows/soak.yml
            # The slots that name a test gated on the budget or CI.
            ./tools/pbt-soak.sh
            ./tools/soak-guard.sh
          ];
          treefmtExtra.settings.global.excludes = [
            "hscontrol/assets/debug-graph/elm.js"
            "hscontrol/assets/debug-graph/elm-stuff/**"
            "hscontrol/assets/debug-graph/.elm/**"
          ];
        };
        # TestKitScripts checks the completion script of each shell it finds
        # and skips the others; go test hides a skip, so the log names them.
        kitShellsNote = ''
          for s in bash zsh fish pwsh; do
            command -v "$s" >/dev/null || echo "TestKitScripts: no $s here, its completion script is not checked"
          done
        '';
        goChecks = {
          build = headscale;

          # Tagged builds embed elm.js, which only Nix produces (never
          # committed): these checks build it first, and outside Nix
          # `make debug-graph` installs it for go build and go test.
          debug-build = headscale-debug;

          debug-gotest = kn.goTest (
            common
            // {
              name = "headscale-debug-gotest";
              goTags = [ "headscale_debug" ];
              goRace = true;
              testPackages = "./hscontrol ./hscontrol/state ./hscontrol/graph";
              testFlags = [
                "-run='Test(DebugGraph|Inspect)'"
                "-p=2"
              ];
              testEnv = ''
                export CGO_ENABLED=1
                install -m644 ${debug-graph}/elm.js hscontrol/assets/debug-graph/elm.js
              '';
            }
          );

          # The pure unit subset. The root ./integration package (Docker) and
          # ./hscontrol/servertest (slow: 10s+ convergence plus race/stress/HA
          # property tests — run by the servertest workflow instead) are dropped
          # from the test set but kept in source so cmd/hi and friends still
          # compile. Pure integration helper tests remain included.
          # TestPostgres* needs a server (the SQLite equivalents still
          # run). This check keeps CGO off; gorace below enables it for tests.
          gotest = kn.goTest (
            common
            // {
              testExclude = [
                "/integration$"
                "/hscontrol/servertest"
              ];
              goSkip = [ "TestPostgres" ];
              testEnv = "export CGO_ENABLED=0\n" + kitShellsNote;
              # The mapper suite nears go test's default 10m per-package
              # timeout on a loaded builder.
              testFlags = [ "-timeout=30m" ];
            }
          );

          # The packages whose tests read the policy options, with both
          # switches off: the opt-out (`capability_sources: false`,
          # `filter_chunks: false`), which every other check, running the
          # defaults, leaves to the tests that pin it.
          gotest-address = kn.goTest (
            common
            // {
              name = "headscale-gotest-address";
              testPackages = "./hscontrol/policy/... ./hscontrol/state/... ./hscontrol/mapper/...";
              goSkip = [ "TestPostgres" ];
              testEnv = "export CGO_ENABLED=0 HEADSCALE_TEST_CAPABILITY_SOURCES=false HEADSCALE_TEST_FILTER_CHUNKS=false";
              testFlags = [ "-timeout=30m" ];
            }
          );

          # -race needs cgo; release build and dev shell stay CGO-free.
          # Test hscontrol but the mapper (gorace-mapper), cmdline (the parser,
          # the command library, the table, the durations), the v0 client and
          # the CLI recursively; servertest runs in its own workflow, without
          # -race.
          gorace = kn.goTest (
            common
            // {
              name = "headscale-gorace";
              goRace = true;
              testEnv = "export CGO_ENABLED=1\n" + kitShellsNote;
              # -race slows the policy suites past go test's default 10m
              # per-package timeout on a loaded builder.
              testFlags = [
                "-p=2"
                "-timeout=60m"
              ];
              goSkip = [ "TestPostgres" ];
              testPackages = "./hscontrol/... ./cmdline/... ./client/... ./cmd/headscale/cli/...";
              testExclude = [
                "/hscontrol/servertest"
                "/hscontrol/mapper"
              ];
            }
          );

          # The mapper suite alone runs about as long under -race as the rest
          # of gorace together; its own check keeps both under the job limit.
          gorace-mapper = kn.goTest (
            common
            // {
              name = "headscale-gorace-mapper";
              goRace = true;
              testEnv = "export CGO_ENABLED=1";
              testFlags = [ "-timeout=60m" ];
              goSkip = [ "TestPostgres" ];
              testPackages = "./hscontrol/mapper/...";
            }
          );

          # Full-tree golangci-lint (gofumpt, gci, wrapform, etc.), built
          # with the pinned Go.
          golangci-lint = (kn.goLint (common // { golangciLint = golangci-lint; })).overrideAttrs (old: {
            buildPhase = old.buildPhase + ''
              : > hscontrol/assets/debug-graph/elm.js
              golangci-lint run --build-tags=headscale_debug ./...
            '';
          });

          # nixfmt + prettier, excluding generated output. goFmt = "off":
          # Go formatting (gofumpt, gci) is enforced by the golangci-lint
          # check, not treefmt. prettierExts matches the old prettier-lint glob
          # (no json: testdata fixtures are hand-formatted).
          formatting = kn.goFormat (
            common
            // {
              goFmt = "off";
              prettier = true;
              prettierExts = [
                "ts"
                "js"
                "md"
                "yaml"
                "yml"
                "sass"
                "css"
                "scss"
                "html"
              ];
              # Mirror .prettierignore (docs/ are mkdocs-flavoured; gen/ generated).
              fmtExclude = [
                ./gen
                ./docs
              ];
            }
          );
        };

        # nix/options.generated.nix: what the binary prints, every default
        # and example of its option's type, the examples loaded unchanged by
        # headscale, and descriptions that render.
        nixos-options =
          let
            inherit (pkgs) lib;
            options = import ./nix/options.generated.nix { inherit lib; };
            each = f: lib.mapAttrsRecursiveCond (o: !lib.isOption o) (_: f) options;
            eval = config: lib.evalModules { modules = [ { inherit options config; } ]; };
            defaults = eval (each (o: lib.mkIf (!(o ? default)) o.example));
            examples = eval (each (o: o.example));
            doc = pkgs.nixosOptionsDoc { inherit (examples) options; };
            # Development tool, not shipped: loads a file as headscale does.
            files = headscale.overrideAttrs { subPackages = [ "tools/configgen/files" ]; };
            # Values of the wrong shape: each must fail the option it is set on.
            rejected = {
              listen_addr = [
                "8080"
                "::1:8080"
                "0.0.0.0:abc"
              ];
              "node.expiry" = [
                "30"
                ""
                "3 hours"
              ];
              unix_socket_permission = [
                "0778"
                "07777"
                504
              ];
              "prefixes.v4" = [
                "100.64.0.1"
                "100.64.0.0/33"
              ];
              "prefixes.v6" = [ "fd7a::/129" ];
              "oidc.issuer" = [
                "headscale.example.com"
                "ftp://x"
                "https://"
              ];
              "oidc.client_secret" = [ "hunter2" ];
              "database.postgres.pass" = [ "hunter2" ];
              # Relative to the config, which is in the store.
              "policy.path" = [
                "policy.hujson"
                42
              ];
              "tls.cert_path" = [ "cert.pem" ];
              "derp.paths" = [ [ "derp.yaml" ] ];
              # A key in the store is world-readable.
              "noise.private_key_path" = [
                ./flake.nix
                "${./flake.nix}"
                "noise_private.key"
              ];
              "tls.key_path" = [ "${./flake.nix}" ];
              "database.sqlite.path" = [ "db.sqlite" ];
              "dns.extra_records" = map (r: [ ({ name = "grafana.example.com"; } // r) ]) [
                { value = "grafana"; }
                { value = "256.1.1.1"; }
                {
                  type = "CNAME";
                  value = "100.64.0.3";
                }
                { }
              ];
            };
            # Only the option itself is forced, so nothing else can fail it.
            fails =
              name: value:
              let
                path = lib.splitString "." name;
                config = (eval (lib.setAttrByPath path value)).config;
              in
              lib.hasAttrByPath path options
              && !(builtins.tryEval (builtins.deepSeq (lib.getAttrFromPath path config) null)).success;
            accepted = lib.concatLists (
              lib.mapAttrsToList (
                name: values: map (v: "${name} = ${builtins.toJSON v}") (lib.filter (v: !fails name v) values)
              ) rejected
            );
          in
          assert lib.assertMsg (
            accepted == [ ]
          ) "nixos-options: types accept ${lib.concatStringsSep "; " accepted}";
          pkgs.runCommand "headscale-nixos-options"
            {
              nativeBuildInputs = [
                headscale
                pkgs.yq-go
                pkgs.jq
              ];
              # Unused; evaluating it checks every default against its type.
              defaults = builtins.toJSON defaults.config;
              examples = builtins.toJSON examples.config;
              passAsFile = [ "examples" ];
            }
            ''
              headscale generate nixos-options | diff -u ${./nix/options.generated.nix} -
              cp "$examplesPath" examples.json
              ${files}/bin/files -load examples.json > loaded.yaml
              jq -S . examples.json > want.json
              yq -o json . loaded.yaml | jq -S . > got.json
              diff -u want.json got.json
              # A secret's NixOS form renders as Nix source takes it.
              grep -F '"file:\''${CREDENTIALS_DIRECTORY}/oidc_client_secret"' ${doc.optionsCommonMark}
              touch $out
            '';

        # Offline, so a new advisory for some action cannot fail unrelated
        # pull requests. Not named zizmor: that would shadow pkgs.zizmor in
        # devDeps' `with pkgs`.
        zizmor-check =
          pkgs.runCommand "headscale-zizmor"
            {
              nativeBuildInputs = [ pkgs.zizmor ];
              src = pkgs.lib.fileset.toSource {
                root = ./.;
                fileset = pkgs.lib.fileset.unions [
                  ./.github
                  ./.pre-commit-config.yaml
                ];
              };
            }
            ''
              # zizmor reads actions.lock only from a directory with a .git.
              cp -r "$src" tree
              chmod -R u+w tree
              mkdir tree/.git
              zizmor --offline --no-progress --cache-dir "$TMPDIR" tree
              touch $out
            '';
      in
      {
        devShells.debug-graph = pkgs.mkShell {
          packages = elmDeps ++ [ pkgs.gnumake ];
        };

        # `nix develop`
        devShells.default = pkgs.mkShell {
          # Keep VM and debugger downloads out of ordinary development shells.
          buildInputs =
            devDeps
            ++ pkgs.lib.optional (system == "x86_64-linux") (
              pkgs.writeShellScriptBin "rewind" ''
                exec nix run "$(git rev-parse --show-toplevel)#rewind" -- "$@"
              ''
            )
            ++ [
              (pkgs.writeShellScriptBin "nix-vendor-sri" ''
                set -eu
                exec go run ./cmd/vendorhash update "$@"
              '')

              (pkgs.writeShellScriptBin "go-mod-update-all" ''
                cat go.mod | ${pkgs.ripgrep}/bin/rg "\t" | ${pkgs.ripgrep}/bin/rg -v '^\s*//' | ${pkgs.ripgrep}/bin/rg -v indirect | ${pkgs.gawk}/bin/awk '{print $1}' | ${pkgs.findutils}/bin/xargs go get -u
                go mod tidy
              '')
            ];

          shellHook = ''
            export PATH="$PWD/result/bin:$PATH"
            export CGO_ENABLED=0
          '';
        };

        # `nix develop .#shells -c cmd/headscale/cli/testdata/shells/run.sh`:
        # the real-shell Tab job, in a shell of its own so that the default
        # one does not carry PowerShell, fish and zsh.
        devShells.shells = pkgs.mkShell {
          buildInputs = buildDeps ++ [
            pkgs.bashInteractive
            pkgs.bash-completion
            # zsh -f still reads the global zshenv, which nixpkgs points at
            # /etc/zshenv or, on NixOS, /etc/set-environment; this one has none.
            (pkgs.zsh.overrideAttrs (o: {
              configureFlags = map (
                f: if pkgs.lib.hasPrefix "--enable-zshenv=" f then "--disable-zshenv" else f
              ) o.configureFlags;
            }))
            pkgs.fish
            pkgs.powershell
          ];

          shellHook = ''
            export CGO_ENABLED=0
            # run.sh refuses to run without it.
            export BASH_COMPLETION_SH=${pkgs.bash-completion}/share/bash-completion/bash_completion
          '';
        };

        # `nix build`
        packages = {
          inherit headscale headscale-debug debug-graph;
          inherit headscale-docker;
          default = headscale;
        }
        // pkgs.lib.optionalAttrs (system == "x86_64-linux") (
          import ./nix/rewind {
            inherit pkgs;
            inherit (inputs) rewind;
            inherit (devTools) go;
          }
        );

        # `nix run`
        apps.headscale = flake-utils.lib.mkApp {
          drv = headscale;
        };
        apps.default = flake-utils.lib.mkApp {
          drv = headscale;
        };

        # `nix fmt` is built from the same treefmt module as the formatting
        # check, so the two cannot disagree. Every formatter the tree is judged
        # by lives here, not in a hand-kept list of pre-commit hooks.
        formatter = kn.formatter (
          common
          // {
            goFmt = "off";
            prettier = true;
          }
        );

        # Gated to Linux: parts of the tree are Linux-specific, and the VM
        # tests need KVM.
        checks = {
          debug-graph =
            pkgs.runCommand "headscale-debug-graph-check"
              {
                nativeBuildInputs = [
                  pkgs.elmPackages.elm-format
                  pkgs.nodejs
                ];
              }
              ''
                cp ${./hscontrol/assets/debug-graph/app.js} app.js
                cp ${./hscontrol/assets/debug-graph/index.html} index.html
                cp ${./hscontrol/assets/debug-graph/bridge-check.js} bridge-check.js
                node bridge-check.js
                elm-format --validate ${./hscontrol/assets/debug-graph/src}
                test -s ${debug-graph}/elm.js
                touch "$out"
              '';
        }
        // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux (
          goChecks
          // {
            headscale = pkgs.testers.runNixOSTest (import ./nix/tests/headscale.nix self);
            headscale-checks = pkgs.testers.runNixOSTest (import ./nix/tests/checks.nix self);
            nixos-module = import ./nix/tests/module.nix self pkgs;
            inherit nixos-options;
            zizmor = zizmor-check;
          }
        );
      }
    );
}
