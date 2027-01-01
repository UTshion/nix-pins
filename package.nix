# The CLI: stdlib-only Python, wrapped with a pinned interpreter. `nix`, `git`
# and (optionally) `gh` are taken from PATH — the user's own Nix, not a copy.
{
  lib,
  stdenvNoCC,
  makeWrapper,
  python3,
  vulnix,
}:
stdenvNoCC.mkDerivation {
  pname = "nix-pins";
  version = "0.5.0";

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./nix-pins.py
      ./nixpkgs_gate.py
      ./lang.py
      ./progress.py
    ];
  };
  dontUnpack = true;

  nativeBuildInputs = [ makeWrapper ];

  installPhase = ''
    runHook preInstall
    install -Dm644 $src/nix-pins.py $out/libexec/nix-pins/nix-pins.py
    install -Dm644 $src/nixpkgs_gate.py $out/libexec/nix-pins/nixpkgs_gate.py
    install -Dm644 $src/lang.py $out/libexec/nix-pins/lang.py
    install -Dm644 $src/progress.py $out/libexec/nix-pins/progress.py
    # Unbuffered, so progress of long runs shows up promptly in `| tee` / CI logs.
    # vulnix is the nixpkgs Gate's scanner: pinned here so a scan's tool version
    # is part of the locked flake, not whatever is on PATH.
    makeWrapper ${lib.getExe python3} $out/bin/nix-pins \
      --add-flags $out/libexec/nix-pins/nix-pins.py \
      --prefix PATH : ${lib.makeBinPath [ vulnix ]} \
      --set-default PYTHONUNBUFFERED 1
    runHook postInstall
  '';

  meta = {
    description = "Dashboard + updater for the overlays, packages and pins a Nix flake maintains on top of nixpkgs";
    homepage = "https://github.com/UTshion/nix-pins";
    license = lib.licenses.mit;
    mainProgram = "nix-pins";
    platforms = lib.platforms.unix;
  };
}
