from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from analyzer.modules.tirnet.governance_and_profiles import verify_signed_offline_package


def create_signed_offline_package(
    source_file: Path,
    out_dir: Path,
    version: str,
    hmac_secret: Optional[str] = None,
) -> Tuple[Path, Path]:
    """Copy an offline baseline/CVE database file and generate a signed SHA-256/HMAC manifest."""
    src = Path(source_file)
    if not src.exists() or not src.is_file():
        raise FileNotFoundError(f"Source package file not found: {src}")

    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    pkg_dest = out_path / src.name
    if src.resolve() != pkg_dest.resolve():
        shutil.copy2(src, pkg_dest)

    raw = pkg_dest.read_bytes()
    sha256 = hashlib.sha256(raw).hexdigest().lower()
    manifest = {
        "package_name": pkg_dest.name,
        "version": version,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "size_bytes": len(raw),
        "sha256": sha256,
    }
    if hmac_secret is not None:
        manifest["hmac_sha256"] = hmac.new(
            hmac_secret.encode("utf-8"), raw, hashlib.sha256
        ).hexdigest().lower()

    man_dest = out_path / f"{pkg_dest.stem}.manifest.json"
    man_dest.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return pkg_dest, man_dest


def apply_verified_offline_package(
    package_path: Path,
    manifest_path: Path,
    target_config_dir: Path,
    hmac_secret: Optional[str] = None,
) -> Tuple[bool, str]:
    """Verify package integrity/signature and install safely into an air-gapped config directory."""
    ok, msg = verify_signed_offline_package(package_path, manifest_path, hmac_secret=hmac_secret)
    if not ok:
        return False, msg

    dest_dir = Path(target_config_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_file = dest_dir / Path(package_path).name
    if dest_file.exists():
        backup = dest_dir / f"{dest_file.name}.bak"
        shutil.copy2(dest_file, backup)
    shutil.copy2(package_path, dest_file)
    return True, f"Installed verified update -> {dest_file} ({msg})"


def main() -> None:
    parser = argparse.ArgumentParser(description="Create or apply signed offline TIRtcp/TIRnet update packages.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_sign = sub.add_parser("sign", help="Sign an offline baseline or vulnerability DB file")
    p_sign.add_argument("--source", type=Path, required=True)
    p_sign.add_argument("--out", type=Path, default=Path("dist/offline_updates"))
    p_sign.add_argument("--version", type=str, default="3.6.0")
    p_sign.add_argument("--hmac-key", type=str, default=None)

    p_apply = sub.add_parser("apply", help="Verify and apply a signed offline package into config/")
    p_apply.add_argument("--package", type=Path, required=True)
    p_apply.add_argument("--manifest", type=Path, required=True)
    p_apply.add_argument("--target-dir", type=Path, default=Path("config"))
    p_apply.add_argument("--hmac-key", type=str, default=None)

    args = parser.parse_args()
    if args.cmd == "sign":
        pkg, man = create_signed_offline_package(args.source, args.out, args.version, args.hmac_key)
        print(f"[+] Signed package : {pkg}")
        print(f"[+] Manifest       : {man}")
    elif args.cmd == "apply":
        ok, msg = apply_verified_offline_package(args.package, args.manifest, args.target_dir, args.hmac_key)
        print(("[+] " if ok else "[!] ") + msg)
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
