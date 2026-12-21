"""
Clean automated dependency downloader, verifier & Windows x64 installer builder
for Remontyash Relay (RemontyashConnect) by TheFunder.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path, PureWindowsPath

from PIL import Image

ROOT = Path(__file__).resolve().parent
ASSETS_DIR = ROOT / "assets"
VENDOR_DIR = ROOT / "vendor" / "downloads"
DIST_DIR = ROOT / "dist"
STAGE_DIR = DIST_DIR / "stage"
LICENSES_DIR = STAGE_DIR / "licenses"

def read_cargo_version() -> str:
    cargo_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    try:
        import tomllib
        data = tomllib.loads(cargo_toml)
        return str(data["workspace"]["package"]["version"])
    except Exception:
        match = re.search(r'(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"', cargo_toml)
        if not match:
            raise RuntimeError("Could not read workspace.package.version from Cargo.toml")
        return match.group(1)


APP_VERSION = read_cargo_version()
APP_VERSION_NUMERIC = f"{APP_VERSION}.0"
INSTALLER_VERSION = APP_VERSION
INSTALLER_NAME = f"ASTAT-{INSTALLER_VERSION}-Setup-windows-x64"
PORTABLE_NAME = f"ASTAT-{INSTALLER_VERSION}-windows-x64"
EXE_NAME = "RemontyashConnect.exe"

GITHUB_API_HEADERS = {"User-Agent": f"ASTAT-Builder/{APP_VERSION}"}

# Verified release fallbacks in case GitHub API rate limits anonymous requests.
FALLBACK_CITRUS_URL = (
    "https://github.com/getmikan/Citrus/releases/download/v1.0.0-beta.4/"
    "citrus-windows-amd64-compatible-v1.0.0-beta.4.zip"
)
FALLBACK_ZAPRET_URL = (
    "https://github.com/Flowseal/zapret-discord-youtube/releases/download/2.0.0/"
    "zapret-discord-youtube-2.0.0.zip"
)
GEOSITE_URL = (
    "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geosite.dat"
)
GEOIP_URL = (
    "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geoip.dat"
)
CITRUS_LICENSE_URL = "https://raw.githubusercontent.com/getmikan/Citrus/main/LICENSE"
GEODATA_LICENSE_URL = (
    "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/LICENSE"
)
ZAPRET_LICENSE_URL = (
    "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main/LICENSE.txt"
)
WINTUN_URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"


def download_cached(url: str, dest: Path) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file() and dest.stat().st_size > 1024:
        print(f"[cache] {dest.name} ({dest.stat().st_size:,} B)")
        return dest
    print(f"[download] {url} -> {dest.name}")
    req = urllib.request.Request(url, headers=GITHUB_API_HEADERS)
    with urllib.request.urlopen(req, timeout=60) as resp, dest.open("wb") as out:
        shutil.copyfileobj(resp, out)
    return dest


def download_text(url: str, dest: Path, fallback_text: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        req = urllib.request.Request(url, headers=GITHUB_API_HEADERS)
        with urllib.request.urlopen(req, timeout=20) as resp:
            dest.write_bytes(resp.read())
    except Exception:
        dest.write_text(fallback_text, encoding="utf-8")


def resolve_latest_citrus() -> tuple[str, str]:
    try:
        req = urllib.request.Request(
            "https://api.github.com/repos/getmikan/Citrus/releases/latest",
            headers=GITHUB_API_HEADERS,
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            rel = json.loads(resp.read().decode("utf-8"))
        tag = rel.get("tag_name", "v1.0.0-beta.4")
        for asset in rel.get("assets", []):
            n = asset["name"].lower()
            if "windows-amd64-compatible" in n and n.endswith(".zip"):
                return tag, asset["browser_download_url"]
        for asset in rel.get("assets", []):
            n = asset["name"].lower()
            if "windows-amd64-" in n and n.endswith(".zip") and "-v2" not in n and "-v3" not in n:
                return tag, asset["browser_download_url"]
    except Exception as exc:
        print(f"[warn] GitHub API lookup failed for Citrus ({exc}); using fallback URL")
    return "v1.0.0-beta.4", FALLBACK_CITRUS_URL


def fetch_citrus(core_dir: Path) -> None:
    core_dir.mkdir(parents=True, exist_ok=True)
    tag, url = resolve_latest_citrus()
    zip_path = download_cached(url, VENDOR_DIR / f"citrus-{tag}-win64.zip")

    citrus_dst = core_dir / "citrus.exe"
    with zipfile.ZipFile(zip_path) as zf:
        exe_members = [m for m in zf.namelist() if m.lower().endswith(".exe")]
        if not exe_members:
            raise RuntimeError(f"No .exe found inside {zip_path}")
        with zf.open(exe_members[0]) as src, citrus_dst.open("wb") as out:
            shutil.copyfileobj(src, out)

    download_text(
        CITRUS_LICENSE_URL,
        LICENSES_DIR / "LICENSE-citrus.txt",
        f"Citrus Core ({tag}) — GPL-3.0\nSource: https://github.com/getmikan/Citrus\n",
    )

    # Verify version CLI execution
    ver = subprocess.run([str(citrus_dst), "-v"], capture_output=True, text=True, check=True)
    print(f"[verify] citrus.exe -v -> {ver.stdout.strip() or ver.stderr.strip()}")


def fetch_geodata(core_dir: Path) -> None:
    core_dir.mkdir(parents=True, exist_ok=True)
    gs = download_cached(GEOSITE_URL, VENDOR_DIR / "GeoSite.dat")
    gi = download_cached(GEOIP_URL, VENDOR_DIR / "GeoIP.dat")
    shutil.copy2(gs, core_dir / "GeoSite.dat")
    shutil.copy2(gi, core_dir / "GeoIP.dat")
    rules_dir = core_dir / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    mrs_sources = {
        "category-ru.mrs": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ru.mrs",
        "category-ads-all.mrs": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ads-all.mrs",
        "ru-ip.mrs": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/ru.mrs",
        "ru-blocked-ip.mrs": "https://raw.githubusercontent.com/runetfreedom/russia-blocked-geoip/release/mrs/ru-blocked.mrs",
        "ru-blocked-domain.mrs": "https://github.com/legiz-ru/mihomo-rule-sets/raw/main/ru-bundle/rule.mrs",
    }
    for fname, url in mrs_sources.items():
        cached = download_cached(url, VENDOR_DIR / "rules" / fname)
        shutil.copy2(cached, rules_dir / fname)
    print(f"[verify] Staged {len(mrs_sources)} compact .mrs rule-sets into {rules_dir}")
    download_text(
        GEODATA_LICENSE_URL,
        LICENSES_DIR / "LICENSE-geodata.txt",
        "russia-v2ray-rules-dat — CC0 / GPL\nSource: https://github.com/runetfreedom/russia-v2ray-rules-dat\n",
    )


def verify_citrus_gecko_config(core_dir: Path) -> None:
    test_cfg = VENDOR_DIR.parent / "verify_gecko_xhttp.json"
    sample = {
        "mixed-port": 17890,
        "mode": "rule",
        "geodata-mode": True,
        "geo-auto-update": False,
        "proxies": [
            {
                "name": "test-gecko",
                "type": "hysteria2",
                "server": "127.0.0.1",
                "port": 443,
                "password": "secret",
                "obfs": "gecko",
                "obfs-password": "gecko-secret",
                "sni": "example.com",
            },
            {
                "name": "test-vless-xhttp",
                "type": "vless",
                "server": "127.0.0.1",
                "port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "tls": True,
                "servername": "example.com",
                "network": "xhttp",
                "xhttp-opts": {"path": "/xhttp", "mode": "auto"},
            },
        ],
        "proxy-groups": [
            {"name": "PROXY", "type": "select", "proxies": ["test-gecko", "test-vless-xhttp"]}
        ],
        "rules": ["GEOSITE,category-ru,DIRECT", "GEOIP,RU,DIRECT", "MATCH,PROXY"],
    }
    test_cfg.write_text(json.dumps(sample, indent=2), encoding="utf-8")
    res = subprocess.run(
        [str(core_dir / "citrus.exe"), "-t", "-d", str(core_dir), "-f", str(test_cfg)],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"citrus.exe -t failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    print("[verify] citrus.exe -t passed with Hysteria 2 (obfs=gecko), VLESS XHTTP, GeoSite & GeoIP!")


def fetch_zapret(zapret_dir: Path) -> None:
    if zapret_dir.exists():
        shutil.rmtree(zapret_dir)
    zapret_dir.mkdir(parents=True, exist_ok=True)
    zip_path = download_cached(FALLBACK_ZAPRET_URL, VENDOR_DIR / "zapret-discord-youtube-2.0.0.zip")

    zapret_root = zapret_dir.resolve()
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.infolist():
            if member.is_dir():
                continue
            raw_name = member.filename
            if (
                "\x00" in raw_name
                or raw_name.startswith(("/", "\\"))
                or PureWindowsPath(raw_name).is_absolute()
                or ":" in raw_name
            ):
                raise RuntimeError(f"Unsafe archive entry path in Zapret zip: {raw_name!r}")
            rel = raw_name.replace("\\", "/")
            parts = [p for p in rel.split("/") if p]
            if any(p == ".." for p in parts):
                raise RuntimeError(f"Zip-Slip entry rejected in Zapret zip: {raw_name!r}")
            # Strip optional top-level folder if present
            if parts and parts[0].lower().startswith("zapret-discord-youtube"):
                parts = parts[1:]
            if not parts:
                continue
            target = (zapret_root / Path(*parts)).resolve()
            if not target.is_relative_to(zapret_root):
                raise RuntimeError(f"Zip-Slip destination escaped zapret_dir: {raw_name!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as src, target.open("wb") as out:
                shutil.copyfileobj(src, out)

    presets = sorted(p.name for p in zapret_dir.glob("general*.bat"))
    print(f"[verify] Zapret 2.0.0 extracted: {len(presets)} general*.bat presets")

    # Ensure Flowseal user exclusion/inclusion stubs exist inside lists/ for non-writable Program Files installs
    lists_dir = zapret_dir / "lists"
    lists_dir.mkdir(parents=True, exist_ok=True)
    stubs = {
        "ipset-exclude-user.txt": "203.0.113.113/32\n",
        "list-general-user.txt": "domain.example.abc\n",
        "list-exclude-user.txt": "domain.example.abc\n",
        "ipset-telegram.txt": (
            "91.108.4.0/22\n"
            "91.108.8.0/22\n"
            "91.108.12.0/22\n"
            "91.108.16.0/22\n"
            "91.108.20.0/22\n"
            "91.108.56.0/22\n"
            "91.105.192.0/23\n"
            "149.154.160.0/20\n"
            "185.76.151.0/24\n"
            "95.161.64.0/20\n"
        ),
    }
    for fname, body in stubs.items():
        fpath = lists_dir / fname
        if not fpath.is_file():
            fpath.write_text(body, encoding="utf-8")

    # Stage zapret2 circular orchestrator script for adaptive Auto-DPI preset
    lua_dir = zapret_dir / "lua"
    lua_dir.mkdir(parents=True, exist_ok=True)
    auto_lua = download_cached(
        "https://raw.githubusercontent.com/bol-van/zapret2/master/lua/zapret-auto.lua",
        VENDOR_DIR / "zapret-auto.lua",
    )
    shutil.copy2(auto_lua, lua_dir / "zapret-auto.lua")
    print("[verify] Staged zapret-auto.lua (circular orchestrator)")

    download_text(
        ZAPRET_LICENSE_URL,
        LICENSES_DIR / "LICENSE-zapret.txt",
        "Flowseal zapret-discord-youtube v2.0.0 & bol-van zapret2 — MIT License\n"
        "Source: https://github.com/Flowseal/zapret-discord-youtube\n",
    )


def fetch_wintun(core_dir: Path) -> None:
    """Stages the official Wintun userspace TUN driver used by VPN (TUN) mode."""
    core_dir.mkdir(parents=True, exist_ok=True)
    zip_path = download_cached(WINTUN_URL, VENDOR_DIR / "wintun-0.14.1.zip")
    with zipfile.ZipFile(zip_path) as zf:
        members = [
            m for m in zf.namelist()
            if m.lower().endswith("bin/amd64/wintun.dll")
        ]
        if not members:
            raise RuntimeError(f"wintun.dll (amd64) not found inside {zip_path}")
        with zf.open(members[0]) as src, (core_dir / "wintun.dll").open("wb") as out:
            shutil.copyfileobj(src, out)
    download_text(
        "https://www.wintun.net/",
        LICENSES_DIR / "LICENSE-wintun.txt",
        "Wintun 0.14.1 — WireGuard LLC, MIT / GPL-2.0 dual license\n"
        "Source: https://www.wintun.net/\n",
    )
    print("[verify] wintun.dll staged from official 0.14.1 build")


def ensure_ico() -> Path:
    png_src = ASSETS_DIR / "app_icon.png"
    ico_dst = ASSETS_DIR / "app_icon.ico"
    if not ico_dst.is_file():
        img = Image.open(png_src).convert("RGBA")
        img.save(
            ico_dst,
            format="ICO",
            sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
        )
    return ico_dst


def find_rc_exe() -> str | None:
    candidates = glob.glob(r"C:\Program Files (x86)\Windows Kits\10\bin\*\x64\rc.exe")
    if not candidates:
        return shutil.which("rc.exe")
    return sorted(candidates)[-1]


def find_iscc() -> str:
    for p in [
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Inno Setup 6" / "ISCC.exe",
        Path(r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe"),
        Path(r"C:\Program Files\Inno Setup 6\ISCC.exe"),
    ]:
        if p.is_file():
            return str(p)
    found = shutil.which("ISCC.exe")
    if found:
        return found
    raise FileNotFoundError("Inno Setup 6 ISCC.exe not found")


def compile_rust_binary() -> Path:
    """Builds the Vite bundle and the Tauri v2 release binary."""
    DIST_DIR.mkdir(parents=True, exist_ok=True)

    npm = shutil.which("npm.cmd") or shutil.which("npm")
    if not npm:
        raise FileNotFoundError("npm was not found in PATH")
    print("[npm] npm run build")
    subprocess.run([npm, "run", "build"], cwd=ROOT, check=True)

    cmd = [
        "cargo",
        "build",
        "--release",
        "-p",
        "remontyash-relay",
        "--bin",
        "RemontyashConnect",
        "--features",
        "custom-protocol",
    ]
    print("[cargo]", " ".join(cmd))
    subprocess.run(cmd, cwd=ROOT, check=True)

    exe_path = ROOT / "target" / "release" / EXE_NAME
    if not exe_path.is_file():
        raise FileNotFoundError(f"Expected built binary at {exe_path}")
    return exe_path


def compile_helper_binary() -> Path | None:
    helper_manifest = ROOT / "crates" / "astat-helper" / "Cargo.toml"
    if not helper_manifest.is_file():
        return None
    cmd = ["cargo", "build", "--release", "-p", "astat-helper", "--bin", "astat-helper"]
    print("[cargo]", " ".join(cmd))
    subprocess.run(cmd, cwd=ROOT, check=True)
    helper_exe = ROOT / "target" / "release" / "astat-helper.exe"
    return helper_exe if helper_exe.is_file() else None


def generate_signed_manifest(setup_exe: Path) -> None:
    import hashlib
    signing_dir = Path(os.environ.get("ASTAT_SIGNING_DIR", str(Path.home() / ".astat-signing")))
    sign_script = signing_dir / "sign_manifest.py"
    counter_file = signing_dir / "counter.txt"
    if not sign_script.is_file():
        print("[sign] sign_manifest.py not found; skipping manifest signing")
        return
    h = hashlib.sha256()
    with setup_exe.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    digest = h.hexdigest()
    cur_counter = int(counter_file.read_text(encoding="utf-8").strip()) if counter_file.is_file() else 40000
    counter = cur_counter + 1 if os.environ.get("ASTAT_BUMP_COUNTER", "1") == "1" else cur_counter
    manifest = {
        "schema": 1,
        "version": APP_VERSION,
        "counter": counter,
        "platform": "windows-x64",
        "asset_name": setup_exe.name,
        "asset_url": f"https://github.com/TheFunder/ASTAT/releases/download/v{APP_VERSION}/{setup_exe.name}",
        "sha256": digest,
        "size": setup_exe.stat().st_size,
        "notes": "",
    }
    manifest_path = DIST_DIR / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    subprocess.run([sys.executable, str(sign_script), str(manifest_path)], check=True)
    if counter > cur_counter:
        counter_file.write_text(str(counter), encoding="utf-8")
    print(f"[sign] Signed manifest written: {manifest_path} (+ .sig, counter={counter})")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-zip", action="store_true", help="(Default) Skip portable zip bundle")
    parser.add_argument("--zip", action="store_true", help="Also build portable zip archive")
    args = parser.parse_args()

    ensure_ico()
    STAGE_DIR.mkdir(parents=True, exist_ok=True)
    # The Tauri client embeds fonts and mascot frames in the WebView bundle;
    # drop the legacy egui asset folder if an older build left it behind.
    shutil.rmtree(STAGE_DIR / "assets", ignore_errors=True)
    LICENSES_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "LICENSE", LICENSES_DIR / "LICENSE-RemontyashConnect.txt")
    (LICENSES_DIR / "LICENSE-fonts-OFL.txt").write_text(
        "Unbounded, Golos Text, JetBrains Mono — SIL Open Font License 1.1 (OFL)\n"
        "Sources: Google Fonts (OFL-1.1)\n",
        encoding="utf-8",
    )

    core_dir = STAGE_DIR / "core"
    zapret_dir = STAGE_DIR / "zapret"
    fetch_citrus(core_dir)
    fetch_geodata(core_dir)
    fetch_wintun(core_dir)
    verify_citrus_gecko_config(core_dir)
    fetch_zapret(zapret_dir)
    shutil.copy2(core_dir / "wintun.dll", STAGE_DIR / "wintun.dll")
    shutil.copytree(LICENSES_DIR, DIST_DIR / "licenses", dirs_exist_ok=True)

    built_exe = compile_rust_binary()
    shutil.copy2(built_exe, STAGE_DIR / EXE_NAME)
    print(f"[stage] {EXE_NAME} -> {STAGE_DIR}")

    helper_exe = compile_helper_binary()
    if helper_exe is not None:
        shutil.copy2(helper_exe, STAGE_DIR / "astat-helper.exe")
        print(f"[stage] astat-helper.exe -> {STAGE_DIR}")

    iscc = find_iscc()
    iss_path = ROOT / "installer" / "RemontyashRelay.iss"
    print(f"[inno] Compiling {iss_path}")
    subprocess.run([iscc, str(iss_path)], cwd=ROOT, check=True)

    setup_exe = DIST_DIR / f"{INSTALLER_NAME}.exe"
    if not setup_exe.is_file():
        raise FileNotFoundError(f"Installer missing at {setup_exe}")
    print(f"[done] Installer ready: {setup_exe} ({setup_exe.stat().st_size:,} B)")
    generate_signed_manifest(setup_exe)

    if args.zip and not args.no_zip:
        zip_out = shutil.make_archive(str(DIST_DIR / PORTABLE_NAME), "zip", STAGE_DIR)
        print(f"[done] Portable archive: {zip_out}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
