#!/usr/bin/env python3
"""
Bundle MSYS2 CLANGARM64 Krita into a self-contained portable Windows ARM64 directory.

Run inside an MSYS2 CLANGARM64 shell on Windows ARM64 (e.g. GitHub Actions windows-11-arm).
"""

from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
from collections import deque
from pathlib import Path

IMAGE_FILE_MACHINE_ARM64 = 0xAA64

# Standard Windows system DLLs (lowercase) that must NOT be bundled.
SYSTEM_DLLS = {
    "advapi32.dll",
    "authz.dll",
    "avicap32.dll",
    "avifil32.dll",
    "avrt.dll",
    "bcrypt.dll",
    "bcryptprimitives.dll",
    "cabinet.dll",
    "cfgmgr32.dll",
    "combase.dll",
    "comctl32.dll",
    "comdlg32.dll",
    "credui.dll",
    "crypt32.dll",
    "cryptnet.dll",
    "cryptui.dll",
    "d2d1.dll",
    "d3d11.dll",
    "d3d12.dll",
    "d3d9.dll",
    "d3dcompiler_47.dll",
    "dbghelp.dll",
    "dcomp.dll",
    "ddraw.dll",
    "dnsapi.dll",
    "dsound.dll",
    "dwmapi.dll",
    "dwrite.dll",
    "dxgi.dll",
    "dxva2.dll",
    "evr.dll",
    "gdi32.dll",
    "gdiplus.dll",
    "glu32.dll",
    "hid.dll",
    "imm32.dll",
    "iphlpapi.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "ksuser.dll",
    "mf.dll",
    "mfplat.dll",
    "mfreadwrite.dll",
    "mfuuid.dll",
    "mpr.dll",
    "msacm32.dll",
    "mscms.dll",
    "msimg32.dll",
    "msvfw32.dll",
    "msvcrt.dll",
    "mswsock.dll",
    "ncrypt.dll",
    "netapi32.dll",
    "netutils.dll",
    "normaliz.dll",
    "ntdll.dll",
    "ole32.dll",
    "oleacc.dll",
    "oleaut32.dll",
    "opengl32.dll",
    "powrprof.dll",
    "propsys.dll",
    "psapi.dll",
    "rpcrt4.dll",
    "runtimeobject.dll",
    "secur32.dll",
    "setupapi.dll",
    "shcore.dll",
    "shell32.dll",
    "shlwapi.dll",
    "srvcli.dll",
    "ucrtbase.dll",
    "uiautomationcore.dll",
    "urlmon.dll",
    "user32.dll",
    "userenv.dll",
    "usp10.dll",
    "uxtheme.dll",
    "version.dll",
    "wevtapi.dll",
    "winhttp.dll",
    "wininet.dll",
    "winmm.dll",
    "winspool.drv",
    "wintrust.dll",
    "wkscli.dll",
    "wldap32.dll",
    "wmvcore.dll",
    "ws2_32.dll",
    "wsock32.dll",
    "wtsapi32.dll",
    "xinput1_4.dll",
    "xinput9_1_0.dll",
}


def is_system_dll(dll_name: str) -> bool:
    low = dll_name.lower()
    if low in SYSTEM_DLLS:
        return True
    if low.startswith(("api-ms-win-", "ext-ms-win-")):
        return True
    return False


def parse_pe_info(path: Path) -> tuple[int | None, list[str]]:
    """Return (machine_type, list_of_imported_dlls) for a PE/PE32+ binary."""
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None, []

    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        return None, []

    machine, num_sections = struct.unpack_from("<HH", data, pe_offset + 4)
    opt_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
    opt_offset = pe_offset + 24
    if opt_offset + opt_size > len(data) or opt_size < 2:
        return machine, []

    magic = struct.unpack_from("<H", data, opt_offset)[0]
    if magic == 0x20B:  # PE32+ (64-bit, including ARM64)
        dd_count_off = opt_offset + 108
        dd_start = opt_offset + 112
    elif magic == 0x10B:  # PE32 (32-bit)
        dd_count_off = opt_offset + 92
        dd_start = opt_offset + 96
    else:
        return machine, []

    if dd_count_off + 4 > len(data):
        return machine, []

    num_dd = struct.unpack_from("<I", data, dd_count_off)[0]
    sec_offset = opt_offset + opt_size
    sections: list[tuple[int, int, int]] = []
    for i in range(num_sections):
        off = sec_offset + i * 40
        if off + 40 > len(data):
            break
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, off + 8)
        span = max(vsize, rsize)
        sections.append((vaddr, span, rptr))

    def rva_to_offset(rva: int) -> int | None:
        for vaddr, span, rptr in sections:
            if vaddr <= rva < vaddr + span:
                file_off = rptr + (rva - vaddr)
                if 0 <= file_off < len(data):
                    return file_off
        return None

    def read_cstr(rva: int) -> str | None:
        off = rva_to_offset(rva)
        if off is None:
            return None
        end = data.find(b"\x00", off)
        if end == -1:
            return None
        return data[off:end].decode("ascii", errors="ignore")

    imports: list[str] = []

    # Standard Import Directory (index 1)
    if num_dd > 1 and dd_start + 16 <= len(data):
        imp_rva, imp_size = struct.unpack_from("<II", data, dd_start + 8)
        if imp_rva and imp_size:
            off = rva_to_offset(imp_rva)
            if off is not None:
                while off + 20 <= len(data):
                    oft, ts, fwd, name_rva, ft = struct.unpack_from("<IIIII", data, off)
                    if oft == 0 and ts == 0 and fwd == 0 and name_rva == 0 and ft == 0:
                        break
                    name = read_cstr(name_rva)
                    if name:
                        imports.append(name)
                    off += 20

    # Delay-Load Import Directory (index 13)
    if num_dd > 13 and dd_start + 14 * 8 <= len(data):
        delay_rva, delay_size = struct.unpack_from("<II", data, dd_start + 13 * 8)
        if delay_rva and delay_size:
            off = rva_to_offset(delay_rva)
            if off is not None:
                while off + 32 <= len(data):
                    attrs, name_rva = struct.unpack_from("<II", data, off)
                    if attrs == 0 and name_rva == 0:
                        break
                    if attrs & 1:  # RVA-based delay import descriptor
                        name = read_cstr(name_rva)
                        if name:
                            imports.append(name)
                    off += 32

    return machine, imports


def run_cmd(cmd: list[str]) -> str:
    res = subprocess.run(cmd, check=True, capture_output=True, text=True)
    return res.stdout


def copy_file(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if not dst.exists():
        shutil.copy2(src, dst)


def copy_tree_if_exists(src: Path, dst: Path) -> bool:
    if not src.exists():
        return False
    shutil.copytree(src, dst, dirs_exist_ok=True)
    return True


def msys_to_windows_path(msys_path: str) -> Path:
    """Convert an MSYS2 POSIX path (e.g. /clangarm64/bin/krita.exe) to a native Windows Path."""
    out = run_cmd(["cygpath", "-w", msys_path]).strip()
    return Path(out)


def get_package_version(pkg_name: str) -> str:
    out = run_cmd(["pacman", "-Q", pkg_name]).strip()
    # Format: "mingw-w64-clang-aarch64-krita 5.2.9-1"
    parts = out.split()
    return parts[1] if len(parts) >= 2 else "unknown"


def get_package_files(pkg_name: str) -> list[str]:
    out = run_cmd(["pacman", "-Qlq", pkg_name])
    return [line.strip() for line in out.splitlines() if line.strip()]


def bundle_krita(prefix: Path, stage: Path, pkg_name: str, include_ffmpeg: bool) -> dict[str, str]:
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True, exist_ok=True)

    version = get_package_version(pkg_name)
    print(f"[bundle] Packaging {pkg_name} version {version}")
    print(f"[bundle] Prefix: {prefix}")
    print(f"[bundle] Stage:  {stage}")

    # 1. Copy all files owned by the Krita package itself
    pkg_files = get_package_files(pkg_name)
    copied_pkg_files = 0
    for posix_path in pkg_files:
        if posix_path.endswith("/"):
            continue
        src = msys_to_windows_path(posix_path)
        if not src.is_file():
            continue
        try:
            rel = src.relative_to(prefix)
        except ValueError:
            continue
        # Skip static libs, headers, cmake/pkgconfig dev files
        if rel.parts[0] == "include":
            continue
        if rel.suffix in {".a", ".la", ".pc"}:
            continue
        copy_file(src, stage / rel)
        copied_pkg_files += 1
    print(f"[bundle] Copied {copied_pkg_files} files from {pkg_name}")

    krita_exe = stage / "bin" / "krita.exe"
    if not krita_exe.is_file():
        raise FileNotFoundError(f"Expected {krita_exe} after copying {pkg_name}")

    # Verify krita.exe is native ARM64
    machine, krita_imports = parse_pe_info(krita_exe)
    if machine != IMAGE_FILE_MACHINE_ARM64:
        raise RuntimeError(
            f"krita.exe is not ARM64! Found COFF machine=0x{machine or 0:04X}, expected 0x{IMAGE_FILE_MACHINE_ARM64:04X}"
        )
    print(f"[bundle] Verified krita.exe COFF machine = 0x{machine:04X} (ARM64)")

    # Detect Qt major version (Qt6 vs Qt5)
    qt_major = "6" if any("qt6" in imp.lower() for imp in krita_imports) else "5"
    # Fallback check in prefix if krita.exe only links libkritaui which links Qt
    if qt_major == "5" and (prefix / "bin" / "Qt6Core.dll").exists():
        for dll in (stage / "bin").glob("libkrita*.dll"):
            _, dll_imports = parse_pe_info(dll)
            if any("qt6" in imp.lower() for imp in dll_imports):
                qt_major = "6"
                break
    print(f"[bundle] Detected Qt major version: Qt{qt_major}")

    # 2. Copy Qt runtime plugins, translations, and QML (if present)
    qt_plugin_candidates = [
        prefix / "share" / f"qt{qt_major}" / "plugins",
        prefix / "lib" / f"qt{qt_major}" / "plugins",
    ]
    qt_plugins_rel: Path | None = None
    needed_qt_plugin_dirs = [
        "platforms",
        "styles",
        "imageformats",
        "iconengines",
        "tls",
        "bearer",
        "networkinformation",
        "multimedia",
        "sqldrivers",
        "generic",
        "kf6",
        "kf5",
        "kiconthemes6",
        "kiconthemes5",
        "kio",
        "printsupport",
    ]
    for cand in qt_plugin_candidates:
        if cand.is_dir():
            rel_base = cand.relative_to(prefix)
            qt_plugins_rel = rel_base
            for sub in needed_qt_plugin_dirs:
                copy_tree_if_exists(cand / sub, stage / rel_base / sub)
            # Also copy any top-level plugin DLLs directly inside plugins/
            for item in cand.glob("*.dll"):
                copy_file(item, stage / rel_base / item.name)
            break

    qt_trans_rel: Path | None = None
    for cand in [
        prefix / "share" / f"qt{qt_major}" / "translations",
        prefix / "share" / "translations",
    ]:
        if cand.is_dir():
            qt_trans_rel = cand.relative_to(prefix)
            copy_tree_if_exists(cand, stage / qt_trans_rel)
            break

    # Also copy KDE plugin directories if located under lib/plugins
    if (prefix / "lib" / "plugins").is_dir():
        for sub in ["kf6", "kf5", "kiconthemes6", "kiconthemes5", "imageformats"]:
            copy_tree_if_exists(prefix / "lib" / "plugins" / sub, stage / "lib" / "plugins" / sub)

    # 3. Copy essential shared data (icons, color profiles, mime, fontconfig, ssl certs)
    shared_dirs = [
        ("share/icons/breeze", "share/icons/breeze"),
        ("share/icons/breeze-dark", "share/icons/breeze-dark"),
        ("share/icons/hicolor", "share/icons/hicolor"),
        ("share/color", "share/color"),
        ("share/color-schemes", "share/color-schemes"),
        ("share/mime", "share/mime"),
        ("share/poppler", "share/poppler"),
        ("share/knotifications6", "share/knotifications6"),
        ("share/knotifications5", "share/knotifications5"),
        ("etc/fonts", "etc/fonts"),
        ("etc/ssl", "etc/ssl"),
    ]
    for src_rel, dst_rel in shared_dirs:
        copy_tree_if_exists(prefix / src_rel, stage / dst_rel)

    # 4. Bundle embedded Python stdlib/site-packages if Krita has Python scripting enabled
    has_python_plugin = any((stage / "lib").glob("krita-python-libs*")) or any(
        (stage / "share" / "krita" / "pykrita").glob("*")
        if (stage / "share" / "krita" / "pykrita").is_dir()
        else []
    )
    if has_python_plugin:
        for py_dir in (prefix / "lib").glob("python3.*"):
            if py_dir.is_dir():
                print(f"[bundle] Bundling Python runtime directory: {py_dir.name}")
                dst_py = stage / "lib" / py_dir.name
                shutil.copytree(
                    py_dir,
                    dst_py,
                    dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns(
                        "__pycache__", "test", "tests", "idlelib", "tkinter", "turtledemo", "ensurepip"
                    ),
                )
                break

    # 5. Optional FFmpeg for animation rendering/export
    if include_ffmpeg:
        for tool in ("ffmpeg.exe", "ffprobe.exe"):
            src = prefix / "bin" / tool
            if src.is_file():
                copy_file(src, stage / "bin" / tool)
                print(f"[bundle] Included {tool}")

    # 6. Recursively resolve and copy all non-system PE DLL dependencies
    bin_dir = prefix / "bin"
    available_dlls: dict[str, Path] = {
        p.name.lower(): p for p in bin_dir.glob("*.dll") if p.is_file()
    }

    # Seed queue with all PE binaries already in the staging directory
    queue: deque[Path] = deque()
    scanned: set[Path] = set()
    for ext in ("*.exe", "*.dll", "*.pyd"):
        for p in stage.rglob(ext):
            queue.append(p)

    copied_dlls = 0
    missing_dlls: dict[str, set[str]] = {}

    while queue:
        binary = queue.popleft()
        resolved_bin = binary.resolve()
        if resolved_bin in scanned:
            continue
        scanned.add(resolved_bin)

        _, imports = parse_pe_info(binary)
        for imp in imports:
            if is_system_dll(imp):
                continue
            low = imp.lower()
            dst_dll = stage / "bin" / imp
            # Check if already present in stage/bin (case-insensitive)
            existing = next((p for p in (stage / "bin").iterdir() if p.name.lower() == low), None)
            if existing is not None:
                if existing.resolve() not in scanned:
                    queue.append(existing)
                continue

            src_dll = available_dlls.get(low)
            if src_dll is not None:
                copy_file(src_dll, stage / "bin" / src_dll.name)
                copied_dlls += 1
                queue.append(stage / "bin" / src_dll.name)
            else:
                # Check if it lives next to the binary itself (e.g. plugin dir)
                sibling = binary.parent / imp
                if sibling.is_file():
                    queue.append(sibling)
                else:
                    missing_dlls.setdefault(imp, set()).add(str(binary.relative_to(stage)))

    print(f"[bundle] Copied {copied_dlls} transitive DLL dependencies into bin/")

    if missing_dlls:
        print("[bundle] WARNING: Some imported DLLs were not found in prefix/bin:")
        for dll, users in sorted(missing_dlls.items()):
            sample = ", ".join(sorted(users)[:3])
            print(f"  - {dll} (referenced by {sample})")
    else:
        print("[bundle] Verified: zero unresolved non-system DLL dependencies!")

    # 7. Write bin/qt.conf so Qt finds bundled plugins & translations relative to bin/krita.exe
    qt_conf_lines = [
        "[Paths]",
        "Prefix = ..",
    ]
    if qt_plugins_rel is not None:
        qt_conf_lines.append(f"Plugins = {qt_plugins_rel.as_posix()}")
    if qt_trans_rel is not None:
        qt_conf_lines.append(f"Translations = {qt_trans_rel.as_posix()}")
    (stage / "bin" / "qt.conf").write_text("\r\n".join(qt_conf_lines) + "\r\n", encoding="utf-8")

    # 8. Write convenient top-level Windows launcher scripts
    python_env_line = 'set "PYTHONHOME=%KRITA_DIR%"\r\n' if has_python_plugin else ""
    (stage / "Launch Krita.bat").write_text(
        "@echo off\r\n"
        "setlocal\r\n"
        "set \"KRITA_DIR=%~dp0\"\r\n"
        "set \"PATH=%KRITA_DIR%bin;%PATH%\"\r\n"
        "set \"XDG_DATA_DIRS=%KRITA_DIR%share\"\r\n"
        "set \"FONTCONFIG_PATH=%KRITA_DIR%etc\\fonts\"\r\n"
        f"{python_env_line}"
        "start \"\" \"%KRITA_DIR%bin\\krita.exe\" %*\r\n",
        encoding="utf-8",
    )

    (stage / "Launch Krita (Portable Config).bat").write_text(
        "@echo off\r\n"
        "setlocal\r\n"
        "set \"KRITA_DIR=%~dp0\"\r\n"
        "set \"PATH=%KRITA_DIR%bin;%PATH%\"\r\n"
        "set \"XDG_DATA_DIRS=%KRITA_DIR%share\"\r\n"
        "set \"XDG_CONFIG_HOME=%KRITA_DIR%user-config\\config\"\r\n"
        "set \"XDG_DATA_HOME=%KRITA_DIR%user-config\\data\"\r\n"
        "set \"XDG_CACHE_HOME=%KRITA_DIR%user-config\\cache\"\r\n"
        "set \"FONTCONFIG_PATH=%KRITA_DIR%etc\\fonts\"\r\n"
        f"{python_env_line}"
        "if not exist \"%XDG_CONFIG_HOME%\" mkdir \"%XDG_CONFIG_HOME%\"\r\n"
        "if not exist \"%XDG_DATA_HOME%\" mkdir \"%XDG_DATA_HOME%\"\r\n"
        "if not exist \"%XDG_CACHE_HOME%\" mkdir \"%XDG_CACHE_HOME%\"\r\n"
        "start \"\" \"%KRITA_DIR%bin\\krita.exe\" %*\r\n",
        encoding="utf-8",
    )

    # 9. Write build metadata
    (stage / "BUILD_INFO.txt").write_text(
        f"Package: {pkg_name}\n"
        f"Version: {version}\n"
        f"Architecture: Windows ARM64 (aarch64 / COFF 0xAA64)\n"
        f"Toolchain: MSYS2 CLANGARM64 (LLVM/Clang + UCRT)\n"
        f"Qt Major Version: Qt{qt_major}\n"
        f"FFmpeg Included: {include_ffmpeg}\n",
        encoding="utf-8",
    )

    return {
        "version": version,
        "qt_major": qt_major,
        "copied_dlls": str(copied_dlls),
        "missing_count": str(len(missing_dlls)),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Bundle MSYS2 CLANGARM64 Krita for Windows ARM64.")
    parser.add_argument(
        "--prefix",
        default=os.environ.get("MINGW_PREFIX", "/clangarm64"),
        help="MSYS2 prefix path (default: $MINGW_PREFIX or /clangarm64)",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        help="Staging directory for the portable Krita bundle",
    )
    parser.add_argument(
        "--package",
        default="mingw-w64-clang-aarch64-krita",
        help="MSYS2 pacman package name",
    )
    parser.add_argument(
        "--no-ffmpeg",
        action="store_true",
        help="Do not bundle ffmpeg.exe / ffprobe.exe",
    )
    args = parser.parse_args()

    prefix_path = msys_to_windows_path(args.prefix) if args.prefix.startswith("/") else Path(args.prefix)
    stage_path = Path(args.output_dir)

    meta = bundle_krita(
        prefix=prefix_path,
        stage=stage_path,
        pkg_name=args.package,
        include_ffmpeg=not args.no_ffmpeg,
    )

    gh_output = os.environ.get("GITHUB_OUTPUT")
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as fh:
            for k, v in meta.items():
                fh.write(f"{k}={v}\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
