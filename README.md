# Krita for Windows on ARM64 (WoA) — Automated CI Packager

This repository builds a **self-contained, native Windows ARM64 portable `.zip`** of [Krita](https://krita.org/) using GitHub Actions' native `windows-11-arm` runners and the MSYS2 `CLANGARM64` (LLVM/Clang + UCRT) toolchain.

No MSYS2 installation or local ARM64 build environment is required on your PC.

## Cost
- **Public GitHub repository:** Free (\$0) — GitHub Actions is free for public repos, including `windows-11-arm` runners.
- **Private GitHub repository:** Uses your account's included free GitHub Actions minutes (2,000 minutes/month on the free plan; Windows runners count at 2x).

## Quick Start (3 Steps)

1. **Create a new repository on GitHub** (public is free and unlimited).
2. **Push this folder to GitHub:**
   ```powershell
   cd C:\Users\Salon\.gemini\antigravity\scratch\krita-woa
   git init -b main
   git add .
   git commit -m "Add Windows ARM64 Krita CI packager"
   git remote add origin https://github.com/<your-username>/<your-repo>.git
   git push -u origin main
   ```
3. **Run the workflow:**
   - Open your repository on GitHub and click the **Actions** tab.
   - Select **Build Krita for Windows ARM64** -> **Run workflow**.
   - Wait ~5–8 minutes for the build and native ARM64 smoke test to finish.
   - Download the portable `.zip` from the **Artifacts** section at the bottom of the workflow run (or check **Releases** if you toggled `publish_release: true` or pushed a `v*` tag).

## Running Krita on Your Windows ARM64 Device
1. Extract the downloaded `krita-*-windows-arm64-portable.zip` to any folder.
2. Double-click **`Launch Krita.bat`** (uses standard Windows settings in `%APPDATA%`), or **`Launch Krita (Portable Config).bat`** to keep settings inside a local `user-config/` folder.

## What the Workflow Does
1. Spins up a native `windows-11-arm` GitHub runner.
2. Installs `mingw-w64-clang-aarch64-krita` (and optional `ffmpeg` + `breeze-icons`) in MSYS2 `CLANGARM64`.
3. Runs `scripts/bundle_krita.py` to:
   - Copy Krita's binaries, plugins, and shared resources.
   - Verify `krita.exe` is native ARM64 (`COFF 0xAA64`).
   - Copy Qt/KDE runtime plugins, icons, color profiles, fonts, and embedded Python runtime (if enabled).
   - Recursively walk all PE32+ import tables and bundle every non-system DLL into `bin/`.
   - Generate `bin/qt.conf` and Windows launcher scripts.
4. Runs an isolated smoke test (`krita.exe --version` with MSYS2 removed from `PATH`) to verify the bundle is self-contained.
5. Archives the bundle into a `.zip` with a `SHA256SUMS.txt` file.
