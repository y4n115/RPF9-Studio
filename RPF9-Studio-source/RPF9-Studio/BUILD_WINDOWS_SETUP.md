# RPF9 Studio — Windows build and setup

## Prerequisites

1. **Rust stable (MSVC)** — install [rustup](https://rustup.rs/) and select the default stable toolchain. In PowerShell, verify `rustc --version` and `cargo --version`. Tauri's Windows target requires the MSVC toolchain; `rustup default stable-x86_64-pc-windows-msvc` selects it on 64-bit Windows.
2. **Node.js LTS** — install from [nodejs.org](https://nodejs.org/) (npm is included). Verify `node --version` and `npm --version`.
3. **Microsoft C++ Build Tools** — install Visual Studio 2022 Build Tools with **Desktop development with C++**, including MSVC, Windows SDK, and the C++ build tools.
4. **WebView2 Runtime** — Windows 10/11 usually has the Evergreen runtime. If missing, install Microsoft's [WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/).

## Run in development mode

From this project directory in PowerShell:

```powershell
npm install
npm run tauri dev
```

The first Rust build downloads dependencies and may take several minutes.

## Build Windows setup installers

```powershell
npm install
npm run tauri build
```

The configured bundle targets are NSIS and MSI. The standalone current-user NSIS setup executable is created under:

```
src-tauri/target/release/bundle/nsis/
```

The MSI installer is created under:

```
src-tauri/target/release/bundle/msi/
```

A valid minimal Windows ICO is included at `src-tauri/icons/icon.ico` and is used for the application and installer resources.

## Archive support notes

RAGE archive TOCs vary across games and generations; several are encrypted or use game-specific binary tables. The app identifies the visible `RPF0`–`RPF9` magic, estimates TOC entropy, and parallel-scans for common asset signatures when a table is not decoded. It deliberately does not label an arbitrary TOC as decoded or claim to decrypt it.

The sample archive is an **RPF9 Studio test container**, not a Rockstar game archive. Its 16-byte header contains the `RPF9` magic, little-endian entry count and JSON TOC length, and the `R9ST` marker. The UTF-8 JSON table starts immediately after the header; payloads begin at 512-byte boundaries. The TOC has the form `{"format":"rpf9-studio/1","entries":[...]}`; entry offsets are absolute byte offsets, and sizes are exact. Payload data is padded to sector boundaries. RPF9 Studio can edit and repack this known format. Decoded Rockstar RPF9 archives support rebuild-to-copy edits (replace, rename, delete, and inject individual files). The app can also open a regular disk folder in a read-only browser view; it lists files and subfolders without importing them into an archive. Put a matching `game_scarlett_master.exe` next to the app or in a parent project folder for local key derivation; the app can also load a selected executable manually. No keys are bundled. Do not publish or redistribute the game executable: it is excluded by `.gitignore`. Rebuilt game archives cannot retain Rockstar's valid signature and generally need a compatible signature-check bypass/mod loader to load. Temporary nested-archive browsing copies remain read-only; edits are not reinserted into their parent. Unknown/encrypted game archives remain inspection-only until their TOC can be decoded.
