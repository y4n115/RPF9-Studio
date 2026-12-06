# RPF9 Studio

RPF9 Studio is a Windows desktop application for browsing RAGE `.rpf` game archives and inspecting their contents. It can also open a regular folder on your PC in a separate, read-only browser view. It is built with Tauri 2, Rust, and JavaScript; archive parsing and editing run locally on your computer.

> **Compatibility note:** `.rpf` is a family of formats, not one uniform format. RPF9 Studio does not support every game, archive, encryption scheme, TOC layout, or asset codec. It reports when a table cannot be decoded and keeps unsupported archives read-only rather than pretending they were parsed successfully.

## What it does

### Browse archives and folders

- Opens `.rpf` files and displays archive metadata, detected format, entry count, file sizes, and a navigable folder tree when the archive table can be decoded.
- Lets you search/filter the displayed tree by path or filename.
- Recognizes visible RPF0–RPF9 magic values and can inspect raw archive data and scan for selected asset signatures when it cannot decode a table of contents (TOC). Raw signature hits are clues, not a decoded file listing.
- Opens ordinary local folders with **Open Folder…**. This mode lists files and subfolders and lets you inspect file contents; it does not import the folder into an archive or modify its files. Symbolic links and special filesystem objects are not followed. The current safety cap is 2,000,000 files.
- Opens supported nested archives as temporary browsing copies. Those nested views are read-only and cannot be written back into their parent archive.

### Inspect and preview files

- Provides a hex/byte view with offset navigation and basic integer/float interpretation.
- Provides a text view for small text-like files and can format JSON for inspection.
- Previews supported DDS textures and WAV/OGG audio.
- Provides basic geometry previews for OBJ, GLB, and self-contained glTF files.
- Recognizes several Rockstar resource extensions (such as YDR/YDD/YFT/YTD/YBN/YMAP) but does **not** decode their RSC7 resource graphs or provide a full native 3D preview for those resources.
- Preview support depends on the file type, codec, archive entry form, and size. For example, text preview is limited to 2 MiB and media preview to 64 MiB. A preview is not a guarantee that every file with that extension can be decoded.

### Edit supported archives

For formats and TOCs the app can decode and rebuild, it queues edits in a transaction list with undo/redo and exports a rebuilt archive to a **separate output path**. It refuses to overwrite the source archive. Depending on the decoded format, available operations include:

- Replace an existing file from disk.
- Edit supported text or individual bytes.
- Rename files and, where represented by the TOC, folders.
- Delete files and folders.
- Inject an individual file at a chosen archive path.

The Studio-generated sample container supports editing for testing. Decoded Rockstar RPF9 archives support rebuild-to-copy replacement, rename, delete, and **individual-file** injection. The RPF7 table form implemented by this app supports rebuild-to-copy editing and individual-file injection when its TOC can be decoded. An encrypted, unknown, or unsupported table remains inspection-only. **Whole-folder injection is not supported.**

Edits are bounded to avoid unbounded memory use: Rockstar RPF9 replacement/byte-edit data is limited to 256 MiB per file and 1 GiB combined per rebuild. RPF9 previews are limited to 64 MiB and extraction to 256 MiB per file. Format-specific TOC, chunk, entry-count, and filesystem limits also apply. If the app rejects an operation or cannot validate a rebuilt archive, do not treat that output as usable; the source remains unchanged.

## RPF9 keys and filename names

Rockstar RPF9 archives may need game-specific keys to decrypt their TOC. RPF9 Studio can derive those keys locally from a matching `game_scarlett_master.exe`, either discovered in nearby project/app directories or selected with **Game EXE…**. The executable is **not included**. The app does not bundle extracted keys. Do not add or redistribute the game executable in this repository or release.

Archive paths may be stored as hashes instead of readable names. The app includes a names database for resolving known names and can load a user-selected plain-text or gzip names list. Some paths may remain hash/index labels when no unique name can be resolved; ambiguous names are not safe to rename.

## Important limitations and safety

- A decoded table is required for archive editing. Detecting an RPF magic value or finding asset signatures does not mean the TOC is understood.
- RPF support is format/layout-specific. Some uncommon TOC layouts, entry forms, resource forms, or codecs are unsupported and fail closed.
- Rebuilding a Rockstar RPF9 archive does **not** preserve Rockstar's valid signature. Rebuilt game archives generally need a compatible signature-check bypass or mod loader to load. This app does not provide one.
- A nested archive view is a temporary copy for browsing; changes cannot be reinserted into the parent archive.
- RPF9 Studio's **Generate Test RPF9…** action creates this application's own test container. It is **not** a Rockstar RPF9 archive and should not be used as evidence of game-archive compatibility.
- Folder browsing is read-only. Files are read in bounded slices for preview; the app does not offer a folder-wide import or copy operation.
- Keep an untouched backup of important archives. Modifying or loading game files may violate a game's terms or cause data loss; use this tool only with files you are authorized to inspect or modify.

## What can I use it for?

RPF9 Studio is intended for local inspection and supported edits of RAGE game archives. Example workflows include:

- **GTA VI modding experiments:** inspect a GTA VI `.rpf`, browse its decoded contents, replace or inject an individual supported file, rename/delete supported entries, and export a separate modified archive for testing. This is only possible when the archive's TOC and entry format are supported and decoded. It is not a one-click mod maker, does not create GTA VI assets, and does not install or activate mods in the game.
- **Inspecting game assets:** browse an archive, search names, inspect bytes/text, preview supported DDS/WAV/OGG or OBJ/GLB/glTF files, or export an entry for use in another tool.
- **Comparing or preparing archive changes:** make a controlled set of replacements or path changes, undo/redo queued changes, and write the result to a new archive file while keeping the original untouched.
- **Exploring loose files:** open an ordinary folder in read-only mode to browse and preview files without changing or importing them.
- **Learning and testing:** generate the app's sample archive to explore the interface and test supported edit/export behavior. The sample is not a GTA VI archive.

For GTA VI in particular, treat every rebuild as experimental: RPF9 Studio cannot preserve Rockstar's valid archive signature, and the game may reject a rebuilt archive unless a compatible, independently obtained signature-check bypass or mod loader is available. The app does not supply or configure such a bypass/loader. Only modify files you are authorized to use, keep backups, and follow applicable game/platform rules.

## Why use RPF9 Studio?

No archive tool is best for every game or format, and this project does not claim broader compatibility than other tools. Its intended advantages are a different combination of workflow and safeguards:

- **Local desktop workflow:** archive inspection, name resolution, key derivation, and supported edits happen on the user's machine; archive contents and the game executable are not features that need to be uploaded to a project server.
- **Non-destructive export:** edits are rebuilt and validated as a separate output instead of overwriting the input archive.
- **Honest compatibility behavior:** unknown/encrypted TOCs and unsupported cases are exposed as limitations, not presented as a successful decoded tree.
- **Convenient inspection in one app:** tree browsing, search, byte/text inspection, selected media previews, and a read-only normal-folder browser are combined in one desktop interface.
- **Local RPF9 setup:** users can derive keys from their own matching game executable and resolve names using the supplied or selected names list, without keys or the executable being bundled.

These are project design goals, not a claim that RPF9 Studio is faster, safer in every situation, or more compatible than a specific alternative. Check the compatibility notes above before using it for a particular game or archive.

## Download

Prebuilt installers currently target **Windows x64**:

- NSIS setup executable: `RPF9-Studio-0.1.0-Windows-x64-Setup.exe`
- MSI package: `RPF9-Studio-0.1.0-Windows-x64.msi`

When published, these files should be attached to a GitHub Release. macOS and Linux installers are not currently provided. The Windows app uses the WebView2 runtime, which is present on most current Windows 10/11 installations.

## Build from source (Windows)

See [BUILD_WINDOWS_SETUP.md](BUILD_WINDOWS_SETUP.md) for detailed prerequisites and setup notes. You need Node.js LTS, Rust stable with the MSVC target, Visual Studio C++ Build Tools, and the WebView2 runtime to run the app.

```powershell
npm install
npm run tauri dev
```

Build the Windows installer bundles with:

```powershell
npm run tauri build
```

The NSIS and MSI packages are written under `src-tauri/target/release/bundle/`. Other operating systems require their native build toolchains and have not been verified by this project.

## Project contents, names data, and licensing

- The RPF9 core code is vendored at `src-tauri/vendor/vicerpf-core/`; its upstream source and MIT license are documented there.
- Names database attribution and included license/notice files are documented in [THIRD_PARTY_NOTICES.md](src-tauri/THIRD_PARTY_NOTICES.md) and `src-tauri/resources/`.
- Third-party components retain their own licenses. **No project-wide license for original RPF9 Studio code is currently declared.** Do not assume the whole repository is licensed for reuse until its owner adds one.
- The local game executable is excluded by `.gitignore` and must never be included in a source archive or release.
