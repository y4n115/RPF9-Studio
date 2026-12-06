//! Converters for entry formats, built in or added without changing vicerpf.
//!
//! [`Converter`] is what `vicerpf convert` and `vicerpf mod pack` use for one format: whether it handles
//! an entry, the file it makes of it, and (optionally) the entry it makes of that file edited. Programs
//! built on vicerpf-core implement it directly. Everyone else adds a format with a command plugin: a
//! JSON manifest in the plugins folder (`<vicerpf data folder>/plugins/*.json`, or `VICERPF_PLUGINS`):
//!
//! ```json
//! { "name": "ydr-obj", "match": "*.zdr", "magic": "", "ext": "obj",
//!   "convert": ["python", "zdr2obj.py"], "back": ["python", "obj2zdr.py"] }
//! ```
//!
//! `match` is a glob on the entry's name (`*` and `?`), `magic` the hex its contents start with (either
//! may be empty, not both). `convert` gets the entry's decoded bytes on stdin and writes the file on
//! stdout; `back` gets the edited file on stdin, the original entry's bytes in the file named by
//! `VICERPF_ORIGINAL`, and writes the new entry on stdout. Both get `VICERPF_ENTRY` (the entry's name).
//! The commands run in the manifest's folder. A plugin comes before the built-in converters, so it can
//! also replace one.

use anyhow::{bail, ensure, Context, Result};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// One entry format, both ways.
pub trait Converter: Send + Sync {
    /// Shown in messages.
    fn name(&self) -> &str;
    /// The extension of the file it makes (`<entry>.<ext>`).
    fn ext(&self) -> &str;
    /// Whether it handles the entry `name` holding `data`.
    fn handles(&self, name: &str, data: &[u8]) -> bool;
    /// The file it makes of the entry.
    fn convert(&self, name: &str, data: &[u8]) -> Result<Vec<u8>>;
    /// The entry it makes of `file` (edited), given the original entry; None when it does not convert back.
    fn back(&self, _name: &str, _original: &[u8], _file: &[u8]) -> Option<Result<Vec<u8>>> {
        None
    }
}

/// A command plugin (module docs).
pub struct CommandPlugin {
    pub name: String,
    pub dir: PathBuf,
    pub glob: String,
    pub magic: Vec<u8>,
    pub ext: String,
    pub convert: Vec<String>,
    pub back: Vec<String>,
}

/// `*` and `?` over the whole name, case-insensitively.
pub fn glob(pat: &str, s: &str) -> bool {
    let (p, s): (Vec<char>, Vec<char>) = (
        pat.to_ascii_lowercase().chars().collect(),
        s.to_ascii_lowercase().chars().collect(),
    );
    let (mut pi, mut si, mut star, mut mark) = (0, 0, None, 0);
    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = si;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

fn run(
    dir: &Path,
    argv: &[String],
    name: &str,
    stdin: &[u8],
    original: Option<&Path>,
) -> Result<Vec<u8>> {
    let (prog, args) = argv.split_first().context("empty command")?;
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .current_dir(dir)
        .env("VICERPF_ENTRY", name)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if let Some(o) = original {
        cmd.env("VICERPF_ORIGINAL", o);
    }
    let mut child = cmd.spawn().with_context(|| format!("running {prog}"))?;
    let mut input = child.stdin.take().unwrap();
    let data = stdin.to_vec();
    let feed = std::thread::spawn(move || input.write_all(&data));
    let out = child.wait_with_output()?;
    let _ = feed.join();
    ensure!(out.status.success(), "{prog} failed ({})", out.status);
    Ok(out.stdout)
}

impl Converter for CommandPlugin {
    fn name(&self) -> &str {
        &self.name
    }
    fn ext(&self) -> &str {
        &self.ext
    }
    fn handles(&self, name: &str, data: &[u8]) -> bool {
        (self.glob.is_empty() || glob(&self.glob, name)) && data.starts_with(&self.magic)
    }
    fn convert(&self, name: &str, data: &[u8]) -> Result<Vec<u8>> {
        run(&self.dir, &self.convert, name, data, None)
            .with_context(|| format!("plugin {}", self.name))
    }
    fn back(&self, name: &str, original: &[u8], file: &[u8]) -> Option<Result<Vec<u8>>> {
        if self.back.is_empty() {
            return None;
        }
        Some(
            (|| {
                let tmp = std::env::temp_dir().join(format!(
                    "vicerpf-original-{}-{:x}",
                    std::process::id(),
                    crate::hash::name64(name)
                ));
                std::fs::write(&tmp, original)?;
                let r = run(&self.dir, &self.back, name, file, Some(&tmp));
                let _ = std::fs::remove_file(&tmp);
                r
            })()
            .with_context(|| format!("plugin {}", self.name)),
        )
    }
}

/// The command plugins in `dir` (`*.json`), sorted by file name; none when it does not exist.
pub fn load(dir: &Path) -> Result<Vec<CommandPlugin>> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Ok(Vec::new());
    };
    let mut files: Vec<PathBuf> = rd
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    files
        .iter()
        .map(|f| parse(f).with_context(|| format!("plugin {}", f.display())))
        .collect()
}

/// One manifest.
fn parse(path: &Path) -> Result<CommandPlugin> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?).context("not JSON")?;
    let string = |k: &str| v[k].as_str().unwrap_or_default().to_string();
    let list = |k: &str| -> Vec<String> {
        v[k].as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().map(String::from))
            .collect()
    };
    let magic_hex = string("magic");
    ensure!(
        magic_hex.len() % 2 == 0 && magic_hex.is_ascii(),
        "magic: hex digits"
    );
    let magic = (0..magic_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&magic_hex[i..i + 2], 16))
        .collect::<std::result::Result<Vec<u8>, _>>()
        .context("magic: hex digits")?;
    let p = CommandPlugin {
        name: string("name"),
        dir: path.parent().unwrap_or(Path::new(".")).to_path_buf(),
        glob: string("match"),
        magic,
        ext: string("ext"),
        convert: list("convert"),
        back: list("back"),
    };
    if p.name.is_empty() || p.ext.is_empty() || p.convert.is_empty() {
        bail!("name, ext and convert are needed");
    }
    ensure!(
        !p.glob.is_empty() || !p.magic.is_empty(),
        "match or magic is needed"
    );
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob("*.zdr", "picador_wheel.ZDR"));
        assert!(glob("pic?dor*", "picador.zft"));
        assert!(!glob("*.zdr", "picador.zft"));
        assert!(glob("*", ""));
    }

    #[test]
    fn manifests_parse() {
        let dir = std::env::temp_dir().join(format!("vicerpf-plugin-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.json"), r#"{ "name": "t", "match": "*.zdr", "magic": "4d5a", "ext": "obj", "convert": ["python", "x.py"], "back": [] }"#).unwrap();
        let p = load(&dir).unwrap();
        assert_eq!(
            (
                p[0].name.as_str(),
                p[0].ext.as_str(),
                p[0].magic.as_slice(),
                p[0].convert.len()
            ),
            ("t", "obj", &b"MZ"[..], 2)
        );
        assert!(
            p[0].handles("a.zdr", b"MZ..")
                && !p[0].handles("a.zdr", b"..")
                && p[0].back("a", b"", b"").is_none()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
