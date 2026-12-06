//! GTA VI RPF9 archives: open, decrypt and decode them (`rpf`), with keys and cipher tables taken from
//! the user's own `game_scarlett_master.exe` (`exe`); name their entries (`hash`, `names`); check them
//! (`verify`); and write changed copies (`write`). The format is described in docs/FORMAT.md of the
//! repository. Nothing from the game is part of this crate.
//!
//! ```no_run
//! use vicerpf_core::{exe::Exe, rpf::Archive};
//! let exe = Exe::load("game_scarlett_master.exe".as_ref())?;
//! let a = Archive::open(&exe, "common.rpf".as_ref())?;
//! for e in &a.entries {
//!     let bytes = a.read(&exe, e)?;
//!     println!("{:016x} {} bytes", e.name, bytes.len());
//! }
//! # anyhow::Ok(())
//! ```

pub mod crypto;
pub mod exe;
pub mod hash;
pub mod names;
#[cfg(not(target_arch = "wasm32"))]
pub mod plugin;
pub mod rpf;
pub mod verify;
pub mod write;
