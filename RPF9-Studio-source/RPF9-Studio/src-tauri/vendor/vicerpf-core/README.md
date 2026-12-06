# vicerpf-core

The library under [vicerpf](https://github.com/0x000NULL/vicerpf): open, decrypt, decode, name, verify
and rebuild the RPF9 archives of GTA VI (Xbox Series). Keys and cipher tables are read from the user's
own `game_scarlett_master.exe` at run time; nothing from the game is in this crate.

```rust
use vicerpf_core::{exe::Exe, rpf::Archive};
let exe = Exe::load("game_scarlett_master.exe".as_ref())?;
let a = Archive::open(&exe, "common.rpf".as_ref())?;
for e in &a.entries {
    let bytes = a.read(&exe, e)?;
}
```

The format: [docs/FORMAT.md](https://github.com/0x000NULL/vicerpf/blob/main/docs/FORMAT.md). MIT.
