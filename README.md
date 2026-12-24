<p align="center">
  <img src="assets/ramzero-logo.png" width="110" alt="RamZero logo" />
</p>

<h1 align="center">RamZero</h1>

<p align="center">
  Lightweight Windows 10/11 memory cleaner written in pure Rust with zero external crates.
</p>

<p align="center">
  <img src="assets/ramzero-gui.png" width="336" alt="RamZero window" />
</p>

## Usage

Download prebuilt binaries for x64 or ARM64 from [Releases](https://github.com/pluck-me/ramzero/releases), or [build from source](#build).

```powershell
ramzero-gui.exe                 # tray app and compact window (F2 settings, F3 memory by app, Ctrl+F1 clean)
ramzero status                  # show memory usage
ramzero clean                   # clean with default preset (safe, default, gaming, full, max, ultra)
ramzero -E clean --preset max   # elevate via UAC for system caches and standby list
ramzero watch                   # live TUI
ramzero daemon                  # auto-clean in the background
ramzero daemon --trim-idle 10m  # also trim each app that nobody used for 10 minutes
ramzero daemon --stop           # stop it, also when it runs hidden
```

Run `ramzero --help` for all commands and options. Config lives in `%APPDATA%\ramzero\config.toml`.

"Skip-UAC startup task" in the Settings menu starts RamZero as administrator at logon, without a prompt. The task runs a copy in `C:\Program Files\RamZero\startup`, where no other program can change it. After an update, start the new version once: it closes an older one that still runs, and offers to replace that copy.

## Build

```powershell
cargo build --release
```

Outputs `target\release\ramzero.exe` and `target\release\ramzero-gui.exe`.

## License & Credits

[MIT](LICENSE). Inspired by [Mem Reduct](https://github.com/henrypp/memreduct) by Henry++ (independent codebase, not affiliated).
