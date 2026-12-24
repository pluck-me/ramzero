<p align="center">
  <img src="assets/ramzero-logo.png" width="130" alt="RamZero logo" />
</p>

<h1 align="center">RamZero</h1>

<p align="center">A memory cleaner and inspector for Windows 10 and 11, written in Rust with no external crates.</p>

RamZero shows where your RAM is going and can push some of it back to free. There's a command-line tool, `ramzero.exe`, and a small tray app, `ramzero-gui.exe`. Both call Win32 and the NT API directly and share the same cleaning code.

Windows already manages memory well on most machines, and it hands standby memory to programs that ask for it. RamZero is for the times you want to do it yourself: a browser is sitting on several GB you need for something else, the standby list has grown huge before a game, or you just want to see what's in there.

## Quick start

[Build it](#building), then run these from `target\release` or put that folder on your `PATH`:

```powershell
ramzero status                          # RAM, commit, pagefiles, cache, kernel pools, standby P0-P7
ramzero analyze                         # health grade A-F, bottlenecks and a suggested command
ramzero clean --preset safe --dry-run   # list what a clean would do, change nothing
ramzero clean --preset safe
```

None of those need Administrator.

## With and without Administrator

As a standard user you can look at everything above, trim your own processes and suspended apps, flush the DNS cache, and lower the memory priority of background processes. That's 4 of the 12 cleaning regions.

The other 8 are system-wide and need Administrator: the global working set, system file cache, modified file cache, registry cache, memory combining, the modified page list, standby priority 0, and the full standby list.

If you run `clean` without Administrator, it skips the regions it can't touch and does the 4 user-level ones instead, even if your preset didn't include them. Pass `--no-fallback` to turn that off.

Add `-E` to any one-shot command to get a UAC prompt. The elevated copy runs hidden, and its output is printed in your terminal once it finishes:

```powershell
ramzero -E clean --preset full
```

Don't use `-E` with `watch`, because the live view would end up in that hidden copy. Open an Administrator terminal for it.

## Cleaning

| Preset | What it does | Full standby or modified purge |
|---|---|---|
| `safe` | Trims processes over 32 MiB except the one in front, plus suspended apps, DNS, registry cache, memory combining and standby priority 0 | No |
| `default` | Empties every working set and flushes the file, registry and DNS caches, plus combining and standby priority 0 | No |
| `gaming` | Purges the whole standby list and trims suspended apps, leaving running apps' working sets alone | Standby |
| `full` | `default` plus the modified list and the full standby list | Both |
| `max` | `full` with a harder per-process trim and a second pass | Both |
| `ultra` | All 12 regions, up to 3 passes, stopping early once a pass frees very little | Both |

The table describes elevated runs. Without Administrator, `gaming` also trims your background apps because of the fallback.

You can pick regions yourself, too:

```powershell
ramzero -E clean --regions standby-list,modified-list
ramzero -E clean --preset default --exclude code,obs64
```

### What it costs

The standby list is mostly cached file data. After you purge it, the next read of those files goes to disk. Flushing the modified list writes dirty pages out to disk or the pagefile. Either one can cause a short freeze or stutter, especially on a slow drive.

Trimming a working set doesn't delete the program's memory. The pages move to the standby and modified lists, and the program faults them back in when it needs them. If you trim something you're actively using, expect it to feel slow for a moment.

`default`, `full`, `max` and `ultra` empty the working set of every process, including the one in front. With `default` or `full`, add `--protect-foreground` or `--exclude` to switch to per-process trimming that respects both.

`ultra` and the non-admin fallback also lower the memory priority of background processes. RamZero doesn't raise it again, so it lasts until those programs restart.

## Trimming one program

```powershell
ramzero top --limit 15 --sort ws
ramzero trim --name chrome,msedge --hard-trim
ramzero trim --suspended-only
```

`--name` matches substrings, so `msedge` also catches `msedgewebview2.exe`. Add `--dry-run` to see the list first.

## Live view

```powershell
ramzero watch
```

Keys: `s` safe, `c` default, `g` gaming, `f` full, `m` max, `u` ultra, `p` pause, `q` quit. The cleaning keys act immediately.

## Running in the background

```powershell
ramzero -E daemon --threshold 85 --standby-threshold-mb 2048 --modified-threshold-mb 512 --cooldown 60s
```

This cleans when RAM use reaches 85%, when standby passes 2 GiB, or when the modified list passes 512 MiB, with at least 60 seconds between those cleanups. Add `--interval 30m` for a fixed schedule, or `--pause-when-running game.exe` to leave it idle during a game.

RAM and interval cleanups skip the modified list and the full standby list unless you pass `--allow-freeze`. The two list thresholds purge them, since that's what you asked for. At 92% RAM the daemon switches to a stronger preset; `--no-escalate` stops that.

With `-E` the daemon runs hidden, so end it from an elevated Task Manager. To start it at every logon without a UAC prompt, install the scheduled task:

```powershell
ramzero -E task install --mode daemon -- --threshold 85
ramzero task status
ramzero -E task uninstall
```

## Desktop app

<p align="center">
  <img src="assets/ramzero-gui.png" width="336" alt="RamZero window showing physical memory, commit, system working set, and standby and health readings" />
</p>

```powershell
ramzero gui                # or run ramzero-gui.exe
ramzero gui --minimized    # start in the tray
ramzero -E gui             # start as Administrator
```

The tray icon shows RAM use as a number, orange from 70% and red from 90%. Left-click shows or hides the window and middle-click cleans. Ctrl+F1 cleans from anywhere without asking for confirmation. The arrow beside `Clean memory` runs a single preset or region.

Automatic cleaning is off by default. You can turn it on above a RAM percentage, on a timer, or when standby passes a limit. The Settings menu also has a startup task that opens the app elevated in the tray at logon. You need to be running as Administrator to add it.

To clean every minute, choose `Settings > Clean every > 1 min`, or put this in `%APPDATA%\ramzero\config.toml` and restart the app:

```toml
[daemon]
interval_secs = 60
```

The app rounds this up to whole minutes. If you change the interval in the app later, your choice sticks until the value in the file changes. The CLI daemon reads the same setting. Timed cleans leave out the modified list and the full standby list unless you also set `allow_freeze_regions = true`.

## Compared with Mem Reduct

[Mem Reduct](https://github.com/henrypp/memreduct) is the tool this one is modelled on. If you only want a tray cleaner, it's the more established choice.

| | RamZero | Mem Reduct |
|---|---|---|
| Language | Rust, 0 external crates | C |
| Windows versions | 10 and 11 | 7 SP1 and later, including ARM64 |
| Without Administrator | Inspection and 4 regions | Cleaning needs Administrator |
| Regions | The same 8 system-wide ones, plus DNS, suspended apps, per-process trim and background priority | 8 |
| Passes | 1 to 3, depending on preset | 1 |
| Command line | Reports, `--json`, per-process trim, live view, daemon | Cleaning switches |
| Tray icon, hotkey, automatic cleaning, UAC skip | Yes | Yes |

There's no head-to-head benchmark here. These are RamZero's own numbers on Windows 11 build 26300:

| Measurement | Result |
|---|---|
| CLI and daemon working set after self-trim | about 72 KiB |
| Minimized GUI working set | about 92 KiB |
| Memory snapshot | 30.2 µs |
| Health check, given a snapshot and process list | 7.2 µs |
| Process scan (220 processes, one syscall) | 4.04 ms |
| Trimming `ram_hog.exe`, a 1 GiB test program | 1.01 GiB to 0 B working set in 589 ms |

The two footprint figures are that low because RamZero trims itself with the same calls it uses on other programs. The CLI uses about 7 MiB before the trim, and its private memory stays around 1.5 MiB. Timings depend on load: with the machine busy, the scan took 9 to 20 ms. Run `ramzero bench` to get your own.

## Other commands

```powershell
ramzero doctor                  # elevation, privileges and which kernel APIs are available
ramzero history                 # past cleanups
ramzero config init --portable  # keep the config and history next to the exe
```

`ramzero <command> --help` lists every option. `status`, `analyze`, `clean`, `trim`, `top`, `history`, `doctor` and `bench` accept `--json`.

## Building

You need a Rust toolchain on Windows.

```powershell
cargo test
cargo build --release
```

The build produces `ramzero.exe` and `ramzero-gui.exe` in `target\release`. Keep them in the same folder, or `ramzero gui` won't find the window.

## Credits

Thanks to Henry++ for [`henrypp/memreduct`](https://github.com/henrypp/memreduct). RamZero's approach to cleaning through the NT API and the compact, classic Windows layout of its window were both inspired by Mem Reduct.

RamZero is an independent Rust project. It contains no Mem Reduct code and isn't affiliated with or endorsed by Henry++.
