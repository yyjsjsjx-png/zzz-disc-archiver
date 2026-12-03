# ZZZ Disc Archiver

[简体中文](README.zh-CN.md)

Archive your own Zenless Zone Zero Drive Discs, W-Engines, agents, and material counts from local network traffic. The bundled protocol profile covers game version 3.4. Login detection tries the known seeds for CN, Asia, America, Europe, and TW/HK/MO. CN is tested with real captures. The international regions are experimental, and the Bilibili channel is unverified.

## Start from source

From the repository root, run `uv sync` with Python 3.10 or later. For live capture, open an administrator terminal on 64-bit Windows 10 (2004 or later) or Windows 11. Live capture uses Windows Packet Monitor.

```powershell
uv run zzz-disc-archiver live --out outputs/live
```

Start the capture before you log in, then enter the game for a full disc sync. The export refreshes as inventory changes. Press Ctrl+C to stop. The same output directory can resume an active game session. If you changed inventory while the capture was stopped, log in again for a fresh baseline.

## Commands

| Command | Purpose |
| --- | --- |
| `live --out DIR --json` | Stream NDJSON events and write the current inventory. |
| `live --record FILE` | Also record game packets to a new PCAPNG file. |
| `replay FILE --out DIR` | Replay a PCAPNG offline. Add `--json` for NDJSON. |
| `seed --json` | List bundled seeds offline. |
| `seed --online --game-dir DIR` | Derive seeds through the official dispatch service for the installed client. |
| `schema` | Print the snapshot's JSON Schema. |
| `summary SNAPSHOT --json` | Read inventory counts and sync status without starting capture. |

`live` and `replay` accept `--region REGION` and repeatable `--seed REGION=HEX` overrides. `--lang en` and `--lang zh` set the CLI and CSV language. [Seed derivation](docs/seed-derivation.md)

## Exports

- `snapshot.json` has inventory details and reported sync status. `complete: true` means a full disc list was observed for the current account.
- `discs.csv` has one row per drive disc, with localized labels.
- `zod.json` is an interchange export that keeps every Drive Disc and its archived set key. Snapshot JSON and CSV can be used on their own.

Zenless Optimizer `1.15.0+zo` imports supported sets but displays Bloodwing Nocturne and Monument of the Star as Astral Voice. Use the snapshot or CSV for accurate set names across the full 3.4 inventory. [Zenless Optimizer](https://frzyc.github.io/zenless-optimizer/)

Keep your exports, `last_session.json`, and recorded packets private. A snapshot can include player and item identifiers. The session file stores local decoding state so capture can resume. Live capture and replay run passively. `seed --online` is the command that makes network requests. [Schema and events](docs/schema.md)

## Build a Windows executable

Run this from the repository root on 64-bit Windows.

```powershell
$project = (Get-Location).Path
uv run --with pyinstaller pyinstaller --onefile --name zzz-disc-archiver --specpath build --add-data "$project/src/zzz_disc_archiver/assets:zzz_disc_archiver/assets" --add-data "$project/LICENSE:licenses" --add-data "$project/licenses:licenses" --add-data "$project/THIRD_PARTY_NOTICES.md:licenses" src/zzz_disc_archiver/__main__.py
```

Running the executable without arguments starts live capture and may show a UAC prompt. Run `live --json` from an already elevated terminal to keep the event stream in the calling process.

## Related projects

- Upstream protocol and packet-capture reference. [AleXu224/zzz_packet_capture](https://github.com/AleXu224/zzz_packet_capture)
- Another packet-capture scanner. [pingwinekZ/zzz_packet_capture_0delay](https://github.com/pingwinekZ/zzz_packet_capture_0delay)
- Drive disc export tooling. [Treageer/zzz-drive-exporter](https://github.com/Treageer/zzz-drive-exporter)
- Game dialogue and language study tools. [Firebird55/Game-immersion-toolkit](https://github.com/Firebird55/Game-immersion-toolkit)

[MIT license](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md)
