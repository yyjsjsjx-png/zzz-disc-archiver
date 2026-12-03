# ZZZ Disc Archiver

[简体中文](README.zh-CN.md)

Archive your own Zenless Zone Zero Drive Discs, W-Engines, agents, and material counts from local network traffic. Read the data directly or use the versioned snapshot schema and JSON event stream to build on it. The bundled protocol profile covers game version 3.4. Login detection tries the known seeds for CN, Asia, America, Europe, and TW/HK/MO. CN is tested with real captures. The international regions are experimental, and the Bilibili channel is unverified.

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

- `snapshot.json` is the versioned inventory export for scripts and agents. It includes Drive Discs, W-Engines, agents, materials, game identifiers, localized labels, and sync status.
- `discs.csv` provides one row per drive disc with localized labels. Use the JSON snapshot for typed stats, stable keys, and relationships across inventory categories.

Use `schema` to obtain the JSON Schema and `summary SNAPSHOT --json` to check whether the current account has a full disc baseline.

Keep your exports, `last_session.json`, and recorded packets private. A snapshot can include player and item identifiers. The session file stores local decoding state so capture can resume. Live capture and replay run passively. `seed --online` is the command that makes network requests. [Schema and events](docs/schema.md)

## Build a Windows executable

Run this from the repository root on 64-bit Windows.

```powershell
$project = (Get-Location).Path
uv run --with pyinstaller pyinstaller --onefile --name zzz-disc-archiver --specpath build --add-data "$project/src/zzz_disc_archiver/assets:zzz_disc_archiver/assets" --add-data "$project/LICENSE:licenses" --add-data "$project/licenses:licenses" --add-data "$project/THIRD_PARTY_NOTICES.md:licenses" src/zzz_disc_archiver/__main__.py
```

Running the executable without arguments starts live capture and may show a UAC prompt. Run `live --json` from an already elevated terminal to keep the event stream in the calling process.

## Community maintenance

Use the version-update guide to refresh a game profile, verify the result, or continue the project in a fork. [Maintaining game protocol profiles](docs/maintaining-profiles.md)

## Related projects

- Upstream protocol and packet-capture reference. [AleXu224/zzz_packet_capture](https://github.com/AleXu224/zzz_packet_capture)
- Another packet-capture scanner. [pingwinekZ/zzz_packet_capture_0delay](https://github.com/pingwinekZ/zzz_packet_capture_0delay)
- Drive disc export tooling. [Treageer/zzz-drive-exporter](https://github.com/Treageer/zzz-drive-exporter)
- Game dialogue and language study tools. [Firebird55/Game-immersion-toolkit](https://github.com/Firebird55/Game-immersion-toolkit)

[MIT license](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md)
