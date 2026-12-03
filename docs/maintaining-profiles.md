# Maintaining game protocol profiles

The active profile in v0.1.0 is `zzz-3.4`. Anyone with a checkout can update the bundled game data, test with their own client, and submit the changes.

If maintenance on the original repository pauses, fork the source and continue from a known working commit. Keep the license and third-party notices, record the protocol asset sources, and share the verification from your fork. The commands below use paths relative to the source checkout.

## Update the profile

Start with the [upstream protocol assets](https://github.com/AleXu224/zzz_packet_capture/tree/f86c1876ae03b2ffe6ccd4b043a944d11c8dfb8d/assets). Find the upstream revision for the intended game build, compare it with the current profile, and record the commit and local verification in the change. The bundled profile also contains locally verified mappings, so review the diff before replacing files. [Third-party notices](../THIRD_PARTY_NOTICES.md)

| File under `src/zzz_disc_archiver/assets/` | What to check |
| --- | --- |
| `profiles/<profile>/manifest.json` | Set `version` to the tested game protocol version. Exports and resume caches use this value as `protocol_version`. |
| `profiles/<profile>/datamine.json` | Initial seeds in `xorSeeds`, command IDs, and field mappings for login, full inventory, and incremental sync. |
| `profiles/<profile>/nap.json` | Protobuf definitions, including command and field numbers, types, and any field XOR values. Keep these aligned with `datamine.json`. |
| `client_key.xml`, `ec2b_tables.json` | Shared client protocol resources. Update them if the matching upstream resources and local tests establish a change. |
| `catalog.json`, `disc_sets.json`, `stat_map.json` | Disc templates, stat scaling, stable IDs, and display labels. Update entries for new sets or stats when needed. |

For a seed change, derive a candidate from the updated client and try it with `--seed REGION=HEX`. A successful login and matching inventory replay support updating just that entry in `xorSeeds`. If the login succeeds but full inventory or deltas decode incorrectly, check command IDs and protobuf fields against the new build. [Seed derivation](seed-derivation.md)

Activate the checked directory with `DEFAULT_PROFILE` in [paths.py](../src/zzz_disc_archiver/paths.py) and ship the one current profile. Keep native JSON and CSV semantics stable when updating wire data. Change the snapshot schema version only for a breaking change to that output contract. [Snapshot schema](schema.md)

## Validate before handing it off

Run these commands from the repository root. Run `live` from an elevated 64-bit Windows terminal and use fresh paths for the capture and outputs.

~~~powershell
uv sync
uv run pytest
uv run zzz-disc-archiver live --out outputs/profile-live --record work/profile-check.pcapng --json
uv run zzz-disc-archiver replay work/profile-check.pcapng --out outputs/profile-replay --json
uv run zzz-disc-archiver summary outputs/profile-replay/snapshot.json --json
uv run zzz-disc-archiver schema
uv run zzz-disc-archiver --version
~~~

1. Start capture before logging into your own game account. Wait for `session_ready` and `discs_full` in the inventory events. Confirm the region, `complete: true`, and the `last_full_sync` entries for the full replies captured.
2. Toggle a disc lock and equip or unequip a disc. Confirm the corresponding disc and agent deltas, and compare the recorded flags and equipment links with the game. Check any W-Engine or material messages touched by the change against a known in-game value. Stop the capture and replay it into a fresh directory. Confirm live and replay agree on the final inventory, IDs, and counts.
3. Verify `protocol_version` matches the profile manifest and `schema_version` matches the output of `schema`. Check `generator` against the tool's `--version`. Run `uv build` for the source distribution and wheel, then build the [Windows executable](../README.md#build-a-windows-executable). Run `--version`, `schema`, and the same offline replay with the executable and compare results.

Record the client build and channel, region, upstream commit, and the handshake, full-sync, and delta evidence in the change. Version 3.4 has real CN capture evidence and a synthetic Asia test. Report other regions and channels according to the evidence available for that build, including Bilibili. Use synthetic fixtures for public tests. Keep PCAPNG files, inventory exports, session caches, and account identifiers local.
