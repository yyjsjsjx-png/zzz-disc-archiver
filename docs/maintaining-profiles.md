# Maintaining game protocol profiles

The active profile in v0.1.0 is `zzz-3.4`. Game updates can change command IDs, protobuf field numbers, message names, and per-field XOR values. Inference requires decryptable login and session messages and enough unchanged instance IDs from the same account.

This guide covers updating the profile from your own captures and your previous export. Upstream projects can serve as an optional cross-check, but the update does not depend on them. Keep the license and third-party notices when you continue the project in a fork. [Third-party notices](../THIRD_PARTY_NOTICES.md)

## Where each piece comes from

| File under `src/zzz_disc_archiver/assets/` | Changes per update | Source without upstream data |
| --- | --- | --- |
| `profiles/<profile>/datamine.json`, `nap.json` | Yes | `infer-profile` derives command IDs, field numbers, and XOR values from your captures, using a snapshot exported before the update as known plaintext. |
| `xorSeeds` in `datamine.json` | Sometimes | `seed --online` derives them from the installed client and the official dispatch service. [Seed derivation](seed-derivation.md) |
| `profiles/<profile>/manifest.json` | Yes | Set `version` to the game protocol version. Exports and resume caches use it as `protocol_version`. |
| `catalog.json`, `disc_sets.json`, `stat_map.json` | When new content arrives | New sets decode as `Unknown set (ID)`. Add names and stable keys by hand. |
| `client_key.xml`, `ec2b_tables.json` | Not so far | Shared client protocol resources. If decryption fails with the correct seeds, check that the recording started before login and includes the full sync. A confirmed change to the login scheme requires separate work. |

The upstream [zzz_packet_capture](https://github.com/AleXu224/zzz_packet_capture) assets are dumped from the running client with GracefulDumper. When they exist for the new build, you can compare them with the inferred mapping.

## Before the update

Run `live` once on the current build and let it receive the full inventory at login. Keep a copy of the resulting `snapshot.json` with `complete: true`. That snapshot is the baseline for the next update. It must come from the same account.

## Update the profile

Run these commands from the repository root. Run `live` from an elevated 64-bit Windows terminal. Live capture records packets even when the current profile cannot decode the new build.

~~~powershell
uv sync
uv run zzz-disc-archiver seed --online
uv run zzz-disc-archiver live --out outputs/probe --record work/new-build.pcapng
uv run zzz-disc-archiver infer-profile work/new-build.pcapng --baseline baseline/snapshot.json --out src/zzz_disc_archiver/assets/profiles/zzz-3.5 --game-version 3.5
~~~

1. Compare `seed --online` with the bundled seeds. Pass any changed seed to `infer-profile` with `--seed REGION=HEX`.
2. Start the capture before logging in and wait for the full sync. Then lock and unlock a disc, equip and unequip a disc, level up a W-Engine without reaching the next level, and spend a material. Equipping a W-Engine only updates the agent, so it does not cover the W-Engine path. Dismantle a disc and a W-Engine if you want deletions covered, and switch the active team once to cover team panel updates. Each action supplies evidence for one incremental-sync path. If you missed an action, record it in a second capture while the game is still logged in and pass both captures. The second recording reuses the session key recovered from the first.
3. Run `infer-profile`. It accepts several captures, so you can add a second session for missing actions. It writes `manifest.json`, `datamine.json`, a minimal `nap.json`, and `inference.json` with the evidence, then decodes the captures with the new profile. Check that no consistency problems are reported and that the disc counts match the game.
4. Review `unresolved` in `inference.json`. Missing incremental paths name the action that would cover them. Optional fields stay unmapped when the baseline offers no evidence, such as `is_new` when no disc is marked new, or the potential toggle when every agent's potential is active. Before an update, leave one potential deactivated and one disc marked new if you can. Fields marked `encoding_ambiguous` need varying values to distinguish plain varint from ZigZag. The report omits capture filenames and the login UID XOR and still contains region and aggregate inventory data.
5. Set `DEFAULT_PROFILE` in [paths.py](../src/zzz_disc_archiver/paths.py) and ship the one current profile. Before switching, any command can try the new profile with `--profile DIR`.

Keep native JSON and CSV semantics stable. Change the snapshot schema version only for a breaking change to that output contract. [Snapshot schema](schema.md)

## Validate before handing it off

~~~powershell
uv run pytest
uv run zzz-disc-archiver replay work/new-build.pcapng --out outputs/profile-replay --json
uv run zzz-disc-archiver summary outputs/profile-replay/snapshot.json --json
uv run zzz-disc-archiver schema
uv run zzz-disc-archiver --version
~~~

1. Confirm the region, `complete: true`, and the `last_full_sync` entries. Compare a few discs, W-Engines, agent skill levels, and equipment links with the game.
2. Use a separate recording to check lock, equip, level, material, and deletion events. If incremental messages change field layouts or send partial updates, verify how they apply before relying on the generated profile.
3. Verify that `protocol_version` matches the profile manifest and `schema_version` matches the output of `schema`. Check `generator` against `--version`. For an optional local [Windows build](../README.md#build-a-windows-executable), compare `--version`, `schema`, and replay output with the source run.

Record the client build and channel, region, and the `inference.json` summary in the change. Version 3.4 has real CN capture evidence and a synthetic Asia test. Report other regions and channels according to the evidence available for that build, including Bilibili. Use synthetic fixtures for public tests. Keep PCAPNG files, inventory exports, session caches, and account identifiers local.
