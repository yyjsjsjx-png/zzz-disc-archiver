# Working with ZZZ Disc Archiver

Use `uv sync` to create the local environment and `uv run pytest` for the tests. Source lives in `src/zzz_disc_archiver`. The bundled version 3.4 profile is under `assets/profiles/zzz-3.4` inside the package.

For a game update, follow the [community profile maintenance guide](docs/maintaining-profiles.md).

## Using exports

- Run `uv run zzz-disc-archiver summary SNAPSHOT --json` to read counts and sync status.
- Use `snapshot.json` as the primary inventory interface. Run `uv run zzz-disc-archiver schema` for its JSON Schema. See [field and event semantics](docs/schema.md).
- For live monitoring, an already elevated 64-bit Windows terminal can run `uv run zzz-disc-archiver live --out DIR --json`. Parse each stdout line independently. When `inventory_updated` arrives, the updated snapshot is on disk.
- When the task calls for a full inventory, verify `complete` before using counts. A login during capture gives a fresh full-sync baseline. A partial snapshot can still contain useful deltas.
- Use `set_key`, stat `key`, and account-scoped string instance IDs to match entries. Treat name fields as display labels. A percent stat value of `24.0` represents 24%.
- `agents[].skills` holds base skill levels without Mindscape bonuses. `core` runs from 1 (unupgraded) to 7 (level F).
- `agents[].potential` gives the potential stage `id`, `level` (1–6), and whether it is `active`. Look up its effect by `id` in the game's potential data.
- `team_panels` holds the out-of-combat attribute-screen stats of the active field (exploration) team only. Use it to check computed stats, not as a full roster.
- Run `seed` offline by default. Use `seed --online` when the user intends to contact official dispatch endpoints.

Keep player exports, raw captures, and `last_session.json` local. Use synthetic fixtures in committed tests. Ask before sharing a user's exports with a remote service. Preserve field semantics within a snapshot schema version and bump it on breaking changes.
