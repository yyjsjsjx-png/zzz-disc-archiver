# Snapshot schema v1

Run `zzz-disc-archiver schema` to generate the JSON Schema (Draft 2020-12) for `snapshot.json`. The top-level version is the string `"1"`. Compatible additions can appear within one schema version. Removals or renames require a new version.

| Field | Meaning |
| --- | --- |
| `schema_version`, `generator`, `protocol_version` | Schema version, tool/version label, and game protocol profile version. |
| `player_uid`, `region` | Player ID and detected server region. Empty strings mean unknown. |
| `updated_at` | Time the archive last applied an update. |
| `last_full_sync` | ISO 8601 times keyed by `discs`, `agents`, `weapons`, `materials`, or `team_panel`. Categories without an observed full sync are absent. |
| `complete` | The current account has an observed full drive disc baseline, including an empty full list. This flag describes the disc baseline. A gap or a pause can leave newer inventory changes unobserved. |
| `total_discs`, `s_rank_count`, `lv15_count`, `locked_count`, `discarded_count` | Drive disc counts. `lv15_count` counts level-15 S-rank discs. |
| `agents_count`, `weapons_count`, `materials_count` | Counts of agents, W-Engine instances, and material types present in the archive. |
| `discs`, `weapons`, `agents`, `materials` | Inventory collections. `materials` maps string item IDs to quantities. |
| `team_panels` | Stat panels of the active field team, the party used for free exploration, as last sent at login or on a team change. Empty until one is observed. |

Drive disc and W-Engine instance IDs are decimal strings. Keep them as strings to preserve precision and compare them within an account. `agents[].equips` maps slot strings `"1"` through `"6"` to drive disc instance IDs. An unequipped disc has `equipped_agent_id: null`.

`agents[].skills` holds base skill levels without Mindscape bonuses. The keys are `basic`, `special`, `dodge`, `chain`, and `assist`, with levels 1 through 12, and `core`, where 1 is the unupgraded core skill and 7 is level F. A skill type the tool does not recognize appears as `type_N`. Snapshots from profiles without skill data have an empty object.

`agents[].potential` describes potential awakening for the agents that have it and is `null` otherwise. `id` is the potential stage ID, which keys the effect in the game's potential data. `level` runs from 1 (I) to 6 (VI) and is derived as `id - agent_id * 100 + 1`. `active` mirrors the in-game toggle that activates the potential effect.

Each `team_panels` entry has an `agent_id` and `stats`, which maps game property IDs to the server's integer values. The values match the agent's attribute screen outside combat, so they exclude in-combat and team buffs. Three-digit IDs hold the displayed totals: 111 HP, 121 ATK, 131 DEF, 122 Impact, 201 CRIT Rate, 211 CRIT DMG, 231 PEN Ratio, 232 PEN, 305 Energy Regen, 312 Anomaly Proficiency, and 314 Anomaly Mastery. Five-digit IDs follow the disc stat scheme and hold components, such as 12101 base ATK, 12102 ATK%, and 12103 flat ATK. Rates use basis points, so 1460 means 14.6%. Energy regen is scaled by 100, so 120 means 1.2. Other IDs are passed through unchanged.

A disc has `template_id`, `set_id`, `set_key`, `set_name_zh`, `set_name_en`, `slot`, `rarity`, and `level`. `main_stat` and each element of `sub_stats` have a stable stats `key`, a numeric `property_id`, and Chinese and English display names. `value` uses percent units when `is_percent` is true. For example, a value of `24.0` represents 24%. `add_value` retains the wire roll count, which includes the initial roll. `rolls` counts upgrades on a substat. Numeric property IDs and archive stat keys remain available independently of display labels.

Full sync replaces the corresponding category. Deltas update an existing baseline or build a partial snapshot. Switching accounts clears the previous account's inventory in that output directory. Use separate directories if you need to retain multiple accounts.

## Machine-readable output

`live --json` and `replay --json` write one UTF-8 JSON object per stdout line. Each object has a `kind`. Future versions may add fields or event kinds.

| Kind | Additional fields |
| --- | --- |
| `capture_started` | `resume_available` indicates whether the saved session can be tried. |
| `login_detected`, `session_ready`, `session_resumed` | `region` when known. |
| `inventory_updated` | Snapshot counts and sync metadata, plus `events` listing the protocol changes in this packet. |
| `warning`, `error` | A `code` and localized `message`. A packet-gap warning may include `cmd_id`. |
| `capture_stopped` | Confirms a normal live shutdown. |
| `replay_finished` | Snapshot counts, sync metadata, and `udp_packets`. |

During live capture, each output is atomically replaced before `inventory_updated` is emitted. During replay, files are written at the end. Each file is replaced independently. `summary SNAPSHOT --json` emits one JSON object containing counts and sync metadata. The machine summaries omit player UIDs, network flow IDs, and session secrets.

## CSV

`discs.csv` is a UTF-8 CSV with a byte-order mark. It has one row per drive disc and supports Chinese and English column labels and display names. Substats occupy up to four display columns. Use the JSON snapshot for stable keys, typed stat values, and account-scoped equipment links.
