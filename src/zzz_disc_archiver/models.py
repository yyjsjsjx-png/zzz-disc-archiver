"""Typed output schema (``snapshot.json``). See ``docs/schema.md``.

Compatibility rule: within one ``schema_version`` fields are only ever *added*;
renames or removals bump the version.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from . import __version__

SCHEMA_VERSION: Final = "2"

StatKey = Literal[
    "hp",
    "hp_pct",
    "atk",
    "atk_pct",
    "def",
    "def_pct",
    "crit_rate_pct",
    "crit_dmg_pct",
    "anomaly_proficiency",
    "anomaly_mastery_pct",
    "pen",
    "pen_ratio_pct",
    "impact_pct",
    "energy_regen_pct",
    "ether_dmg_pct",
    "ice_dmg_pct",
    "fire_dmg_pct",
    "electric_dmg_pct",
    "physical_dmg_pct",
    "wind_dmg_pct",
    # used only by 2-piece set bonuses
    "basic_atk_dmg_pct",
    "daze_pct",
    "aftershock_dash_dmg_pct",
    "shield_pct",
    "unknown",
]


class TwoPieceBonus(BaseModel):
    stat: StatKey
    value: float
    is_percent: bool


class DiscSetInfo(BaseModel):
    id: int
    slug: str
    name: str
    name_en: str = ""
    subtitle: str = ""
    two_piece_text: str = ""
    two_piece_bonus: TwoPieceBonus
    four_piece_text: str = ""


class StatDetail(BaseModel):
    property_id: int = Field(description="Game property id, e.g. 20103 = CRIT Rate")
    key: StatKey = Field(description="Stable snake_case stat key")
    name_zh: str
    name_en: str
    value: float = Field(description="Final value; percentages are in percent units (24.0 means 24%)")
    is_percent: bool
    base_value: int = Field(default=0, description="Raw per-roll value from the server")
    add_value: int = Field(default=1, description="Raw roll count (1 = initial roll)")
    rolls: int = Field(default=0, description="Upgrades landed on this substat (add_value - 1); 0 for main stats")


class DiscItem(BaseModel):
    uid: str = Field(description="Account-unique instance id")
    template_id: int
    set_id: int
    set_key: str = Field(description="Stable kebab-case set key, e.g. 'woodpecker-electro'")
    set_name_zh: str
    set_name_en: str
    slot: int = Field(ge=1, le=6)
    rarity: Literal["S", "A", "B", "UNKNOWN"] = "S"
    rarity_code: int = 4
    level: int = Field(ge=0, le=15)
    exp: int = 0
    break_level: int = 0
    main_stat: StatDetail
    sub_stats: list[StatDetail] = Field(default_factory=list)
    equipped_agent_id: int | None = None
    locked: bool = False
    discarded: bool = Field(default=False, description="Marked as trash in game")
    is_new: bool = False
    first_seen_at: str | None = Field(default=None, description="When this tool first saw the disc in a delta")
    updated_at: str | None = None


class WeaponItem(BaseModel):
    """W-Engine instance."""

    uid: str
    template_id: int
    level: int = 0
    phase: int = Field(default=1, description="Refinement 1..5")
    modification: int = Field(default=0, description="Ascension 0..5")
    exp: int = 0
    locked: bool = False
    is_new: bool = False
    equipped_agent_id: int | None = None


class AgentItem(BaseModel):
    """Agent progress and equipment."""

    id: int
    level: int = 1
    promotion: int = 0
    mindscape: int = 0
    weapon_uid: str | None = None
    equips: dict[str, str] = Field(default_factory=dict, description="slot ('1'..'6') -> disc uid")


class Snapshot(BaseModel):
    model_config = ConfigDict(json_schema_serialization_defaults_required=True)

    schema_version: Literal["2"] = SCHEMA_VERSION
    generator: str = f"zzz-disc-archiver {__version__}"
    protocol_version: str = ""
    region: str = Field(default="", description="Server region detected from the login handshake")
    player_uid: str = ""
    updated_at: datetime = Field(default_factory=datetime.now)
    last_full_sync: dict[str, str] = Field(
        default_factory=dict,
        description="Last full sync per category: discs/agents/weapons/materials -> ISO time",
    )
    complete: bool = Field(
        default=False,
        description="True once a full disc list has been received (login). Deltas alone are partial.",
    )
    total_discs: int = 0
    s_rank_count: int = 0
    lv15_count: int = 0
    locked_count: int = 0
    discarded_count: int = 0
    agents_count: int = 0
    weapons_count: int = 0
    materials_count: int = 0
    discs: list[DiscItem] = Field(default_factory=list)
    weapons: list[WeaponItem] = Field(default_factory=list)
    agents: list[AgentItem] = Field(default_factory=list)
    materials: dict[str, int] = Field(default_factory=dict, description="item id -> count")

    @model_validator(mode="before")
    @classmethod
    def _upgrade_v1(cls, data: Any) -> Any:
        if isinstance(data, Mapping) and data.get("schema_version") == "1":
            # The v2 stat model ignores the field retired in this version.
            return {**data, "schema_version": SCHEMA_VERSION}
        return data
