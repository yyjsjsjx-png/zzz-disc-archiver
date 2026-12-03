"""Scalar wire encodings considered by profile inference."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from .wire import INTEGER_WIRES, Field, decode_integer


_TYPES_BY_WIRE = {0: ("uint32", "sint64"), 1: ("fixed64",), 5: ("fixed32",)}


@dataclass(frozen=True)
class NumberField:
    number: int
    scalar_type: str = "uint32"

    def read(self, record: Sequence[Field]) -> int | None:
        """Read a present scalar before applying the inferred XOR."""
        wire = INTEGER_WIRES[self.scalar_type]
        for field in record:
            if field.number == self.number and field.wire == wire:
                return decode_integer(field.value, self.scalar_type)
        return None


def number_fields(records: Iterable[Sequence[Field]]) -> set[NumberField]:
    wires: dict[int, set[int]] = {}
    for record in records:
        for field in record:
            wires.setdefault(field.number, set()).add(field.wire)
    return {
        NumberField(number, scalar_type)
        for number, choices in wires.items()
        if len(choices) == 1
        for wire in choices
        for scalar_type in _TYPES_BY_WIRE.get(wire, ())
    }
