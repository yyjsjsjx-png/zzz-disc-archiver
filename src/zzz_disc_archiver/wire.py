"""Minimal protobuf reader plus per-field XOR de-obfuscation driven by ``nap.json`` schemas."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


MAX_FIELD_NUMBER = (1 << 29) - 1


@dataclass(frozen=True)
class Field:
    number: int
    wire: int
    value: Any


def _varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    end = len(data)
    while offset < end:
        byte = data[offset]
        offset += 1
        if shift == 63 and byte > 1:
            raise ValueError("protobuf varint overflows uint64")
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return value, offset
        shift += 7
    raise ValueError("protobuf varint truncated")


def parse_fields(data: bytes) -> list[Field]:
    """Parse raw bytes into a flat list of protobuf fields."""
    fields: list[Field] = []
    offset = 0
    end = len(data)
    while offset < end:
        tag, offset = _varint(data, offset)
        number = tag >> 3
        wire = tag & 7
        if not 0 < number <= MAX_FIELD_NUMBER:
            raise ValueError("invalid protobuf field number")
        if wire == 0:
            val, offset = _varint(data, offset)
            fields.append(Field(number, wire, val))
        elif wire == 1:
            if offset + 8 > end:
                raise ValueError("protobuf fixed64 truncated")
            fields.append(Field(number, wire, int.from_bytes(data[offset : offset + 8], "little")))
            offset += 8
        elif wire == 2:
            size, offset = _varint(data, offset)
            if offset + size > end:
                raise ValueError("protobuf length-delimited field truncated")
            fields.append(Field(number, wire, data[offset : offset + size]))
            offset += size
        elif wire == 5:
            if offset + 4 > end:
                raise ValueError("protobuf fixed32 truncated")
            fields.append(Field(number, wire, int.from_bytes(data[offset : offset + 4], "little")))
            offset += 4
        else:
            raise ValueError(f"unsupported protobuf wire type {wire}")
    return fields


def decode_packed_varints(blob: bytes) -> list[int]:
    """Decode a packed repeated varint blob."""
    out: list[int] = []
    offset = 0
    end = len(blob)
    while offset < end:
        v, offset = _varint(blob, offset)
        out.append(v)
    return out


INTEGER_WIRES: dict[str, int] = {
    "int32": 0, "int64": 0, "uint32": 0, "uint64": 0,
    "sint32": 0, "sint64": 0, "bool": 0,
    "fixed64": 1, "sfixed64": 1, "fixed32": 5, "sfixed32": 5,
}

_NATIVE_WIRE: dict[str, int] = {
    **INTEGER_WIRES,
    "double": 1, "float": 5, "string": 2, "bytes": 2,
}


def decode_integer(value: int, scalar_type: str, xor_value: int = 0) -> int:
    """Undo ZigZag encoding and apply XOR in the native integer width."""
    if scalar_type in ("sint32", "sint64"):
        value = (value >> 1) ^ -(value & 1)
    decoded = value ^ xor_value
    if scalar_type in ("sint32", "sint64", "sfixed32", "sfixed64"):
        width = 32 if scalar_type.endswith("32") else 64
        decoded &= (1 << width) - 1
        if decoded >= 1 << (width - 1):
            decoded -= 1 << width
    return decoded


def _decode_packed_integers(blob: bytes, wire: int) -> list[int]:
    if wire == 0:
        return decode_packed_varints(blob)
    size = 8 if wire == 1 else 4
    if len(blob) % size:
        raise ValueError("protobuf packed fixed-width field is truncated")
    return [int.from_bytes(blob[i:i + size], "little") for i in range(0, len(blob), size)]


def decode_schema(
    data: bytes,
    schema: dict,
    schemas_by_name: dict[str, dict],
    *,
    depth: int = 0,
) -> tuple[list[Field], int, int]:
    """Decode ``data`` with a nap.json schema, undoing ``xor_value`` obfuscation on numeric fields.

    Returns ``(decoded_fields, matched_count, total_count)``.
    """
    if depth > 16:
        raise ValueError("protobuf nesting too deep")
    raw_fields = parse_fields(data)
    spec_by_num = {f["number"]: f for f in schema.get("fields", []) or []}

    out: list[Field] = []
    matches = 0
    total = len(raw_fields)

    for fld in raw_fields:
        spec = spec_by_num.get(fld.number)
        if spec is None:
            out.append(fld)
            continue

        ftype = spec.get("type", "")
        is_native = bool(spec.get("is_native_type"))
        is_enum = bool(spec.get("is_enum"))
        xor_val = int(spec.get("xor_value") or 0)
        is_repeated = bool(spec.get("repeated"))

        if is_enum:
            if fld.wire == 0:
                matches += 1
                out.append(Field(fld.number, 0, fld.value ^ xor_val))
            elif is_repeated and fld.wire == 2:
                vals = [v ^ xor_val for v in decode_packed_varints(fld.value)]
                matches += 1
                for v in vals:
                    out.append(Field(fld.number, 0, v))
            else:
                raise ValueError(f"enum field wire mismatch: {fld.number}")
        elif is_native:
            expected_wire = _NATIVE_WIRE.get(ftype)
            if ftype in INTEGER_WIRES and is_repeated and fld.wire == 2:
                vals = _decode_packed_integers(fld.value, INTEGER_WIRES[ftype])
                matches += 1
                out.extend(Field(fld.number, INTEGER_WIRES[ftype], decode_integer(v, ftype, xor_val)) for v in vals)
            elif expected_wire is not None and fld.wire == expected_wire:
                matches += 1
                val = decode_integer(fld.value, ftype, xor_val) if ftype in INTEGER_WIRES else fld.value
                out.append(Field(fld.number, fld.wire, val))
            else:
                raise ValueError(f"scalar field wire mismatch: {fld.number} ({ftype})")
        else:
            # nested message or map entry
            if fld.wire != 2:
                raise ValueError(f"message field must use wire type 2: {fld.number}")
            sub_schema = schemas_by_name.get(ftype)
            if sub_schema is not None:
                sub_fields, sub_m, sub_t = decode_schema(
                    fld.value, sub_schema, schemas_by_name, depth=depth + 1
                )
                matches += 1
                out.append(Field(fld.number, 2, sub_fields))
            else:
                # map<K, V> and unknown types: accept without descending
                matches += 1
                out.append(fld)

    return out, matches, total


def field_int(fields: list[Field], number: int, default: int = 0) -> int:
    for f in fields:
        if f.number == number and isinstance(f.value, int):
            return f.value
    return default


def field_bool(fields: list[Field], number: int, default: bool = False) -> bool:
    for f in fields:
        if f.number == number and isinstance(f.value, int):
            return bool(f.value)
    return default


def field_ints(fields: list[Field], number: int) -> list[int]:
    return [f.value for f in fields if f.number == number and isinstance(f.value, int)]


def field_messages(fields: list[Field], number: int) -> list[list[Field]]:
    return [f.value for f in fields if f.number == number and isinstance(f.value, list)]
