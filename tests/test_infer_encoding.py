"""Scalar encoding changes in reshuffled builds."""

import json
import random

import pytest
from test_infer import SEED, _build_profile, _comparable, _replay, _write_capture

from zzz_disc_archiver.infer import infer_profile
from zzz_disc_archiver.infer_numeric import NumberField, number_fields
from zzz_disc_archiver.wire import MAX_FIELD_NUMBER, decode_schema, field_ints, parse_fields


def _spec(number, scalar_type, xor, *, repeated=False):
    return {
        "number": number,
        "type": scalar_type,
        "is_native_type": True,
        "xor_value": xor,
        "repeated": repeated,
    }


def test_numeric_schema_undoes_encoding_before_xor():
    schema = {"fields": [
        _spec(1, "sint64", 3),
        _spec(2, "fixed32", 9),
        _spec(3, "fixed64", 9),
        _spec(4, "sint32", 3, repeated=True),
        _spec(5, "fixed32", 9, repeated=True),
        _spec(6, "sfixed32", 0x8000_0001),
    ]}
    data = (
        b"\x08\x11"  # ZigZag(-9), -9 ^ 3 == -12
        b"\x15\x04\x00\x00\x00"  # 4 ^ 9 == 13
        b"\x19\x04\x00\x00\x00\x00\x01\x00\x00"  # fixed64 high bits
        b"\x22\x02\x0c\x03"  # packed ZigZag(6), ZigZag(-2)
        b"\x2a\x08\x04\x00\x00\x00\x02\x00\x00\x00"  # packed fixed32
        b"\x35\x00\x00\x00\x80"  # sfixed32 with the XOR mask's sign bit set
    )
    fields, matched, total = decode_schema(data, schema, {})
    assert (matched, total) == (6, 6)
    assert [field_ints(fields, number) for number in range(1, 7)] == [
        [-12], [13], [(1 << 40) + 13], [5, -3], [13, 11], [1],
    ]

    raw = parse_fields(data)
    assert number_fields([raw]) == {
        NumberField(1), NumberField(1, "sint64"), NumberField(2, "fixed32"),
        NumberField(3, "fixed64"), NumberField(6, "fixed32"),
    }
    assert NumberField(1, "sint64").read(raw) == -9
    assert NumberField(2, "fixed32").read(raw) == 4
    assert NumberField(2).read(raw) is None


def test_numeric_schema_rejects_truncated_packed_fixed_width():
    schema = {"fields": [_spec(1, "fixed32", 0, repeated=True)]}
    with pytest.raises(ValueError, match="packed fixed-width field"):
        decode_schema(b"\x0a\x03\x01\x02\x03", schema, {})


def test_parse_fields_checks_protobuf_numeric_limits():
    fields = parse_fields(b"\xf8\xff\xff\xff\x0f" + b"\xff" * 9 + b"\x01")
    assert (fields[0].number, fields[0].wire, fields[0].value) == (MAX_FIELD_NUMBER, 0, (1 << 64) - 1)
    with pytest.raises(ValueError, match="invalid protobuf field number"):
        parse_fields(b"\x80\x80\x80\x80\x10\x01")  # field 2**29
    with pytest.raises(ValueError, match="overflows uint64"):
        parse_fields(b"\x08" + b"\xff" * 9 + b"\x02")


def test_inference_replays_a_build_with_mixed_numeric_encodings(tmp_path):
    rng = random.Random(20261204)
    nap, datamine = _build_profile(rng)
    replacements = {
        ("Disc", "uid"): "fixed64",
        ("Disc", "level"): "sint64",
        ("Stat", "base_value"): "fixed32",
        ("Material", "count"): "sint64",
    }
    for (name, field), scalar_type in replacements.items():
        spec = next(spec for spec in nap[name]["fields"] if spec["name"] == field)
        spec["type"] = scalar_type

    truth = tmp_path / "truth-profile"
    truth.mkdir()
    (truth / "manifest.json").write_text(json.dumps({"version": "9.9"}), encoding="utf-8")
    (truth / "datamine.json").write_text(json.dumps(datamine), encoding="utf-8")
    (truth / "nap.json").write_text(json.dumps(list(nap.values())), encoding="utf-8")
    capture = tmp_path / "numeric-build.pcapng"
    _write_capture(capture, nap, rng)
    expected = _replay(truth, capture)
    assert expected.complete and len(expected.discs) == 48 and expected.materials

    baseline = tmp_path / "baseline.json"
    baseline.write_text(expected.model_dump_json(), encoding="utf-8")
    out = tmp_path / "inferred"
    infer_profile([capture], baseline, out, version="9.9", seeds={"Asia": f"{SEED:016X}"})

    schemas = json.loads((out / "nap.json").read_text(encoding="utf-8"))
    decoded_types = {
        schema["name"]: {field["name"]: field["type"] for field in schema["fields"]}
        for schema in schemas
    }
    assert decoded_types["Inferred.Disc"]["uid"] == "fixed64"
    assert decoded_types["Inferred.Disc"]["level"] == "sint64"
    assert decoded_types["Inferred.DiscStat"]["base_value"] == "fixed32"
    assert decoded_types["Inferred.Material"]["count"] == "sint64"
    assert _comparable(_replay(out, capture)) == _comparable(expected)
