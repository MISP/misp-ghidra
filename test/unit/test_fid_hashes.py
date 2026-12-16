"""FID hashes: 16 digits from template version 2 on, both forms accepted when reading."""

import copy
from unittest.mock import MagicMock

import pytest
from pymisp import MISPObject

from mispghidra import PyMISPGhidra as M

from conftest import FakeFunction

FULL = 0x001A2B3C4D5E6F70
SPECIFIC = 0x0000000000ABCDEF
PADDED = "001a2b3c4d5e6f70"
UNPADDED = "1a2b3c4d5e6f70"


def test_hashes_are_padded_to_16_lowercase_digits():
    assert M.fid_hash_hex(FULL) == PADDED
    assert M.fid_hash_hex(SPECIFIC) == "0000000000abcdef"
    assert M.fid_hash_hex(0) == "0" * 16


def test_the_version_1_form_drops_the_leading_zeros():
    assert M.fid_hash_hex(FULL, pad=False) == UNPADDED
    assert M.fid_hash_hex(0, pad=False) == "0"


def test_negative_java_longs_are_written_unsigned():
    # A Java long is signed: the top bit must not become a minus sign
    assert M.fid_hash_hex(-1) == "f" * 16
    assert M.fid_hash_hex(-0x7FFFFFFFFFFFFFFF - 1) == "8" + "0" * 15


@pytest.mark.parametrize("value", [PADDED, UNPADDED, PADDED.upper(), f" {UNPADDED} "])
def test_the_comparison_key_ignores_padding_and_case(value):
    assert M.fid_hash_key(value) == UNPADDED


def test_the_comparison_key_of_zero_is_not_empty():
    assert M.fid_hash_key("0000000000000000") == "0"


def test_both_stored_forms_of_a_hash():
    assert M.fid_hash_forms(PADDED) == [UNPADDED, PADDED]
    assert M.fid_hash_forms(UNPADDED) == [UNPADDED, PADDED]
    # No leading zero: one form only
    assert M.fid_hash_forms("f" * 16) == ["f" * 16]


@pytest.fixture
def hasher(misp_ghidra):
    misp_ghidra.FIDservice = MagicMock()
    quad = misp_ghidra.FIDservice.hashFunction.return_value
    quad.getFullHash.return_value = FULL
    quad.getSpecificHash.return_value = SPECIFIC
    quad.getCodeUnitSize.return_value = 10
    return misp_ghidra


def test_the_search_hashes_are_padded(hasher):
    assert hasher.get_fid_hashes(FakeFunction("main", 0x3000)) == (
        PADDED,
        "0000000000abcdef",
    )


def test_a_function_without_a_hash_has_none(hasher):
    hasher.FIDservice.hashFunction.return_value = None

    assert hasher.get_fid_hashes(FakeFunction("main", 0x3000)) == (None, None)


def function_infos(hasher, version):
    hasher.ghidra_function_template = {"version": version, "attributes": {}}
    hasher.symbol_table = MagicMock()
    hasher.symbol_table.getSymbols.return_value = []
    hasher.decompiler = MagicMock()
    hasher.decompiler.generateSignatures.return_value = None
    hasher.decompiler.decompileFunction.return_value = None
    func = MagicMock()
    func.isThunk.return_value = False
    func.getExternalLocation.return_value = None
    return hasher.get_function_infos(func)


def test_the_export_pads_the_hashes_with_the_version_2_template(hasher):
    info = function_infos(hasher, version=2)

    assert info["fid-fh-hash"] == PADDED
    assert info["fid-fx-hash"] == "0000000000abcdef"
    assert info["fid-code-unit-size"] == 10
    # One hash computation per function, the size comes with it
    assert hasher.FIDservice.hashFunction.call_count == 1


def test_the_export_keeps_the_old_form_with_the_version_1_template(hasher):
    info = function_infos(hasher, version=1)

    assert info["fid-fh-hash"] == UNPADDED
    assert info["fid-fx-hash"] == "abcdef"


def existing_object(fid_hash, name="main"):
    obj = MISPObject("ghidra-function", standalone=False)
    obj.add_attribute("function-name", value=name, type="text")
    obj.add_attribute("fid-fh-hash", value=fid_hash, type="hex")
    return obj


@pytest.mark.parametrize("stored", [UNPADDED, PADDED, UNPADDED.upper()])
def test_an_object_exported_with_either_form_is_found_again(hasher, stored):
    obj = existing_object(stored)

    found = hasher._find_existing_object(FakeFunction("main", 0x3000), {0x3000: [obj]})

    assert found is obj


def test_an_object_with_another_hash_is_not_the_same_function(hasher):
    obj = existing_object("1a2b3c4d5e6f71")

    found = hasher._find_existing_object(FakeFunction("main", 0x3000), {0x3000: [obj]})

    assert found is None


def misp_attribute(value, relation, object_id, event_id, event_uuid):
    return {
        "value": value,
        "object_relation": relation,
        "object_id": object_id,
        "event_id": event_id,
        "Event": {"uuid": event_uuid, "info": f"event {event_id}"},
    }


def test_the_search_asks_misp_for_both_forms_and_answers_under_the_asked_hash(hasher):
    asked = []

    def search(**kwargs):
        if "value" in kwargs:
            asked.extend(kwargs["value"])
            return {
                "Attribute": [
                    # Event exported with the version 1 template, uppercased by MISP
                    misp_attribute(UNPADDED.upper(), "fid-fh-hash", "10", "1", "uuid-1"),
                    # Event exported with the version 2 template
                    misp_attribute(PADDED.upper(), "fid-fh-hash", "20", "2", "uuid-2"),
                ]
            }
        return {
            "Attribute": [
                {"object_relation": "function-name", "object_id": "10", "value": "old_name"},
                {"object_relation": "function-name", "object_id": "20", "value": "new_name"},
            ]
        }

    hasher.misp.search.side_effect = search

    matches = hasher.find_functions_in_misp([PADDED])

    assert sorted(asked) == [PADDED, UNPADDED]
    assert list(matches) == [PADDED]
    assert sorted(m["name"] for m in matches[PADDED]) == ["new_name", "old_name"]
    assert sorted(m["event_id"] for m in matches[PADDED]) == ["1", "2"]


def test_the_search_still_leaves_out_excluded_events(hasher):
    hasher.misp.search.side_effect = lambda **kwargs: (
        {
            "Attribute": [
                misp_attribute(UNPADDED, "fid-fh-hash", "10", "1", "uuid-1"),
                misp_attribute(PADDED, "fid-fh-hash", "20", "2", "uuid-2"),
            ]
        }
        if "value" in kwargs
        else {"Attribute": []}
    )

    matches = hasher.find_functions_in_misp([PADDED], exclude_event_uuids={"uuid-1"})

    assert [m["event_id"] for m in matches[PADDED]] == ["2"]
