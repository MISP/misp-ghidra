"""The version 2 attributes are only exported when the loaded template defines them."""

import copy
import json
import os
from unittest.mock import MagicMock

import pytest

from conftest import REPO_ROOT, FakeFunction

TEMPLATE_PATH = os.path.join(
    REPO_ROOT,
    "mispghidra",
    "misp",
    "object-templates",
    "ghidra-function",
    "definition.json",
)
SHA256 = "ab" * 32
V2_ATTRIBUTES = ("binary-sha256", "fid-code-unit-size")


def function_infos(fid_hash="1a2b3c4d5e6f7081"):
    return {
        "function-name": "main",
        "entrypoint-address": 0x3000,
        "comment": None,
        "labels": [],
        "external-library": None,
        "is-thunk": False,
        "function-scope": "internal",
        "decompiler-id": "default",
        "language-id": "x86:LE:64:default",
        "instruction-count": 12,
        "fid-fh-hash": fid_hash,
        "fid-fx-hash": fid_hash,
        "bsim-vector": None,
        "decompiled-function": None,
        "function-signature": None,
        "calling-convention": None,
        "return-type": "int",
    }


@pytest.fixture
def template():
    with open(TEMPLATE_PATH, encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def exporter(misp_ghidra, template):
    misp_ghidra.ghidra_function_template = template
    misp_ghidra.get_function_infos = MagicMock(return_value=function_infos())
    misp_ghidra.ghidraProgram.getExecutableSHA256.return_value = SHA256
    misp_ghidra.FIDservice = MagicMock()
    misp_ghidra.FIDservice.hashFunction.return_value.getCodeUnitSize.return_value = 10
    return misp_ghidra


def values(obj, relation):
    return [a.value for a in obj.attributes if a.object_relation == relation]


def test_the_template_defines_the_version_2_attributes(template):
    assert template["version"] == 2
    for name in V2_ATTRIBUTES:
        assert name in template["attributes"]


def test_binary_sha256_and_code_unit_size_are_exported(exporter):
    obj = exporter._create_object_from_function(FakeFunction("main", 0x3000))

    assert values(obj, "binary-sha256") == [SHA256]
    assert values(obj, "fid-code-unit-size") == [10]


def test_binary_sha256_is_neither_correlated_nor_an_ids_indicator(exporter):
    # The same value is on every function object of an event: correlating it or
    # flagging it for IDS would repeat it hundreds of times.
    obj = exporter._create_object_from_function(FakeFunction("main", 0x3000))

    sha256 = [a for a in obj.attributes if a.object_relation == "binary-sha256"][0]
    assert sha256.type == "sha256"
    assert sha256.to_ids is False
    assert sha256.disable_correlation is True


def test_code_unit_size_does_not_correlate(exporter):
    obj = exporter._create_object_from_function(FakeFunction("main", 0x3000))

    size = [a for a in obj.attributes if a.object_relation == "fid-code-unit-size"][0]
    assert size.disable_correlation is True


def test_code_unit_size_is_skipped_without_a_fid_hash(exporter):
    exporter.get_function_infos.return_value = function_infos(fid_hash=None)

    obj = exporter._create_object_from_function(FakeFunction("main", 0x3000))

    assert values(obj, "binary-sha256") == [SHA256]
    assert values(obj, "fid-code-unit-size") == []
    assert values(obj, "fid-fh-hash") == []


def test_binary_sha256_is_skipped_when_ghidra_has_no_hash(exporter):
    exporter.ghidraProgram.getExecutableSHA256.return_value = None

    obj = exporter._create_object_from_function(FakeFunction("main", 0x3000))

    assert values(obj, "binary-sha256") == []


def test_a_version_1_template_gets_no_version_2_attribute(exporter, template):
    version_1 = copy.deepcopy(template)
    version_1["version"] = 1
    for name in V2_ATTRIBUTES:
        del version_1["attributes"][name]
    exporter.ghidra_function_template = version_1

    obj = exporter._create_object_from_function(FakeFunction("main", 0x3000))

    for name in V2_ATTRIBUTES:
        assert values(obj, name) == []
    assert values(obj, "fid-fh-hash") == ["1a2b3c4d5e6f7081"]
    assert obj.template_version == 1
