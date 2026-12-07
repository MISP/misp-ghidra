"""The version 2 attributes are only exported when the loaded template defines them."""

import copy
import json
import os
from unittest.mock import MagicMock

import pytest

from mispghidra import PyMISPGhidra as M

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
FID_HASH = "001a2b3c4d5e6f70"
V2_ATTRIBUTES = (
    "binary-sha256",
    "fid-code-unit-size",
    "ghidra-version",
    "is-library",
    "library-family",
    "library-version",
    "library-variant",
)


def function_infos(fid_hash=FID_HASH):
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
        "fid-code-unit-size": 10 if fid_hash else None,
        "bsim-vector": None,
        "decompiled-function": None,
        "function-signature": None,
        "calling-convention": None,
        "return-type": "int",
    }


def version_1(template):
    old = copy.deepcopy(template)
    old["version"] = 1
    for name in V2_ATTRIBUTES:
        del old["attributes"][name]
    return old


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
    misp_ghidra._ghidra_version = "12.2"
    misp_ghidra._library_matches = {}
    return misp_ghidra


def values(obj, relation):
    return [a.value for a in obj.attributes if a.object_relation == relation]


def attribute(obj, relation):
    return [a for a in obj.attributes if a.object_relation == relation][0]


def test_the_template_defines_the_version_2_attributes(template):
    assert template["version"] == 2
    for name in V2_ATTRIBUTES:
        assert name in template["attributes"]
        # None of them identifies one function: correlating them would be noise
        assert template["attributes"][name]["disable_correlation"] is True


def test_binary_sha256_and_code_unit_size_are_exported(exporter):
    obj = exporter._create_object_from_function(FakeFunction("main", 0x3000))

    assert values(obj, "binary-sha256") == [SHA256]
    assert values(obj, "fid-code-unit-size") == [10]


def test_binary_sha256_is_neither_correlated_nor_an_ids_indicator(exporter):
    # The same value is on every function object of an event: correlating it or
    # flagging it for IDS would repeat it hundreds of times.
    obj = exporter._create_object_from_function(FakeFunction("main", 0x3000))

    sha256 = attribute(obj, "binary-sha256")
    assert sha256.type == "sha256"
    assert sha256.to_ids is False
    assert sha256.disable_correlation is True


def test_binary_sha256_is_read_once_per_export(exporter):
    exporter._create_object_from_function(FakeFunction("main", 0x3000))
    exporter._create_object_from_function(FakeFunction("parse", 0x4000))

    assert exporter.ghidraProgram.getExecutableSHA256.call_count == 1


def test_code_unit_size_comes_from_the_hash_already_computed(exporter):
    exporter._create_object_from_function(FakeFunction("main", 0x3000))

    exporter.FIDservice.hashFunction.assert_not_called()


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


def test_ghidra_version_is_exported(exporter):
    obj = exporter._create_object_from_function(FakeFunction("main", 0x3000))

    assert values(obj, "ghidra-version") == ["12.2"]


def test_ghidra_version_is_read_from_the_application(exporter, monkeypatch):
    del exporter._ghidra_version
    application = MagicMock()
    application.getApplicationVersion.return_value = "12.2"
    monkeypatch.setattr(M, "Application", application)

    assert exporter.ghidra_version() == "12.2"
    assert exporter.ghidra_version() == "12.2"
    assert application.getApplicationVersion.call_count == 1


def test_ghidra_version_is_skipped_when_it_cannot_be_read(exporter, monkeypatch):
    del exporter._ghidra_version
    application = MagicMock()
    application.getApplicationVersion.side_effect = RuntimeError("no application")
    monkeypatch.setattr(M, "Application", application)

    obj = exporter._create_object_from_function(FakeFunction("main", 0x3000))

    assert values(obj, "ghidra-version") == []


def test_a_fid_library_match_is_exported(exporter):
    exporter._library_matches = {
        0x3000: {"family": ["libc", "uclibc"], "version": ["0.9.30.1"], "variant": []}
    }

    obj = exporter._create_object_from_function(FakeFunction("main", 0x3000))

    assert values(obj, "is-library") == [True]
    assert values(obj, "library-family") == ["libc", "uclibc"]
    assert values(obj, "library-version") == ["0.9.30.1"]
    assert values(obj, "library-variant") == []


def test_a_function_without_a_library_match_has_no_library_attribute(exporter):
    exporter._library_matches = {0x9000: {"family": ["libc"], "version": [], "variant": []}}

    obj = exporter._create_object_from_function(FakeFunction("main", 0x3000))

    for name in ("is-library", "library-family", "library-version", "library-variant"):
        assert values(obj, name) == []


def fid_match(family, version, variant, score):
    match = MagicMock()
    match.getOverallScore.return_value = score
    record = match.getLibraryRecord.return_value
    record.getLibraryFamilyName.return_value = family
    record.getLibraryVersion.return_value = version
    record.getLibraryVariant.return_value = variant
    return match


def fid_result(offset, matches):
    result = MagicMock()
    result.function = FakeFunction("f", offset)
    result.matches = matches
    return result


def test_library_matches_keep_the_best_score_of_each_function(exporter):
    del exporter._library_matches
    exporter.FIDservice.canProcess.return_value = True
    exporter.FIDservice.processProgram.return_value = [
        fid_result(
            0x3000,
            [
                fid_match("uclibc", "0.9.30.1", "x86_64", 30.0),
                fid_match("libc", "0.9.30.1", "x86_64", 30.0),
                fid_match("glibc", "2.17", "el7", 12.0),
            ],
        ),
        fid_result(0x4000, []),
    ]

    matches = exporter.library_matches()

    assert matches == {
        0x3000: {
            "family": ["libc", "uclibc"],
            "version": ["0.9.30.1"],
            "variant": ["x86_64"],
        }
    }
    exporter.FIDservice.openFidQueryService.return_value.close.assert_called_once()
    # Computed once for the whole export
    exporter.library_matches()
    assert exporter.FIDservice.processProgram.call_count == 1


def test_no_library_match_when_no_fid_database_covers_the_program(exporter):
    del exporter._library_matches
    exporter.FIDservice.canProcess.return_value = False

    assert exporter.library_matches() == {}
    exporter.FIDservice.processProgram.assert_not_called()


def test_a_fid_failure_does_not_stop_the_export(exporter):
    del exporter._library_matches
    exporter.FIDservice.canProcess.return_value = True
    exporter.FIDservice.processProgram.side_effect = RuntimeError("fid database error")

    obj = exporter._create_object_from_function(FakeFunction("main", 0x3000))

    assert values(obj, "is-library") == []
    assert values(obj, "function-name") == ["main"]
    exporter.FIDservice.openFidQueryService.return_value.close.assert_called_once()


def test_a_version_1_template_gets_no_version_2_attribute(exporter, template):
    exporter.ghidra_function_template = version_1(template)
    exporter._library_matches = {
        0x3000: {"family": ["libc"], "version": ["1.0"], "variant": []}
    }

    obj = exporter._create_object_from_function(FakeFunction("main", 0x3000))

    for name in V2_ATTRIBUTES:
        assert values(obj, name) == []
    assert values(obj, "fid-fh-hash") == [FID_HASH]
    assert obj.template_version == 1
