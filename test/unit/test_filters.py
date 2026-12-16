"""Function types (import / internal / thunk) and the filters built on them."""

import logging
import os
import runpy
from unittest.mock import MagicMock

import pytest

from mispghidra import PyMISPGhidra as M
from mispghidra import PyMISPGhidraScripts as scripts
from mispghidra.PyMISPGhidraIOHandler import PyMISPGhidraIOHandler

from conftest import REPO_ROOT, make_monitor

ALL_TYPES = ["import", "thunk", "internal"]


class FakeBlockModel:
    def __init__(self, program):
        pass

    def getCodeBlocksContaining(self, func, monitor):
        remaining = [None] * func.blocks
        blocks = MagicMock()
        blocks.hasNext.side_effect = lambda: bool(remaining)
        blocks.next.side_effect = remaining.pop
        return blocks


@pytest.fixture
def run_filter(functions, monkeypatch):
    by_address = {str(func.getEntryPoint()): func for func in functions.values()}

    flat_api = MagicMock()
    flat_api.return_value.toAddr.side_effect = lambda address: address
    monkeypatch.setattr(scripts, "FlatProgramAPI", flat_api)
    monkeypatch.setattr(scripts, "BasicBlockModel", FakeBlockModel)

    state = MagicMock()
    manager = state.getCurrentProgram.return_value.getFunctionManager.return_value
    manager.getFunctionContaining.side_effect = by_address.get

    names = {id(func): key for key, func in functions.items()}

    def run(addresses=None, **filters):
        params = dict(
            name_include=None,
            name_exclude=None,
            ignored_functions=[],
            included_functions=ALL_TYPES,
            min_blocks=0,
        )
        params.update(filters)
        kept = scripts.filter_functions(
            func_addresses=list(by_address) if addresses is None else addresses,
            state=state,
            interpreter=MagicMock(),
            monitor=make_monitor(),
            IOHandler=PyMISPGhidraIOHandler(isHeadless=True),
            **params,
        )
        return sorted(names[id(func)] for func in kept)

    return run


def test_classify(functions):
    assert M.classify(functions["puts@plt"]) == {"import", "thunk"}
    assert M.classify(functions["frame_dummy"]) == {"internal", "thunk"}
    assert M.classify(functions["main"]) == {"internal"}


def test_external_location_follows_the_thunk(functions):
    assert M.external_location(functions["puts@plt"]) is not None
    assert M.external_location(functions["frame_dummy"]) is None
    assert M.external_location(functions["main"]) is None


@pytest.mark.parametrize(
    "included, ignored, expected",
    [
        (ALL_TYPES, [], ["frame_dummy", "main", "parse", "puts@plt"]),
        (["import"], [], ["puts@plt"]),
        (["internal"], [], ["frame_dummy", "main", "parse"]),
        (["thunk"], [], ["frame_dummy", "puts@plt"]),
        (ALL_TYPES, ["thunk"], ["main", "parse"]),
        (ALL_TYPES, ["import"], ["frame_dummy", "main", "parse"]),
        (["import"], ["thunk"], []),
    ],
)
def test_function_type_filters(run_filter, included, ignored, expected):
    assert run_filter(included_functions=included, ignored_functions=ignored) == expected


def test_filters_that_keep_nothing_are_reported(run_filter, caplog):
    with caplog.at_level(logging.WARNING):
        run_filter(included_functions=["import"], ignored_functions=["thunk"])
    assert "exclude every function" in caplog.text


@pytest.mark.parametrize("option", ["included_functions", "ignored_functions"])
def test_export_type_is_not_implemented(run_filter, option):
    with pytest.raises(ValueError, match="not implemented"):
        run_filter(**{option: ["export"]})


def test_name_filters(run_filter):
    assert run_filter(name_include="^ma|^pa") == ["main", "parse"]
    assert run_filter(name_exclude="^puts|^frame") == ["main", "parse"]
    assert run_filter(name_include="^ma|^pa", name_exclude="parse") == ["main"]


def test_min_blocks(run_filter):
    assert run_filter(min_blocks=2) == ["main", "parse"]
    assert run_filter(min_blocks=3) == ["main"]


def test_unknown_addresses_are_skipped(run_filter):
    assert run_filter(addresses=["00003000", "0000dead"]) == ["main"]


# Headless entry point: what the command line turns into


@pytest.fixture
def export_cli(monkeypatch):
    script = os.path.join(REPO_ROOT, "headless_scripts", "ghidra-functions-to-MISP.py")
    monkeypatch.setattr("importlib.reload", lambda module: module)
    called = MagicMock()
    monkeypatch.setattr(scripts, "functions_to_misp", called)

    def run(*args):
        runpy.run_path(
            script,
            init_globals={
                "getScriptArgs": lambda: list(args),
                "state": MagicMock(),
                "monitor": MagicMock(),
            },
            run_name="__main__",
        )
        return called.call_args.kwargs

    return run


def test_cli_exports_every_implemented_type_by_default(export_cli):
    kwargs = export_cli("--all-functions", "--new-event")
    assert kwargs["included_functions"] == ALL_TYPES
    assert kwargs["ignored_functions"] == []
    assert kwargs["all_functions"] is True
    assert kwargs["new_event"] is True
    assert kwargs["call_tree"] is True


def test_cli_include_and_ignore_are_repeatable(export_cli):
    kwargs = export_cli(
        "--all-functions", "--include", "import", "--include", "internal", "--ignore", "thunk"
    )
    assert kwargs["included_functions"] == ["import", "internal"]
    assert kwargs["ignored_functions"] == ["thunk"]


def test_cli_rejects_unknown_types(export_cli):
    with pytest.raises(SystemExit):
        export_cli("--include", "library")


def test_cli_decompiled_code_is_exported_unless_disabled(export_cli):
    assert export_cli("--all-functions")["decompiled_code"] is True
    assert export_cli("--all-functions", "--no-decompiled-code")["decompiled_code"] is False
