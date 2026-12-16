"""Function and event selection: a chooser in the GUI, a usage error in headless mode."""

import os
import runpy
from unittest.mock import MagicMock

import pytest

from mispghidra import PyMISPGhidraScripts as scripts
from mispghidra.PyMISPGhidraIOHandler import PyMISPGhidraIOHandler

from conftest import REPO_ROOT, FakeFunction, make_monitor

FUNCTIONS = [FakeFunction("main", 0x3000), FakeFunction("parse", 0x4000)]


def program_state(functions, headless=True):
    state = MagicMock()
    state.getTool.return_value = None if headless else MagicMock()
    manager = state.getCurrentProgram.return_value.getFunctionManager.return_value
    manager.getFunctions.side_effect = lambda *args: iter(functions)
    return state


def select(functions, headless=True, **params):
    args = dict(func_addresses=[], all_functions=False, use_current_selection=False)
    args.update(params)
    return scripts.get_function_selection_addresses(
        state=program_state(functions, headless),
        interpreter=MagicMock(),
        monitor=make_monitor(),
        IOHandler=PyMISPGhidraIOHandler(isHeadless=headless, interpreter=MagicMock()),
        **args,
    )


# get_function_selection_addresses


@pytest.mark.parametrize("headless", [True, False])
@pytest.mark.parametrize("func_addresses", [None, []])
def test_no_selector_is_no_selection(headless, func_addresses):
    assert select(FUNCTIONS, headless, func_addresses=func_addresses) is None


def test_selectors_give_addresses():
    assert select(FUNCTIONS, all_functions=True) == ["00003000", "00004000"]
    assert select(FUNCTIONS, func_addresses=["00004000"]) == ["00004000"]


@pytest.mark.parametrize("headless", [True, False])
def test_all_functions_on_a_program_without_functions(headless):
    with pytest.raises(ValueError, match="The program has no functions") as error:
        select([], headless, all_functions=True)
    assert "No function selected" not in str(error.value)


# handle_functions_selections


@pytest.mark.parametrize("functions", [[], FUNCTIONS[:1], FUNCTIONS])
def test_headless_chooser_is_a_usage_error(functions):
    with pytest.raises(ValueError, match="--all-functions or -a ADDRESS") as error:
        PyMISPGhidraIOHandler(isHeadless=True).handle_functions_selections(functions)
    assert "Multiple functions found" not in str(error.value)


def test_gui_chooser_returns_addresses():
    interpreter = MagicMock()
    interpreter.askChoices.return_value = ["00004000:parse"]
    interpreter.askChoice.return_value = "00003000:main"
    handler = PyMISPGhidraIOHandler(isHeadless=False, interpreter=interpreter)

    assert handler.handle_functions_selections(FUNCTIONS) == ["00004000"]
    assert handler.handle_functions_selections(FUNCTIONS, single_function=True) == [
        "00003000"
    ]
    assert handler.handle_functions_selections(FUNCTIONS[:1]) == ["00003000"]
    assert handler.handle_functions_selections([]) == []


# The scripts, headless, without a function selector


def test_scripts_report_a_usage_error(monkeypatch):
    mispghidra = MagicMock()
    mispghidra.return_value.offline = False
    monkeypatch.setattr(scripts, "PyMISPGhidra", mispghidra)

    for script in (scripts.functions_to_misp, scripts.search_functions_in_misp):
        with pytest.raises(ValueError, match="--all-functions or -a ADDRESS"):
            script(program_state(FUNCTIONS), MagicMock(), make_monitor())
        with pytest.raises(ValueError, match="The program has no functions"):
            script(program_state([]), MagicMock(), make_monitor(), all_functions=True)


def test_call_tree_without_events_suggests_event_uuid(monkeypatch):
    mispghidra = MagicMock()
    mispghidra.return_value.offline = False
    mispghidra.return_value.get_existing_events.return_value = []
    monkeypatch.setattr(scripts, "PyMISPGhidra", mispghidra)
    interpreter = MagicMock()
    interpreter.getState.return_value.getTool.return_value = None

    with pytest.raises(ValueError, match="pass --event-uuid UUID$"):
        scripts.create_call_tree(program_state(FUNCTIONS), interpreter, make_monitor())


def test_export_cli_requires_a_function_selector(monkeypatch, capsys):
    script = os.path.join(REPO_ROOT, "headless_scripts", "ghidra-functions-to-MISP.py")
    monkeypatch.setattr("importlib.reload", lambda module: module)
    called = MagicMock()
    monkeypatch.setattr(scripts, "functions_to_misp", called)

    with pytest.raises(SystemExit):
        runpy.run_path(
            script,
            init_globals={
                "getScriptArgs": lambda: ["--new-event"],
                "state": MagicMock(),
                "monitor": MagicMock(),
            },
            run_name="__main__",
        )
    assert "--all-functions or -a ADDRESS" in capsys.readouterr().err
    called.assert_not_called()


# handle_events_selection

EVENTS = [{"uuid": "uuid-1", "info": "first"}, {"uuid": "uuid-2", "info": "second"}]


def test_headless_single_event_is_used():
    handler = PyMISPGhidraIOHandler(isHeadless=True)
    assert handler.handle_events_selection(EVENTS[:1]) == "uuid-1"


@pytest.mark.parametrize("events", [[], EVENTS])
def test_headless_event_chooser_is_a_usage_error(events):
    handler = PyMISPGhidraIOHandler(isHeadless=True)
    with pytest.raises(ValueError, match="pass --event-uuid UUID or --new-event$"):
        handler.handle_events_selection(events, ask_new=True)
    # Without the "new" choice (call tree), --new-event is not suggested
    with pytest.raises(ValueError, match="pass --event-uuid UUID$"):
        handler.handle_events_selection(events)
