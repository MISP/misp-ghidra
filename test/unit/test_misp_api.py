"""A request rejected by MISP must never be reported as a success."""

from unittest.mock import MagicMock

import pytest
from pymisp import MISPEvent

from mispghidra import PyMISPGhidra as M

from conftest import FakeFunction, function_object

ERROR = {"errors": (403, {"message": "You do not have permission to do that."})}



@pytest.fixture
def exporter(misp_ghidra):
    misp_ghidra._create_object_from_function = MagicMock(side_effect=function_object)
    return misp_ghidra


def test_check_misp_response_returns_valid_answers():
    event = MISPEvent()
    assert M.check_misp_response(event, "action") is event
    assert M.check_misp_response({"Event": {}}, "action") == {"Event": {}}
    assert M.check_misp_response({"errors": []}, "action") == {"errors": []}


def test_check_misp_response_raises_on_error_payload():
    with pytest.raises(M.MISPAPIError, match="Saving failed"):
        M.check_misp_response(ERROR, "Saving")


def test_get_event_returns_the_event(misp_ghidra):
    event = MISPEvent()
    misp_ghidra.misp.get_event.return_value = event
    assert misp_ghidra.get_event(event.uuid) is event


def test_get_event_raises_on_error_payload(misp_ghidra):
    misp_ghidra.misp.get_event.return_value = ERROR
    with pytest.raises(M.MISPAPIError):
        misp_ghidra.get_event("5c3f0b9e-0000-4000-8000-000000000000")


def test_get_event_raises_when_the_answer_is_not_an_event(misp_ghidra):
    misp_ghidra.misp.get_event.return_value = {}
    with pytest.raises(ValueError):
        misp_ghidra.get_event("5c3f0b9e-0000-4000-8000-000000000000")


def test_create_empty_event_raises_when_misp_rejects_it(misp_ghidra):
    misp_ghidra.misp.add_event.return_value = ERROR
    with pytest.raises(M.MISPAPIError):
        misp_ghidra.create_empty_event("title", create_file_objects=False)


def test_create_empty_event_offline_does_not_call_misp(misp_ghidra):
    misp_ghidra.offline = True
    event = misp_ghidra.create_empty_event("title", create_file_objects=False)
    assert event.info == "title"
    misp_ghidra.misp.add_event.assert_not_called()


def test_objects_are_pushed_in_one_request(exporter):
    event = MISPEvent()
    funcs = [FakeFunction("main", 0x3000), FakeFunction("parse", 0x4000)]

    count, fail_count, failed = exporter.add_object_from_functions(funcs, event, call_tree=False)[:3]

    assert (count, fail_count, failed) == (2, 0, [])
    assert len(event.get_objects_by_name("ghidra-function")) == 2
    assert exporter.misp.update_event.call_count == 1


def test_a_function_that_fails_is_reported_and_the_others_are_exported(exporter):
    def create(func):
        if func.getName() == "broken":
            raise RuntimeError("decompilation failed")
        return function_object(func)

    exporter._create_object_from_function.side_effect = create
    event = MISPEvent()
    funcs = [FakeFunction("main", 0x3000), FakeFunction("broken", 0x5000)]

    count, fail_count, failed = exporter.add_object_from_functions(funcs, event, call_tree=False)[:3]

    assert (count, fail_count, failed) == (1, 1, ["broken"])


def test_a_rejected_push_raises(exporter):
    exporter.misp.update_event.side_effect = None
    exporter.misp.update_event.return_value = ERROR
    with pytest.raises(M.MISPAPIError):
        exporter.add_object_from_functions(
            [FakeFunction("main", 0x3000)], MISPEvent(), call_tree=False
        )


def test_offline_export_does_not_call_misp(exporter):
    exporter.offline = True
    event = MISPEvent()
    exporter.add_object_from_functions([FakeFunction("main", 0x3000)], event, call_tree=True)
    assert len(event.objects) == 1
    exporter.misp.update_event.assert_not_called()


def test_force_adds_a_function_already_in_the_event(exporter, caplog):
    exporter.FIDservice = MagicMock()
    exporter.FIDservice.hashFunction.return_value = None  # no hash: matched by name
    event = MISPEvent()
    funcs = [FakeFunction("main", 0x3000)]
    exporter.add_object_from_functions(funcs, event, call_tree=False)
    count = exporter.add_object_from_functions(funcs, event, call_tree=False, force=True)[0]
    assert count == 1
    assert len(event.get_objects_by_name("ghidra-function")) == 2
    assert "adding it again" in caplog.text
