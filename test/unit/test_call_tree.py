"""Call tree: `calls` references between the ghidra-function objects of an event."""

import pytest
from pymisp import MISPEvent

from mispghidra import PyMISPGhidra as M

from conftest import FakeFunction, function_object



def calls(obj):
    return [(ref.relationship_type, ref.referenced_uuid) for ref in obj.references]


@pytest.fixture
def program():
    main = FakeFunction("main", 0x3000)
    parse = FakeFunction("parse", 0x4000)
    puts = FakeFunction("puts", 0x1000)
    main.called = [parse, puts]
    parse.called = [puts]
    return main, parse, puts


def test_only_calls_between_functions_of_the_event_are_linked(misp_ghidra, program):
    main, parse, puts = program
    event = MISPEvent()
    objects = {main: function_object(main), parse: function_object(parse)}
    for obj in objects.values():
        event.add_object(obj)

    misp_ghidra.create_call_tree_relations(event, functions_objects_dict=objects)

    assert calls(objects[main]) == [("calls", objects[parse].uuid)]
    assert calls(objects[parse]) == []
    assert misp_ghidra.misp.update_event.call_count == 1


def test_nothing_is_pushed_without_relations(misp_ghidra, program):
    main, parse, puts = program
    event = MISPEvent()
    objects = {puts: function_object(puts)}
    event.add_object(objects[puts])

    misp_ghidra.create_call_tree_relations(event, functions_objects_dict=objects)

    misp_ghidra.misp.update_event.assert_not_called()


def test_a_rejected_push_raises(misp_ghidra, program):
    main, parse, puts = program
    event = MISPEvent()
    objects = {main: function_object(main), parse: function_object(parse)}
    misp_ghidra.misp.update_event.side_effect = None
    misp_ghidra.misp.update_event.return_value = {"errors": (403, "forbidden")}

    with pytest.raises(M.MISPAPIError):
        misp_ghidra.create_call_tree_relations(event, functions_objects_dict=objects)


@pytest.mark.parametrize("offline", [False, True])
def test_objects_of_another_program_are_skipped(misp_ghidra, program, offline):
    """An event can hold functions that do not exist in the program being analysed."""
    main, parse, puts = program
    by_offset = {0x3000: main, 0x4000: parse}
    misp_ghidra.offline = offline
    misp_ghidra.interpreter.toAddr.side_effect = lambda value: value
    misp_ghidra.interpreter.getFunctionAt.side_effect = by_offset.get

    event = MISPEvent()
    main_obj = event.add_object(function_object(main))
    parse_obj = event.add_object(function_object(parse))
    event.add_object(function_object(FakeFunction("elsewhere", 0x9000)))
    misp_ghidra.misp.get_event.return_value = event

    misp_ghidra.create_call_tree_relations(event)

    assert calls(main_obj) == [("calls", parse_obj.uuid)]
    assert misp_ghidra.misp.update_event.call_count == (0 if offline else 1)
