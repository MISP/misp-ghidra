"""
Unit tests that run without Ghidra: the Ghidra and Java modules are replaced by
mocks before mispghidra is imported, so only the Python logic is exercised.
"""

import os
import sys
from unittest.mock import MagicMock

import pytest
from pymisp import MISPObject

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

for _name in [
    "pyghidra",
    "pyghidra.script",
    "ghidra",
    "ghidra.feature",
    "ghidra.feature.fid",
    "ghidra.feature.fid.service",
    "ghidra.feature.fid.db",
    "ghidra.framework",
    "ghidra.app",
    "ghidra.app.decompiler",
    "ghidra.app.decompiler.flatapi",
    "ghidra.app.decompiler.DecompInterface",
    "ghidra.app.decompiler.DecompileOptions",
    "ghidra.program",
    "ghidra.program.model",
    "ghidra.program.model.address",
    "ghidra.program.model.address.Address",
    "ghidra.program.model.listing",
    "ghidra.program.model.listing.Function",
    "ghidra.program.model.symbol",
    "ghidra.program.flatapi",
    "ghidra.program.model.block",
    "ghidra.util",
    "ghidra.util.task",
    "java",
    "java.lang",
    "java.util",
]:
    sys.modules.setdefault(_name, MagicMock())

# PyMISPGhidraScripts reloads mispghidra.PyMISPGhidra on import. Import it once
# here so every test sees the same classes (always reach them through the module).
import mispghidra.PyMISPGhidraScripts  # noqa: E402,F401


class FakeAddress:
    """The small part of ghidra.program.model.address.Address used by the library."""

    def __init__(self, offset):
        self.offset = offset

    def getOffset(self):
        return self.offset

    def toString(self):
        return f"{self.offset:08x}"

    __str__ = toString

    def __eq__(self, other):
        return isinstance(other, FakeAddress) and other.offset == self.offset

    def __hash__(self):
        return hash(self.offset)


class FakeFunction:
    """The small part of ghidra.program.model.listing.Function used by the library."""

    def __init__(self, name, offset, thunk=False, external=False, thunked=None, blocks=1):
        self.name = name
        self.address = FakeAddress(offset)
        self.thunk = thunk
        self.external = external
        self.thunked = thunked
        self.blocks = blocks
        self.called = []

    def getName(self):
        return self.name

    def getEntryPoint(self):
        return self.address

    def isThunk(self):
        return self.thunk

    def getThunkedFunction(self, recursive):
        return self.thunked

    def getExternalLocation(self):
        return object() if self.external else None

    def getCalledFunctions(self, monitor):
        return self.called

    def getBody(self):
        return self

    def __repr__(self):
        return f"<FakeFunction {self.name}>"


def function_object(func):
    """A ghidra-function object reduced to what the export and the call tree read back."""
    obj = MISPObject("ghidra-function", standalone=False)
    obj.add_attribute("function-name", value=func.getName(), type="text")
    obj.add_attribute(
        "entrypoint-address", value=str(func.getEntryPoint().getOffset()), type="text"
    )
    return obj


def make_monitor():
    monitor = MagicMock()
    monitor.isCancelled.return_value = False
    return monitor


@pytest.fixture
def functions():
    """One function of each kind found in a dynamically linked ELF."""
    puts = FakeFunction("puts", 0, external=True)
    return {
        "puts@plt": FakeFunction("puts", 0x1000, thunk=True, thunked=puts),
        "frame_dummy": FakeFunction(
            "frame_dummy", 0x2000, thunk=True, thunked=FakeFunction("register_tm_clones", 0x2100)
        ),
        "main": FakeFunction("main", 0x3000, blocks=5),
        "parse": FakeFunction("parse", 0x4000, blocks=2),
    }


@pytest.fixture
def misp_ghidra():
    """A PyMISPGhidra bound to a mocked PyMISP client, built without Ghidra or a config file."""
    from mispghidra import PyMISPGhidra as M

    instance = M.PyMISPGhidra.__new__(M.PyMISPGhidra)
    instance.offline = False
    instance.monitor = make_monitor()
    instance.misp_config = {"url": "https://misp.test"}
    instance.misp = MagicMock()
    instance.misp.update_event.side_effect = lambda event, **kwargs: event
    instance.interpreter = MagicMock()
    instance.ghidraProgram = MagicMock()
    return instance
