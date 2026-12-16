# Main components used by the GUI and Headless scripts
# Rely on the PyMispGhidra and PyMispGhidraIOHandler

import sys, os, importlib, re

from pymisp import MISPObject

# Add library folder to sys.path
lib_dir = os.path.join(os.path.dirname(__file__), "..")
if lib_dir not in sys.path:
    sys.path.append(lib_dir)

import mispghidra
import mispghidra.PyMISPGhidra
import mispghidra.PyMISPGhidraIOHandler

# This is for updating the library if it has been edited while PyGhidra was running
importlib.reload(mispghidra)
importlib.reload(mispghidra.PyMISPGhidra)
importlib.reload(mispghidra.PyMISPGhidraIOHandler)

from mispghidra.PyMISPGhidra import PyMISPGhidra, classify
from mispghidra.PyMISPGhidraIOHandler import PyMISPGhidraIOHandler

from ghidra.program.flatapi import FlatProgramAPI
from ghidra.program.model.block import BasicBlockModel
from ghidra.program.model.symbol import SourceType
from ghidra.util.task import TaskMonitor
from java.util import ArrayList

import time, logging

logger = logging.getLogger(__name__)

# Names Ghidra gives by default: they carry no information worth importing
DEFAULT_NAME_RE = re.compile(r"^(thunk_)?(FUN|SUB|LAB|DAT|UNK)_[0-9a-fA-F]+$")

# Prefix of the plate comment lines written by search_functions_in_misp
MISP_COMMENT_PREFIX = "MISP: "
MISP_COMMENT_MAX_MATCHES = 5


# This function can be called by headless and GUI scripts
def functions_to_misp(
    state,
    interpreter,
    monitor,
    func_addresses=None,
    event_uuid=None,
    all_functions=False,
    use_current_selection=False,
    call_tree=True,
    new_event=False,
    ignored_functions=[],
    included_functions=["import", "thunk", "internal"],
    name_include=None,
    name_exclude=None,
    min_blocks=0,
    extend_event=False,
    offline=False,
    out_dir=None,
    distribution=None,
    tags=None,
    decompiled_code=True,
):

    isHeadless = state.getTool() is None
    selectedProgram = state.getCurrentProgram()

    # Prompt for offline mode if in GUI and not explicitly set
    if not isHeadless and not offline:
        try:
            java_options = ArrayList()
            java_options.add("Export to MISP Server")
            java_options.add("Export locally to JSON file (Offline)")
            choice = interpreter.askChoice(
                "Select Export Destination",
                "Do you want to send data to the configured MISP server, or export it to a local JSON file?",
                java_options,
                java_options.get(0),
            )
            if choice == "Export locally to JSON file (Offline)":
                offline = True
        except Exception:
            pass  # fallback to passed parameter if cancelled or error

    logger.info("=" * 60)
    logger.info(f"STARTING: {os.path.basename(__file__)}")
    logger.info("-" * 60)

    # Existing Debug Info
    logger.info(f"Function addresses: {func_addresses}")
    logger.info(f"Event UUID:        {event_uuid}")
    logger.info(f"All functions:     {all_functions}")

    # Added Missing Debug Info
    logger.info(f"Use Selection:     {use_current_selection}")
    logger.info(f"Include Call Tree: {call_tree}")
    logger.info(f"Create New Event:  {new_event}")
    logger.info(f"Offline Mode:      {offline}")

    logger.info("=" * 60)

    mispGhidra = PyMISPGhidra(selectedProgram, interpreter, monitor, offline=offline)
    mispGhidra.include_decompiled = decompiled_code
    is_offline = mispGhidra.offline  # Check if it fell back to offline

    IOHandler = PyMISPGhidraIOHandler(
        mispghidra=mispGhidra,
        interpreter=interpreter,
        monitor=monitor,
        isHeadless=isHeadless,
        script_name=os.path.basename(__file__),
    )

    func_addresses = get_function_selection_addresses(
        func_addresses=func_addresses,
        all_functions=all_functions,
        use_current_selection=use_current_selection,
        state=state,
        interpreter=interpreter,
        monitor=monitor,
        IOHandler=IOHandler,
    )
    if func_addresses is None:
        func_addresses = ask_function_selection(state, IOHandler)
    funcs = filter_functions(
        func_addresses=func_addresses,
        name_include=name_include,
        name_exclude=name_exclude,
        ignored_functions=ignored_functions,
        included_functions=included_functions,
        min_blocks=min_blocks,
        state=state,
        interpreter=interpreter,
        monitor=monitor,
        IOHandler=IOHandler,
    )
    event = get_event_selection(
        event_uuid=event_uuid,
        extend_event=extend_event,
        new_event=new_event,
        state=state,
        interpreter=interpreter,
        monitor=monitor,
        IOHandler=IOHandler,
        mispGhidra=mispGhidra,
        offline=is_offline,
        distribution=distribution,
        tags=tags,
    )

    try:
        count, fail_count, failed_functions = mispGhidra.add_object_from_functions(
            funcs, event=event, call_tree=call_tree
        )
    except Exception as e:
        IOHandler.handle_exception_message(e, "Error adding functions to the event")

    summary = f"{count} function(s)"
    if fail_count:
        shown = ", ".join(failed_functions[:10])
        if fail_count > 10:
            shown += ", ..."
        summary += f" ({fail_count} failed: {shown})"

    skipped = getattr(mispGhidra, "skipped_existing", 0)
    if skipped:
        summary += f", {skipped} already in the event skipped"

    if is_offline:
        try:
            if out_dir is None:
                if not isHeadless:
                    try:
                        out_dir_file = interpreter.askDirectory(
                            "Select Output Directory for MISP Event JSON", "Select"
                        )
                        if out_dir_file:
                            out_dir = out_dir_file.getAbsolutePath()
                    except Exception:
                        out_dir = "."
                else:
                    out_dir = "."

            if out_dir:
                # Ensure the output directory exists
                if not os.path.exists(out_dir):
                    os.makedirs(out_dir)

                out_file = os.path.join(out_dir, f"misp_event_{event.uuid}.json")
                with open(out_file, "w") as f:
                    f.write(event.to_json())
                IOHandler.handle_message(
                    f"Successfully exported {summary} offline. Saved to {out_file}"
                )
        except Exception as e:
            IOHandler.handle_exception_message(e, "Error saving offline event to JSON")
    else:
        IOHandler.handle_message(
            f"Successfully added {summary} to event {event.info} ({event.uuid}). {mispGhidra.get_misp_url(event.uuid)} "
        )


def search_functions_in_misp(
    state,
    interpreter,
    monitor,
    func_addresses=None,
    all_functions=False,
    use_current_selection=False,
    ignored_functions=[],
    included_functions=["import", "thunk", "internal"],
    name_include=None,
    name_exclude=None,
    min_blocks=0,
    apply=True,
    rename=True,
    include_own_events=False,
):
    """
    Look the FID hashes of the selected functions up in MISP and bring the
    matches back into Ghidra: a plate comment and a bookmark on each matched
    function, and the matched name on functions that still have a default name.

    apply=False only reports the matches. rename=False keeps every name.
    Events holding this program (same sha256) are ignored unless
    include_own_events is set. Returns one dict per matched function.
    """
    isHeadless = state.getTool() is None
    selectedProgram = state.getCurrentProgram()

    mispGhidra = PyMISPGhidra(selectedProgram, interpreter, monitor)
    IOHandler = PyMISPGhidraIOHandler(
        mispghidra=mispGhidra,
        interpreter=interpreter,
        monitor=monitor,
        isHeadless=isHeadless,
        script_name=os.path.basename(__file__),
    )

    if mispGhidra.offline:
        IOHandler.handle_message(
            "Search requires a MISP connection. Currently in offline mode."
        )
        return

    func_addresses = get_function_selection_addresses(
        func_addresses=func_addresses,
        all_functions=all_functions,
        use_current_selection=use_current_selection,
        state=state,
        interpreter=interpreter,
        monitor=monitor,
        IOHandler=IOHandler,
    )
    if func_addresses is None:
        func_addresses = ask_function_selection(state, IOHandler)
    funcs = filter_functions(
        func_addresses=func_addresses,
        name_include=name_include,
        name_exclude=name_exclude,
        ignored_functions=ignored_functions,
        included_functions=included_functions,
        min_blocks=min_blocks,
        state=state,
        interpreter=interpreter,
        monitor=monitor,
        IOHandler=IOHandler,
    )

    monitor.initialize(len(funcs), f"Hashing {len(funcs)} functions...")

    # 1. FID hashes of the selected functions (no decompilation needed)
    hashed = []
    for i, func in enumerate(funcs):
        if monitor.isCancelled():
            exit()
        monitor.setProgress(i)
        try:
            full_hash, specific_hash = mispGhidra.get_fid_hashes(func)
        except Exception as e:
            logger.warning(f"Skipping function {func.getName()}: {e}")
            continue
        if full_hash:
            hashed.append((func, full_hash.lower(), specific_hash.lower()))

    # 2. One search for all of them, leaving out the events of this very program
    own_events = set()
    if not include_own_events:
        own_events = {event["uuid"] for event in mispGhidra.get_existing_events()}

    monitor.setIndeterminate(True)
    monitor.setMessage(f"Searching {len(hashed)} functions in MISP...")
    try:
        matches = mispGhidra.find_functions_in_misp(
            [h for _, full_hash, specific_hash in hashed for h in (full_hash, specific_hash)],
            exclude_event_uuids=own_events,
        )
    except Exception as e:
        IOHandler.handle_exception_message(e, "Error searching functions in MISP")

    # 3. Report the matches and bring them back into Ghidra
    results = []
    renamed = 0
    for func, full_hash, specific_hash in hashed:
        specific = [
            m for m in matches.get(specific_hash, []) if m["relation"] == "fid-fx-hash"
        ]
        full = [m for m in matches.get(full_hash, []) if m["relation"] == "fid-fh-hash"]
        if not specific and not full:
            continue

        # The specific hash also covers operand values: prefer it when it matched
        best = specific or full
        seen = set()
        ordered = []
        for match in specific + full:
            if match["object_id"] not in seen:
                seen.add(match["object_id"])
                ordered.append(match)

        names = []
        for match in best:
            name = match["name"]
            if name and not DEFAULT_NAME_RE.match(name) and name not in names:
                names.append(name)

        result = {
            "function": func.getName(),
            "address": func.getEntryPoint().toString(),
            "matches": ordered,
            "names": names,
            "renamed_to": None,
        }
        results.append(result)
        logger.info(
            f"MATCH: {result['function']} at {result['address']}: {len(ordered)} object(s) "
            f"in event(s) {sorted({m['event_id'] for m in ordered})}, names {names}"
        )

        if not apply:
            continue

        try:
            entry = func.getEntryPoint()

            # Plate comment: replace the lines of a previous run, keep the rest
            lines = [
                line
                for line in (interpreter.getPlateComment(entry) or "").split("\n")
                if line and not line.startswith(MISP_COMMENT_PREFIX)
            ]
            for match in ordered[:MISP_COMMENT_MAX_MATCHES]:
                lines.append(
                    f"{MISP_COMMENT_PREFIX}{match['name'] or '?'} [{match['relation']}] "
                    f"event {match['event_id']} \"{match['event_info'][:60]}\" "
                    f"{mispGhidra.get_misp_url(match['event_uuid'])}"
                )
            if len(ordered) > MISP_COMMENT_MAX_MATCHES:
                lines.append(
                    f"{MISP_COMMENT_PREFIX}... and {len(ordered) - MISP_COMMENT_MAX_MATCHES} more match(es)"
                )
            interpreter.setPlateComment(entry, "\n".join(lines))

            interpreter.createBookmark(
                entry,
                "MISP",
                f"{len(ordered)} match(es) in MISP" + (f": {', '.join(names)}" if names else ""),
            )

            # Only name what the analyst has not named, and only when MISP agrees on one name
            if (
                rename
                and len(names) == 1
                and not func.isThunk()
                and func.getSymbol().getSource() == SourceType.DEFAULT
            ):
                func.setName(names[0], SourceType.IMPORTED)
                result["renamed_to"] = names[0]
                renamed += 1
                logger.info(f"Renamed {result['function']} to {names[0]}")
        except Exception as e:
            logger.error(f"Failed to apply MISP matches to {func.getName()}: {e}")

    action = "reported only" if not apply else f"{renamed} renamed, comments and bookmarks added"
    IOHandler.handle_message(
        f"Searched {len(hashed)} hashed function(s) out of {len(funcs)} in MISP: "
        f"{len(results)} matched ({action})."
    )

    return results


def create_call_tree(state, interpreter, monitor, event_uuid=None):

    # IO Handler regardless of headless or GUI mode
    selectedProgram = state.getCurrentProgram()
    isHeadless = interpreter.getState().getTool() is None

    logger.info(f"Running main {os.path.basename(__file__)} with parameters:")
    logger.info(f"    Event UUID: {event_uuid}")

    # Boilerplate
    mispGhidra = PyMISPGhidra(selectedProgram, interpreter, monitor)
    IOHandler = PyMISPGhidraIOHandler(
        mispghidra=mispGhidra,
        interpreter=interpreter,
        monitor=monitor,
        isHeadless=isHeadless,
        script_name=os.path.basename(__file__),
    )

    if mispGhidra.offline:
        IOHandler.handle_message(
            "Creating call tree relations for an existing event requires a MISP connection. Currently in offline mode."
        )
        return

    # Boilerplate UUID search
    if event_uuid == None:
        # No UUID provided, use sha256 search
        search_events = mispGhidra.get_existing_events()

        # Headless: handle_events_selection reports it with the --event-uuid hint
        if not search_events and not isHeadless:
            IOHandler.handle_exception_message(
                ValueError("Couldn't find event in MISP with program sha256"),
                "Error retrieving event",
            )

        event_uuid = IOHandler.handle_events_selection(search_events, ask_new=False)

    try:
        event = mispGhidra.get_event(event_uuid)
    except Exception as e:
        IOHandler.handle_exception_message(e, "Error retrieving event")

    try:
        mispGhidra.create_call_tree_relations(event=event)
    except Exception as e:
        IOHandler.handle_exception_message(e, "Error creating call tree relations")

    IOHandler.handle_message(
        f"Successfully created call tree relations for event {event.info} ({event.uuid}). "
    )


def get_event_selection(
    event_uuid,
    extend_event,
    new_event,
    state,
    interpreter,
    monitor,
    IOHandler,
    mispGhidra,
    offline=False,
    distribution=None,
    tags=None,
):
    if offline:
        new_event = True

    if not extend_event and not new_event and event_uuid == None:

        action_type = IOHandler.handle_new_or_extend_event()

        if action_type == "new event":
            new_event = True
        elif action_type == "extend existing event":
            extend_event = True

    if event_uuid == None and not new_event:
        # No UUID provided, use sha256 search
        search_events = mispGhidra.get_existing_events()
        event_uuid = IOHandler.handle_events_selection(
            search_events, ask_new=True, ask_other=True
        )

        # User selected new in the GUI
        if event_uuid == "new":
            new_event = True

        if event_uuid == "other":
            event_uuid = interpreter.askString(
                "Provide event UUID", "Provide event UUID"
            )
    if new_event:
        new_event_name = f"Ghidra Exported Event from {state.currentProgram.getName()}"
        event = mispGhidra.create_empty_event(
            new_event_name, distribution=distribution, tags=tags
        )
    else:
        event_uuid = IOHandler.handle_event_uuid(event_uuid)

        if event_uuid != None:
            try:
                event = mispGhidra.get_event(event_uuid)
            except Exception as e:
                IOHandler.handle_exception_message(e, "Error retrieving event")

        if extend_event:

            new_event_name = (
                f"Extended Ghidra Exported Event from {state.currentProgram.getName()}"
            )
            event = mispGhidra.create_empty_event(
                new_event_name,
                extends_uuid=event.uuid,
                distribution=distribution,
                tags=tags,
            )
    return event


def get_function_selection_addresses(
    func_addresses,
    all_functions,
    use_current_selection,
    state,
    interpreter,
    monitor,
    IOHandler,
):

    selectedProgram = state.getCurrentProgram()

    # If --all-functions is set, ignore provided function addresses and use all functions in the program
    if all_functions:
        func_addresses = []
        monitor.setMessage(f"Fetching all functions addresses from Ghidra")
        for func in selectedProgram.getFunctionManager().getFunctions(True):
            if monitor.isCancelled():
                exit()
            func_addresses.append(func.getEntryPoint().toString())
        if not func_addresses:
            IOHandler.handle_exception_message(
                ValueError("--all-functions found nothing to process"),
                "The program has no functions",
            )

    elif use_current_selection:
        if func_addresses == None or func_addresses == []:
            selection = state.getCurrentSelection()

            if selection is None:
                IOHandler.handle_exception_message(ValueError(""), "No selection")

            all_functions_addresses = list(
                selectedProgram.getFunctionManager().getFunctions(selection, True)
            )
            func_addresses = [
                func.getEntryPoint().toString() for func in all_functions_addresses
            ]

    # No function selected: the caller asks the user (GUI) or reports a usage error (headless)
    if func_addresses == None or func_addresses == []:
        return None

    return func_addresses


def ask_function_selection(state, IOHandler):
    all_functions = list(
        state.getCurrentProgram().getFunctionManager().getFunctions(True)
    )
    return IOHandler.handle_functions_selections(all_functions, single_function=False)


def filter_functions(
    func_addresses,
    name_include,
    name_exclude,
    ignored_functions,
    included_functions,
    min_blocks,
    state,
    interpreter,
    monitor,
    IOHandler,
):

    selectedProgram = state.getCurrentProgram()

    logger.info(f"Function addresses after handling parameters: {func_addresses}")
    funcs = []

    include_re = re.compile(name_include) if name_include else None
    exclude_re = re.compile(name_exclude) if name_exclude else None

    blockModel = BasicBlockModel(selectedProgram)

    # Check functions exist and retrieve them, handle exceptions if they don't
    monitor.setMessage(f"Applying function filters...")

    if "export" in included_functions or "export" in ignored_functions:
        IOHandler.handle_exception_message(
            NotImplementedError("the export function type is not implemented yet"),
            "Error in function filters",
        )

    # Warn when the combination of filters can keep no function at all
    possible_types = [{"thunk", "import"}, {"thunk", "internal"}, {"internal"}]
    if not any(
        t & set(included_functions) and not t & set(ignored_functions)
        for t in possible_types
    ):
        logger.warning(
            f"include {included_functions} / ignore {ignored_functions} exclude every function"
        )

    for func_address in func_addresses:

        if monitor.isCancelled():
            exit()
        try:
            func = (
                state.getCurrentProgram()
                .getFunctionManager()
                .getFunctionContaining(
                    FlatProgramAPI(state.getCurrentProgram()).toAddr(func_address)
                )
            )

            if func is None:
                logger.info(f"No function found at address {func_address}")
                continue

            name = func.getName()

            # FUNCTION TYPES: a function is kept if one of its types is included
            # and none is ignored
            types = classify(func)
            if types & set(ignored_functions) or not types & set(included_functions):
                logger.info(f"filtered out {'/'.join(sorted(types))} {name}")
                continue

            # 1. Exclusion Logic (Skip matches)
            if exclude_re and exclude_re.search(name):
                logger.info(f"exclude regex {name}")
                continue

            # 2. Inclusion Logic (Only keep matches)
            if include_re and not include_re.search(name):
                logger.info(f"not include regex {name}")
                continue

            # Small functions exclusion, based on min blocks
            blocks = blockModel.getCodeBlocksContaining(func.getBody(), None)
            count = 0
            while blocks.hasNext():
                blocks.next()
                count += 1

            if count < min_blocks:

                logger.info(f"Ignored small func {name} {count}")
                continue

            funcs.append(func)

        except Exception as e:
            IOHandler.handle_exception_message(e, "Error retrieving function")

    return funcs
