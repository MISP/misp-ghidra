# Search functions in MISP by FID hash and annotate the matches in Ghidra
# @author Thomas Caillet @rdmmf
# @category MISP.Headless
# @keybinding
# @menupath
# @runtime PyGhidra

# Headless only

import time, logging, argparse, importlib, os, sys

# Add library folder to sys.path
lib_dir = os.path.join(os.path.dirname(__file__), "..")
if lib_dir not in sys.path:
    sys.path.append(lib_dir)


import mispghidra.PyMISPGhidraScripts as PyMISPGhidraScripts

importlib.reload(PyMISPGhidraScripts)

from pyghidra import get_current_interpreter

if __name__ == "__main__":

    start = time.time()

    parser = argparse.ArgumentParser(
        description="Search functions in MISP by FID hash and annotate the matches in Ghidra"
    )

    parser.add_argument(
        "-a", "--function-address", dest="func_addresses", action="append", default=[]
    )
    parser.add_argument(
        "--all",
        "--all-functions",
        dest="all_functions",
        action="store_true",
        help="Search all functions",
    )

    functions_types_choices = ["import", "export", "thunk", "internal"]
    parser.add_argument(
        "--ignore",
        dest="ignored_functions",
        action="append",
        default=None,
        choices=functions_types_choices,
        help="Function types to skip (repeatable). Defaults to thunk",
    )
    parser.add_argument(
        "--include",
        dest="included_functions",
        action="append",
        default=None,
        choices=functions_types_choices,
        help="Function types to search (repeatable). Defaults to all types (export is not implemented yet)",
    )
    parser.add_argument(
        "--name-include",
        type=str,
        help="Regex pattern: only search functions matching this",
    )
    parser.add_argument(
        "--name-exclude",
        type=str,
        help="Regex pattern: skip functions matching this",
    )
    parser.add_argument(
        "--min-blocks",
        type=int,
        default=0,
        help="Minimum of basic blocks for a function to be searched",
    )

    parser.add_argument(
        "--dry-run",
        dest="apply",
        action="store_false",
        help="Only report the matches, do not modify the program",
    )
    parser.add_argument(
        "--no-rename",
        dest="rename",
        action="store_false",
        help="Add comments and bookmarks but keep every function name",
    )
    parser.add_argument(
        "--include-own-events",
        action="store_true",
        help="Also match the events that hold this very program (same sha256)",
    )

    parser.add_argument(
        "-v",
        "--verbose",
        dest="verbose",
        default=0,
        help="increase output verbosity",
        action="count",
    )

    # Note: we pass getScriptArgs() specifically so argparse doesn't look at sys.argv
    args = parser.parse_args(getScriptArgs())

    if not args.all_functions and not args.func_addresses:
        parser.error("no function selected: pass --all-functions or -a ADDRESS")

    if args.ignored_functions is None:
        args.ignored_functions = ["thunk"]

    if args.included_functions is None:
        args.included_functions = [t for t in functions_types_choices if t != "export"]

    if args.verbose == 0:
        level = logging.WARNING
    elif args.verbose == 1:
        level = logging.INFO
    else:
        level = logging.DEBUG

    logging.basicConfig(level=level)
    logger = logging.getLogger(__name__)

    results = PyMISPGhidraScripts.search_functions_in_misp(
        state=state,
        interpreter=get_current_interpreter(),
        monitor=monitor,
        func_addresses=args.func_addresses,
        all_functions=args.all_functions,
        ignored_functions=args.ignored_functions,
        included_functions=args.included_functions,
        name_include=args.name_include,
        name_exclude=args.name_exclude,
        min_blocks=args.min_blocks,
        apply=args.apply,
        rename=args.rename,
        include_own_events=args.include_own_events,
    )

    # One line per matched function, easy to grep in batch runs
    for result in results or []:
        events = sorted({m["event_id"] for m in result["matches"]})
        print(
            f"match:{result['address']}:{result['function']}:"
            f"names={','.join(result['names']) or '-'}:"
            f"renamed={result['renamed_to'] or '-'}:events={','.join(events)}"
        )

    end = time.time()
    logger.info(f"Operation took {end - start:.6f} seconds")
