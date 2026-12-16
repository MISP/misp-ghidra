# Manually select functions to MISP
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

    parser = argparse.ArgumentParser(description="Ghidra Script Argument Parser")

    # Args
    parser.add_argument(
        "-a", "--function-address", dest="func_addresses", action="append", default=[]
    )
    parser.add_argument("--event-uuid", type=str, default=None)

    functions_types_choices = ["import", "export", "thunk", "internal"]
    parser.add_argument(
        "--ignore",
        dest="ignored_functions",
        action="append",
        default=[],
        choices=functions_types_choices,
    )
    parser.add_argument(
        "--include",
        dest="included_functions",
        action="append",
        default=None,
        choices=functions_types_choices,
        help="Function types to export (repeatable). Defaults to all types (export is not implemented yet)",
    )

    # Flags
    parser.add_argument(
        "--no-call-tree",
        dest="call_tree",
        action="store_false",
        help="Disable call tree",
    )
    parser.add_argument(
        "--all",
        "--all-functions",
        dest="all_functions",
        action="store_true",
        help="Use all functions",
    )
    parser.add_argument(
        "-n",
        "--new-event",
        dest="new_event",
        action="store_true",
        help="Create a new event",
    )

    parser.add_argument(
        "-v",
        "--verbose",
        dest="verbose",
        default=0,
        help="increase output verbosity",
        action="count",
    )

    parser.add_argument(
        "--name-include",
        type=str,
        help="Regex pattern: only export functions matching this (e.g., '^LAB_' or 'malware_')",
    )
    parser.add_argument(
        "--name-exclude",
        type=str,
        help="Regex pattern: skip functions matching this (e.g., '^__libc|^_')",
    )

    parser.add_argument(
        "--min-blocks",
        type=int,
        default=0,
        help="Minimum of basic blocks for a function to be included",
    )

    parser.add_argument(
        "--extend-event",
        action="store_true",
        default=False,
        help="Extend the event with --event-uuid",
    )

    parser.add_argument(
        "--offline",
        dest="offline",
        action="store_true",
        help="Export locally to a MISP JSON file instead of sending to MISP API",
    )

    parser.add_argument(
        "--out-dir",
        dest="out_dir",
        type=str,
        default=None,
        help="Output directory for the offline JSON file",
    )

    parser.add_argument(
        "--no-decompiled-code",
        dest="decompiled_code",
        action="store_false",
        help="Do not include the decompiled code in the ghidra-function objects",
    )

    parser.add_argument(
        "--distribution",
        type=int,
        choices=[0, 1, 2, 3],
        default=None,
        help="Distribution of the event created: 0 your organisation only, 1 this community only, "
        "2 connected communities, 3 all communities. Defaults to the config file, then to the MISP server default",
    )

    parser.add_argument(
        "--tag",
        dest="tags",
        action="append",
        default=None,
        help="Tag to add to the event created (repeatable), e.g. tlp:amber. Defaults to the config file",
    )

    # 3. Get Ghidra's arguments and parse them
    # Note: we pass getScriptArgs() specifically so argparse doesn't look at sys.argv
    args_list = getScriptArgs()
    args = parser.parse_args(args_list)

    if not args.all_functions and not args.func_addresses:
        parser.error("no function selected: pass --all-functions or -a ADDRESS")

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

    PyMISPGhidraScripts.functions_to_misp(
        state=state,
        interpreter=get_current_interpreter(),
        monitor=monitor,
        func_addresses=args.func_addresses,
        event_uuid=args.event_uuid,
        all_functions=args.all_functions,
        call_tree=args.call_tree,
        new_event=args.new_event,
        ignored_functions=args.ignored_functions,
        included_functions=args.included_functions,
        name_include=args.name_include,
        name_exclude=args.name_exclude,
        min_blocks=args.min_blocks,
        extend_event=args.extend_event,
        offline=args.offline,
        out_dir=args.out_dir,
        decompiled_code=args.decompiled_code,
        distribution=args.distribution,
        tags=args.tags,
    )

    end = time.time()
    logger.info(f"Operation took {end - start:.6f} seconds")
