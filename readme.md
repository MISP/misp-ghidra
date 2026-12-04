MISP-Ghidra is a python library and scripts to extend Ghidra for exporting ghidra decompilation indicators (functions names, FID hashes, BSIM vectors) to MISP Objects

# Features

 - (From GUI or Headless) Export to a MISP instance :
    - program metadatas to a MISP file objects (PE, ELF, MachO file/section objects)
    - function metadatas, FID and BSIM hashes and decompiled code to a MISP [ghidra-function object](/mispghidra/misp/object-templates/ghidra-function/definition.json) (version 1)
 - (From GUI or Headless) Search functions in MISP by FID hash and bring the matches back into Ghidra (plate comment, bookmark, name of unnamed functions)

# Requirements

 - Ghidra 12.0.2 with PyGhidra
 - pymisp
 - pymisp[fileobjects] (not required for windows)

# Installation

Install requirements with your pyghidra venv 
```bash
~/.config/ghidra/ghidra_12.0.2_PUBLIC/ghidra_12.0.2_PUBLIC/venv/bin/pip install -r requirements.txt
```

Copy the MISP config.toml template and edit with your own API keys
```bash
cp mispghidra/misp/config/config.template.toml mispghidra/misp/config/config.toml
```

# GUI Usage

Launch ghidra with PyGhidra : `pyghidra -g` or `ghidra_12.0.2_PUBLIC/support/pyghidraRun`

Add the `ghidra_scripts` directory from this git repository to the Ghidra Bundle Manager

The scripts are under the category `MISP`

Run `MISP/Test connection to the MISP instance` to test the connection to the MISP instances API (configured in config.toml)

![GUI scripts](img/GUI-functions.png)

# Headless Usage

Check the [`/test/`](/test/) directory bash scripts for more examples.

## Add a single ghidra-function object to existing event in MISP
```bash
pyghidraRun --headless ${PROJECT_PATH} ${PROJECT_NAME} \
    -import ${BINARY_PATH} \
    -postScript headless_scripts/ghidra-functions-to-MISP.py \
    --event-uuid ${EVENT_UUID_EXISTING} \
    --function-address ${FUNCTION_ADDRESS}
```

Exporting to an event again is safe: a function already in the event (same entrypoint address and FID hash) is skipped, and call relations that already exist are not added twice. To refresh a function whose name or code changed, delete its object in MISP first.
## Add object to new event in MISP
```bash
pyghidraRun --headless ${PROJECT_PATH} ${PROJECT_NAME} \
    -import ${BINARY_PATH} \
    -postScript headless_scripts/ghidra-functions-to-MISP.py \
    --new-event \
    --function-address ${FUNCTION_ADDRESS}
```

## Add all functions to an event
```bash
pyghidraRun --headless ${PROJECT_PATH} ${PROJECT_NAME} \
    -import ${BINARY_PATH} \
    -postScript headless_scripts/ghidra-functions-to-MISP.py \
    --new-event \
    --all-functions
```

## Event distribution and tags

Exported functions include their decompiled code. By default a new event gets the distribution configured as default on the MISP server, which can be "all communities". Set it explicitly, and tag the event, either in `config.toml`:

```toml
distribution = 0          # 0 your organisation only, 1 this community only, 2 connected communities, 3 all communities
tags = ["tlp:amber"]
```

or per run (the command line wins over the config file):

```bash
pyghidraRun --headless ${PROJECT_PATH} ${PROJECT_NAME} \
    -import ${BINARY_PATH} \
    -postScript headless_scripts/ghidra-functions-to-MISP.py \
    --new-event \
    --all-functions \
    --distribution 0 \
    --tag tlp:amber --tag my-team
```

These options apply to the events misp-ghidra creates (`--new-event`, `--extend-event`, offline export), not to an existing event passed with `--event-uuid`. When no distribution is set, the one chosen by the server is logged as a warning.

## Export without the decompiled code

The decompiled code is the largest attribute of a `ghidra-function` object and the most sensitive one to share. `--no-decompiled-code` leaves it out: names, hashes, BSIM vector, signature and call tree are still exported, so correlation and the search keep working.

```bash
pyghidraRun --headless ${PROJECT_PATH} ${PROJECT_NAME} \n    -import ${BINARY_PATH} \n    -postScript headless_scripts/ghidra-functions-to-MISP.py \n    --new-event \n    --all-functions \n    --no-decompiled-code
```

## Filter on function types and names 

This is still a work in progress.

You can filter on which functions to send based on function types (import, thunk, internal) and function names (regex)

```bash
pyghidraRun --headless ${PROJECT_PATH} ${PROJECT_NAME} \
    -import ${BINARY_PATH} \
    -postScript headless_scripts/ghidra-functions-to-MISP.py \
    --new-event \
    --all-functions \
    --name-include "entry" \
    --name-exclude "^_|^abort|^plt" \
    --ignore thunk
```

### Function types

Each function gets one of `import` / `internal`, plus `thunk` if it is a thunk:

 - `import`: resolves to an external library function (e.g. PLT stub), exported with `function-scope` = import
 - `internal`: anything else
 - `thunk`: any thunk function

`--include` keeps a function if one of its types is listed, `--ignore` drops it if one is. `export` is accepted by the CLI but not implemented yet: it raises an error.

```
 test_ssl.elf                                 libc.so.6
┌──────────────────────┐                   ┌──────────────────┐
│ main()               │                   │ puts()           │
│ parse()              │                   │ malloc()         │
└──────────┬───────────┘                   └────────▲─────────┘
           │ call                                   │
           ▼                                        │
┌──────────────────────┐   jmp                      │
│ puts@plt             │────────────────────────────┘
│ thunk + import       │
└──────────────────────┘
```

Functions kept on `test_ssl.elf` (21 functions), per `--include` value:

```
function          types              import  internal  thunk  internal+thunk
----------------  -----------------  ------  --------  -----  ---------------
puts@plt  x12     {thunk, import}    keep    drop      keep   keep
frame_dummy x1    {thunk, internal}  drop    keep      keep   keep
main, parse x8    {internal}         drop    keep      drop   keep
                                     ------  --------  -----  ---------------
                                     12      9         13     21
```

## Search functions in MISP

Looks the FID hashes of the functions up in MISP (one request per 200 hashes) and annotates each function that matches a `ghidra-function` object:

 - a plate comment line per match, with the matched name, the event and its URL
 - a `MISP` bookmark
 - the matched name, only when the function still has a default name (`FUN_...`), is not a thunk, and all the best matches agree on a single name. A match on the specific hash (`fid-fx-hash`) is preferred to one on the full hash (`fid-fh-hash`).

Events that hold the program itself (same sha256) are ignored unless `--include-own-events` is given. Thunks are skipped by default.

```bash
pyghidraRun --headless ${PROJECT_PATH} ${PROJECT_NAME} \
    -import ${BINARY_PATH} \
    -postScript headless_scripts/search-functions-in-MISP.py \
    --all-functions
```

`--dry-run` only reports the matches (one `match:` line per function), `--no-rename` keeps every name. The same filters as the export are available (`--include`, `--ignore`, `--name-include`, `--name-exclude`, `--min-blocks`).

From the GUI, the `MISP > Fetch from MISP` scripts do the same for the current function, the current selection or all functions.

# In MISP

misp-ghidra creates by default the objects: 
```
for the program file : 
	file   | file

for PE programs :
    file   | pe
    file   | pe-section
for ELF programs :
    file   | elf
    file   | elf-section
for Mach-O programs :
    file   | macho
    file   | macho-section

And for all ghidra functions (custom object for now):
    ghidra | ghidra-function
```
## ghidra-function object 

<img src="img/image.png">

## Correlation graph on FID hashes

Event correlation graph

<img src="img/correlation.png">

## Function call tree graph

Event graph

<img src="img/function_call_graph.png">

# Tests

The unit tests replace the Ghidra and Java modules with mocks, so they only need Python:

```bash
pip install pymisp toml pytest
pytest test/unit
```

The CI runs them on every push and pull request, then exports `test/bin/test_ssl.elf` offline with a real Ghidra and checks the resulting event with `test/check_offline_export.py`.

# License 

This software is licensed under [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0)

Copyright 2026 Thomas Caillet

Copyright 2026 CIRCL - Computer Incident Response Center Luxembourg