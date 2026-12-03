"""
Check the JSON written by an offline export of test/bin/test_ssl.elf:
    python test/check_offline_export.py <output directory>
"""

import glob
import json
import os
import sys

EXPECTED_FUNCTIONS = {"main", "_start", "_init", "_fini"}


def main(out_dir):
    files = glob.glob(os.path.join(out_dir, "misp_event_*.json"))
    assert len(files) == 1, f"expected one exported event in {out_dir}, found {files}"

    with open(files[0]) as f:
        event = json.load(f)
    event = event.get("Event", event)

    functions = [o for o in event.get("Object", []) if o["name"] == "ghidra-function"]
    assert functions, "no ghidra-function object in the exported event"

    names = set()
    hashed = 0
    for obj in functions:
        values = {a["object_relation"]: a["value"] for a in obj["Attribute"]}
        missing = {"function-name", "entrypoint-address"} - set(values)
        assert not missing, f"object {obj['uuid']} has no {missing}"
        names.add(values["function-name"])
        hashed += "fid-fh-hash" in values

    assert EXPECTED_FUNCTIONS <= names, f"missing functions: {EXPECTED_FUNCTIONS - names}"
    assert hashed, "no function has a FID hash"

    uuids = {o["uuid"] for o in functions}
    calls = [
        r
        for o in functions
        for r in o.get("ObjectReference", [])
        if r["relationship_type"] == "calls"
    ]
    assert calls, "no call tree relation in the exported event"
    assert all(r["referenced_uuid"] in uuids for r in calls), "dangling call tree relation"

    print(
        f"ok: {len(functions)} ghidra-function objects, {hashed} with a FID hash, "
        f"{len(calls)} call tree relations"
    )


if __name__ == "__main__":
    main(sys.argv[1])
