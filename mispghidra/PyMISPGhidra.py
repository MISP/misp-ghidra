from pyghidra import get_current_interpreter
import toml, os, sys, json, io

import urllib3
from urllib3.exceptions import InsecureRequestWarning

from pymisp import PyMISP, MISPObject, MISPEvent, MISPObjectReference


from ghidra.feature.fid.service import FidService
from ghidra.framework import Application

from java.lang import Long
from java.lang import StringBuffer

import ghidra.app.decompiler.DecompInterface as DecompInterface
import ghidra.app.decompiler.DecompileOptions as DecompileOptions
import ghidra.program.model.address.Address as Address
import ghidra.program.model.listing.Function as Function
from ghidra.app.decompiler.flatapi import FlatDecompilerAPI
from ghidra.program.model.listing import CodeUnit
from ghidra.program.model.symbol import SymbolType

OBJECT_CREATION_LIMIT = 100000

# Distribution levels accepted for the events created by misp-ghidra
EVENT_DISTRIBUTIONS = {
    0: "your organisation only",
    1: "this community only",
    2: "connected communities",
    3: "all communities",
}

import logging

logger = logging.getLogger(__name__)

# For windows, skip pymisp fileobjects (dependancy on pydeep)
try:
    from pymisp.tools import (
        FileObject,
        ELFObject,
        PEObject,
        MachOObject,
        ELFSectionObject,
        PESectionObject,
        MachOSectionObject,
    )

    HAS_FILE_OBJECTS = True
except ImportError:
    HAS_FILE_OBJECTS = False
    # Optional: Log a warning so you know why it's missing
    logger.warning(
        "Warning: pymisp[fileobjects] not installed. File analysis features will be disabled."
    )


class MISPAPIError(Exception):
    """Raised when the MISP API answers a request with an error payload."""


def check_misp_response(response, action):
    """
    PyMISP does not raise on 4xx answers: it returns a dict with an "errors" key
    (even when pythonify=True). Turn those into exceptions so a rejected request
    is never mistaken for a success.
    """
    if isinstance(response, dict) and response.get("errors"):
        raise MISPAPIError(f"{action} failed: {response['errors']}")
    return response


def external_location(func):
    """External location a function resolves to (itself or through its thunk chain), else None."""
    target = func.getThunkedFunction(True) if func.isThunk() else func
    return target.getExternalLocation() if target else None


def classify(func):
    """
    Function types used by the filters and the function-scope attribute:
    thunk (any thunk), import (resolves to an external location),
    internal (everything that is not an import). A function can have two types.
    """
    types = {"internal"} if external_location(func) is None else {"import"}
    if func.isThunk():
        types.add("thunk")
    return types


FID_HASH_DIGITS = 16


def fid_hash_hex(value, pad=True):
    """
    A FunctionID hash (64 bit) as lowercase hex. Padded to 16 digits unless pad is
    False, which gives the form written by the version 1 template (leading zeros
    dropped, as Long.toHexString does).
    """
    text = format(int(value) & 0xFFFFFFFFFFFFFFFF, "x")
    return text.zfill(FID_HASH_DIGITS) if pad else text


def fid_hash_key(value):
    """Form used to compare FID hashes whatever their padding or case."""
    return str(value).strip().lower().lstrip("0") or "0"


def fid_hash_forms(value):
    """The two ways a FID hash can be stored in MISP: without and with leading zeros."""
    key = fid_hash_key(value)
    return [key] if len(key) >= FID_HASH_DIGITS else [key, key.zfill(FID_HASH_DIGITS)]


class PyMISPGhidra:

    def __init__(
        self,
        ghidraProgram,
        interpreter,
        monitor,
        config_path="misp/config/config.toml",
        disableUrlWarning=True,
        offline=False,
    ):
        self.monitor = monitor
        self.offline = offline
        # Set to False to leave the decompiled code out of the ghidra-function objects
        self.include_decompiled = True

        # PyMISP parameters
        if disableUrlWarning:
            urllib3.disable_warnings(category=InsecureRequestWarning)

        script_dir = os.path.dirname(os.path.realpath(__file__))

        self.mispGhidraPath = script_dir

        if script_dir not in sys.path:
            sys.path.append(script_dir)

        self.misp_config = None
        self.misp = None

        if not self.offline:
            try:
                config_full_path = os.path.join(os.path.dirname(__file__), config_path)
                config = toml.load(open(config_full_path, encoding="utf-8"))

                self.misp_config = config["misp"]

                self.misp = PyMISP(
                    url=self.misp_config["url"],
                    key=self.misp_config["key"],
                    ssl=self.misp_config["ssl"],
                )
            except Exception as e:
                logger.warning(
                    f"Failed to load MISP configuration or connect to MISP: {e}. Falling back to offline mode."
                )
                self.offline = True

        # Load ghidra-function template with fallback
        template_path = os.path.join(
            self.mispGhidraPath,
            "misp/misp-objects/objects/ghidra-function/definition.json",
        )
        if not os.path.exists(template_path):
            template_path = os.path.join(
                self.mispGhidraPath,
                "misp/object-templates/ghidra-function/definition.json",
            )

        try:
            with open(template_path) as f:
                self.ghidra_function_template = json.load(f)
        except Exception as e:
            logger.error(
                f"Failed to load ghidra-function template from {template_path}: {e}"
            )
            raise e

        # Ghidra parameters

        # Headless API test doesnt require ghidraProgram, just MISP API test.

        if ghidraProgram == None:
            return

        self.ghidraProgram = ghidraProgram
        self.FIDservice = FidService()
        self.interpreter = interpreter
        self.symbol_table = ghidraProgram.getSymbolTable()
        self.listing = ghidraProgram.getListing()

        # Copied from BSIM script DumpBSimDebugSignaturesScript.py
        # Probably a much cleaner way
        # TODO add options and version of the decompiler to the exported object
        self.decompiler = DecompInterface()

        options = DecompileOptions()
        self.decompiler.setOptions(options)
        self.decompiler.toggleSyntaxTree(False)
        self.decompiler.setSignatureSettings(0x4D)

        if not self.decompiler.openProgram(self.ghidraProgram):
            logger.error("Unable to initialize the Decompiler interface!")
            logger.error("%s" % self.decompiler.getLastMessage())
            raise Exception("Decompiler initialization failed")

        sm = ghidraProgram.getSymbolTable()
        self.external_symbols = sm.getExternalSymbols()

        self.language = self.ghidraProgram.getLanguage()

    def get_existing_events(self, ghidraProgram=None) -> dict:

        if self.offline or self.misp is None:
            return []

        if ghidraProgram == None:
            ghidraProgram = self.ghidraProgram

        sha256 = ghidraProgram.getExecutableSHA256()

        events = []

        try:
            search_result = self.misp.search(
                controller="attributes", type_attribute="sha256", value=sha256
            )
            attributes = search_result.get("Attribute", [])
            if len(attributes) < 1:
                logger.info(f"No MISP attributes found for sha256 {sha256}")
                return events

            # Unique events
            events = list(
                {
                    attr["Event"]["uuid"]: attr["Event"]
                    for attr in attributes
                    if "Event" in attr
                }.values()
            )
            for event in events:
                event_id = event["uuid"]

                logger.info(f"found:event:uuid:{event_id}")
                logger.info(self.get_misp_url(event_id))
        except Exception as e:
            logger.warning(f"Failed to search MISP for existing events: {e}")

        return events

    def create_empty_event(
        self,
        title="Ghidra Exported Event",
        ghidraProgram=None,
        extends_uuid=None,
        create_file_objects=True,
        distribution=None,
        tags=None,
    ):

        # Right now only support for one program per PyMISPGhidra
        if ghidraProgram == None:
            ghidraProgram = self.ghidraProgram

        # 1. Instantiate an empty event
        event = MISPEvent()

        # 2. Set the properties directly
        event.info = title

        if extends_uuid:
            event.extends_uuid = extends_uuid

        # Explicit arguments win over the defaults of the config file
        config = self.misp_config or {}
        if distribution is None:
            distribution = config.get("distribution")
        if tags is None:
            tags = config.get("tags")
        tags = list(tags or [])

        if distribution is not None:
            distribution = int(distribution)
            if distribution not in EVENT_DISTRIBUTIONS:
                raise ValueError(
                    f"Invalid distribution {distribution}, expected one of {sorted(EVENT_DISTRIBUTIONS)}"
                )
            event.distribution = distribution

        for tag in tags:
            event.add_tag(tag)

        if not self.offline and self.misp:
            event = check_misp_response(
                self.misp.add_event(event, pythonify=True), "Creating the MISP event"
            )

            # MISP drops the tags the user is not allowed to create or attach
            missing_tags = set(tags) - {tag.name for tag in event.tags}
            if missing_tags:
                logger.warning(
                    f"Tags not applied by MISP (unknown or not permitted): {sorted(missing_tags)}"
                )

            effective = int(event.distribution)
            label = EVENT_DISTRIBUTIONS.get(effective, "unknown")
            if distribution is None:
                # Decompiled code is about to be pushed: make the audience explicit
                logger.warning(
                    f"No distribution configured, the event uses the MISP server default: {effective} ({label})"
                )
            else:
                logger.info(f"Event distribution: {effective} ({label})")

        if create_file_objects and HAS_FILE_OBJECTS:
            self.create_file_objects(event, ghidraProgram)

        logger.info("Created new event with name " + title)

        logger.info(f"created:event:uuid:{event.uuid}")
        if not self.offline:
            logger.info(self.get_misp_url(event.uuid))
        return event

    def create_file_objects(self, event, ghidraProgram=None):

        # TODO use the BytesIO of the program if the program doesnt exist on disk ?

        path = ghidraProgram.getExecutablePath()
        self.monitor.setMessage(
            "Generating File/PE/ELF/MachO objects and sections objects"
        )
        try:
            file_object = FileObject(path)

            event.add_object(file_object)

            # Check for PE or elf
            exe_format = ghidraProgram.getExecutableFormat()
            if "PE" in exe_format:
                # required text, type, original-filename, internal-filename, entrypoint-address, imphash, impfuzzy
                logger.info("PE file")
                PE_object = PEObject(filepath=path)

                event.add_object(PE_object)

                for s in PE_object.sections:
                    event.add_object(s)

            elif "ELF" in exe_format:
                logger.info("Linux/Unix ELF file.")

                elf_object = ELFObject(filepath=path)

                event.add_object(elf_object)

                for s in elf_object.sections:
                    event.add_object(s)

            elif "Mach-O" in exe_format:
                logger.info("macOS Mach-O file.")

                macho_object = MachOObject(filepath=path)

                event.add_object(macho_object)

                for s in macho_object.sections:
                    event.add_object(s)

            else:
                logger.info(f"Other format detected: {exe_format}")

        except Exception as e:
            logger.error(
                f"Error building ELF/PE/MachO objects, does the file exist on disk ? {e}"
            )
            return

        if not self.offline and self.misp:
            try:
                check_misp_response(
                    self.misp.update_event(event), "Pushing file objects to MISP"
                )
            except Exception as e:
                logger.error(f"Failed to push file objects to MISP: {e}")

    def _template_has(self, attribute):
        return attribute in self.ghidra_function_template.get("attributes", {})

    def _pad_fid_hashes(self):
        """From version 2 of the template on, FID hashes are written with 16 digits."""
        try:
            return int(self.ghidra_function_template.get("version", 1)) >= 2
        except (TypeError, ValueError):
            return False

    def binary_sha256(self):
        """SHA-256 of the program, read once per export."""
        if not hasattr(self, "_binary_sha256"):
            sha256 = self.ghidraProgram.getExecutableSHA256()
            self._binary_sha256 = str(sha256) if sha256 else None
        return self._binary_sha256

    def ghidra_version(self):
        """Version of the Ghidra application, read once per export."""
        if not hasattr(self, "_ghidra_version"):
            try:
                version = Application.getApplicationVersion()
                self._ghidra_version = str(version) if version else None
            except Exception as e:
                logger.warning(f"Could not read the Ghidra version: {e}")
                self._ghidra_version = None
        return self._ghidra_version

    def library_matches(self):
        """
        FunctionID library matches of the program: {entry point offset: {"family": [...],
        "version": [...], "variant": [...]}}, from the FID databases attached to Ghidra.
        Computed once per export, with the score threshold of the FID analyzer.
        Empty when no attached database covers the program.
        """
        if hasattr(self, "_library_matches"):
            return self._library_matches

        self._library_matches = {}
        query = None
        try:
            try:
                from ghidra.feature.fid.db import FidProgramID

                program_id = FidProgramID(self.ghidraProgram, False)
            except ImportError:
                # Ghidra versions before FidProgramID select the databases by language
                program_id = self.ghidraProgram.getLanguage()

            if not self.FIDservice.canProcess(program_id):
                logger.info("No attached FID database covers this program")
                return self._library_matches

            query = self.FIDservice.openFidQueryService(program_id, False)
            results = self.FIDservice.processProgram(
                self.ghidraProgram,
                query,
                self.FIDservice.getDefaultScoreThreshold(),
                self.monitor,
            )
            for result in results:
                matches = list(result.matches)
                if not matches:
                    continue
                # Several libraries can hold the same function: keep the best score
                best_score = max(m.getOverallScore() for m in matches)
                library = {"family": set(), "version": set(), "variant": set()}
                for match in matches:
                    if match.getOverallScore() < best_score:
                        continue
                    record = match.getLibraryRecord()
                    for key, value in (
                        ("family", record.getLibraryFamilyName()),
                        ("version", record.getLibraryVersion()),
                        ("variant", record.getLibraryVariant()),
                    ):
                        if value:
                            library[key].add(str(value))
                self._library_matches[result.function.getEntryPoint().getOffset()] = {
                    key: sorted(values) for key, values in library.items()
                }
            logger.info(
                f"FID identified {len(self._library_matches)} library function(s)"
            )
        except Exception as e:
            logger.warning(f"FID library identification failed: {e}")
        finally:
            if query is not None:
                query.close()
        return self._library_matches

    def get_function_infos(self, func):

        # Initialize all potential conditional values to None
        ext_lib = fh_hex = fx_hex = fn_sig = fn_code = calling_convention = None
        fid_code_unit_size = None

        # Basic Info
        entry_point = func.getEntryPoint()

        scope = "internal"

        location = external_location(func)
        if location is not None:
            ext_lib = location.getLibraryName()
            scope = "import"

        symbol = self.interpreter.getSymbolAt(entry_point)

        instruction_count = len(
            list(self.ghidraProgram.getListing().getInstructions(func.getBody(), True))
        )

        # FID Hashes
        hash_function = self.FIDservice.hashFunction(func)
        if hash_function:
            pad = self._pad_fid_hashes()
            fh_hex = fid_hash_hex(hash_function.getFullHash(), pad)
            fx_hex = fid_hash_hex(hash_function.getSpecificHash(), pad)
            fid_code_unit_size = int(hash_function.getCodeUnitSize())

        # BSIM Vector
        vector_csv = None
        try:
            signature = self.decompiler.generateSignatures(func, True, 10, None)
            if signature is not None and signature.features:
                vector_csv = ",".join(
                    [format(f & 0xFFFFFFFF, "08x") for f in signature.features]
                )
        except Exception as e:
            logger.warning(
                f"Failed to generate BSIM vector for {func.getName()}: {e}"
            )

        # Decompilation logic
        try:
            decomp_results = self.decompiler.decompileFunction(func, 30, self.monitor)
            decomp_func = (
                decomp_results.getDecompiledFunction() if decomp_results else None
            )
            if decomp_func is not None:
                fn_sig = decomp_func.getSignature()
                fn_code = decomp_func.getC()
        except Exception as e:
            logger.info(
                f"There was an error in decompilation for {func.getName()}: {e}"
            )

        calling_convention = (
            str(func.getCallingConventionName())
            if func.getCallingConventionName()
            else None
        )
        lang_id = self.ghidraProgram.getLanguageID().toString()
        comp_id = self.ghidraProgram.getCompilerSpec().getCompilerSpecID().toString()

        return {
            "function-name": func.getName(),
            "entrypoint-address": entry_point.getOffset(),
            "comment": func.getComment(),
            "labels": [s.getName() for s in self.symbol_table.getSymbols(entry_point)],
            "external-library": ext_lib,
            "is-thunk": func.isThunk(),
            "function-scope": scope,
            "decompiler-id": f"{self.decompiler.getMajorVersion()}.{self.decompiler.getMinorVersion()}:{comp_id}",
            "language-id": lang_id,
            "instruction-count": instruction_count,
            "fid-fh-hash": fh_hex,
            "fid-fx-hash": fx_hex,
            "fid-code-unit-size": fid_code_unit_size,
            "bsim-vector": vector_csv,
            "decompiled-function": fn_code,
            "function-signature": fn_sig,
            "return-type": func.getReturnType().getName(),
            "calling-convention": calling_convention,
        }

    def _create_object_from_function(self, func):

        # 1. Extract data using the first function
        info = self.get_function_infos(func=func)

        # 2. Initialize MISP Object
        ghidra_function = MISPObject(
            name="ghidra-function",
            strict=True,
            misp_objects_template_custom=self.ghidra_function_template,
        )

        # 3. Map values to attributes
        ghidra_function.add_attribute("function-name", value=info["function-name"])
        ghidra_function.add_attribute(
            "entrypoint-address", value=info["entrypoint-address"]
        )

        if info["comment"]:
            ghidra_function.add_note(note=info["comment"])

        for label in info["labels"]:
            ghidra_function.add_attribute("label", value=label)

        if info["external-library"]:
            ghidra_function.add_attribute(
                "external-library", value=info["external-library"]
            )

        if info["is-thunk"]:
            ghidra_function.add_attribute("is-thunk", value=True)

        ghidra_function.add_attribute("function-scope", value=info["function-scope"])
        ghidra_function.add_attribute("decompiler-id", value=info["decompiler-id"])

        ghidra_function.add_attribute("language-id", value=info["language-id"])

        ghidra_function.add_attribute(
            "instruction-count", value=info["instruction-count"]
        )

        # Attributes of the version 2 template, only when the loaded template has them
        if self._template_has("binary-sha256") and self.binary_sha256():
            ghidra_function.add_attribute("binary-sha256", value=self.binary_sha256())
        if self._template_has("ghidra-version") and self.ghidra_version():
            ghidra_function.add_attribute("ghidra-version", value=self.ghidra_version())
        if (
            self._template_has("fid-code-unit-size")
            and info["fid-fh-hash"]
            and info.get("fid-code-unit-size") is not None
        ):
            ghidra_function.add_attribute(
                "fid-code-unit-size", value=info["fid-code-unit-size"]
            )
        if self._template_has("is-library"):
            library = self.library_matches().get(func.getEntryPoint().getOffset())
            if library:
                ghidra_function.add_attribute("is-library", value=True)
                for key in ("family", "version", "variant"):
                    if self._template_has(f"library-{key}"):
                        for value in library[key]:
                            ghidra_function.add_attribute(f"library-{key}", value=value)

        if info["fid-fh-hash"]:
            ghidra_function.add_attribute("fid-fh-hash", value=info["fid-fh-hash"])
            ghidra_function.add_attribute("fid-fx-hash", value=info["fid-fx-hash"])

        if info["bsim-vector"]:
            ghidra_function.add_attribute("bsim-vector", value=info["bsim-vector"])

        if getattr(self, "include_decompiled", True) and info["decompiled-function"]:
            ghidra_function.add_attribute(
                "decompiled-function", value=info["decompiled-function"]
            )

        if info["function-signature"]:
            ghidra_function.add_attribute(
                "function-signature", value=info["function-signature"]
            )

        if info["calling-convention"]:
            ghidra_function.add_attribute(
                "calling-convention", value=info["calling-convention"]
            )

        ghidra_function.add_attribute("return-type", value=info["return-type"])

        logger.info(
            f"Created MISP object for {info['function-name']} at {hex(info['entrypoint-address'])}"
        )

        return ghidra_function

    def add_object_from_function(self, func, event):

        obj = self._create_object_from_function(func)
        event.add_object(obj)

        if not self.offline and self.misp:
            self.misp.add_object(event, obj)

        logger.info(f"created:ghidra-function:uuid:{obj.uuid}")

    def create_call_tree_relations(
        self, event: MISPEvent, functions_objects_dict=None, limit=OBJECT_CREATION_LIMIT
    ):
        """
        Optimized version: Adds references locally to objects and pushes once.
        """
        self.monitor.setMessage(f"Fetching existing objects")

        if functions_objects_dict is None:

            if self.offline:
                functions_objects_dict = {}
                logger.info("Rebuilding mapping from local event...")
                for obj in event.objects:
                    if obj.name == "ghidra-function":
                        if self.monitor.isCancelled():
                            exit()
                        entry_attr = obj.get_attributes_by_relation(
                            "entrypoint-address"
                        )

                        if entry_attr:
                            addr = self.interpreter.toAddr(int(entry_attr[0].value))
                            ghidra_func = self.interpreter.getFunctionAt(addr)
                            if ghidra_func is None:
                                # Object from another program or analysis
                                logger.warning(
                                    f"No function at {addr} in this program, skipping object {obj.uuid}"
                                )
                                continue
                            functions_objects_dict[ghidra_func] = obj
            else:
                # If we don't have the dict, we do need to fetch the event to map it
                event = self.get_event(event.uuid)
                functions_objects_dict = {}
                logger.info("Rebuilding mapping from fetched event...")
                for obj in event.get_objects_by_name("ghidra-function"):

                    if self.monitor.isCancelled():
                        exit()
                    entry_attr = obj.get_attributes_by_relation("entrypoint-address")

                    if entry_attr:
                        addr = self.interpreter.toAddr(int(entry_attr[0].value))
                        ghidra_func = self.interpreter.getFunctionAt(addr)
                        if ghidra_func is None:
                            # Object from another program or analysis
                            logger.warning(
                                f"No function at {addr} in this program, skipping object {obj.uuid}"
                            )
                            continue
                        functions_objects_dict[ghidra_func] = obj

        self.monitor.initialize(len(functions_objects_dict), f"Building call tree...")

        logger.info(f"Building call tree for {len(functions_objects_dict)}")
        self.monitor.setProgress(0)

        i = 0
        ref_count = 0
        for func, func_obj in functions_objects_dict.items():

            if i >= limit:
                break

            if self.monitor.isCancelled():
                exit()

            self.monitor.setProgress(i)

            called_funcs = func.getCalledFunctions(self.monitor)
            if not called_funcs:
                i += 1
                continue

            for called_func in called_funcs:
                # Only create a relation if both functions exist in our MISP event
                if called_func in functions_objects_dict:
                    try:
                        target_obj = functions_objects_dict[called_func]

                        # Already there when the function was exported before
                        if any(
                            ref.referenced_uuid == target_obj.uuid
                            and ref.relationship_type == "calls"
                            for ref in func_obj.references
                        ):
                            continue

                        # Create the reference locally on the object
                        # PyMISP objects have an 'add_reference' method
                        func_obj.add_reference(
                            referenced_uuid=target_obj.uuid,
                            relationship_type="calls",
                            comment="Function call relation",
                        )
                        ref_count += 1
                    except Exception as e:
                        logger.error(
                            f"Local ref failed: {func.getName()} -> {called_func.getName()}: {e}"
                        )
            i += 1

        # Final Step: Push the updated event structure with all new references
        if ref_count > 0:
            self.monitor.setIndeterminate(True)
            if not self.offline and self.misp:
                self.monitor.setMessage(
                    f"Pushing {ref_count} call-tree relations to MISP..."
                )
                logger.info(f"Pushing {ref_count} call-tree relations to MISP...")
                check_misp_response(
                    self.misp.update_event(event),
                    f"Pushing {ref_count} call-tree relations to MISP",
                )
            else:
                logger.info(f"Prepared {ref_count} call-tree relations offline.")

        return

    def _index_function_objects(self, event):
        """ghidra-function objects already in the event, by entrypoint address."""
        index = {}
        for obj in getattr(event, "objects", None) or []:
            if obj.name != "ghidra-function":
                continue
            entry = obj.get_attributes_by_relation("entrypoint-address")
            if not entry:
                continue
            try:
                index.setdefault(int(entry[0].value), []).append(obj)
            except (TypeError, ValueError):
                continue
        return index

    def _find_existing_object(self, func, index):
        """
        Object of the event that already describes this function, else None.
        An event can hold functions of several programs, so the address alone
        is not enough: the FID hash must match too, or the name when one side
        has no hash (functions too small to be hashed).
        """
        candidates = index.get(func.getEntryPoint().getOffset())
        if not candidates:
            return None

        full_hash = None
        hash_function = self.FIDservice.hashFunction(func)
        if hash_function:
            full_hash = fid_hash_hex(hash_function.getFullHash())

        for obj in candidates:
            obj_hash = obj.get_attributes_by_relation("fid-fh-hash")
            if full_hash and obj_hash:
                # Objects written with the version 1 template have no leading zeros
                if fid_hash_key(obj_hash[0].value) == fid_hash_key(full_hash):
                    return obj
                continue
            name = obj.get_attributes_by_relation("function-name")
            if name and name[0].value == func.getName():
                return obj
        return None

    def add_object_from_functions(
        self, functions, event, call_tree=True, limit=OBJECT_CREATION_LIMIT
    ):
        functions_objects_dict = {}
        failed_object_creations = []

        count = 0
        fail_count = 0

        # Functions already exported to this event are not added a second time
        existing_index = self._index_function_objects(event)
        self.skipped_existing = 0

        if functions is not None:
            self.monitor.setMessage(
                f"Adding ghidra-functions objects to event {event.uuid}"
            )
            self.monitor.initialize(len(functions))
            self.monitor.setProgress(0)
        for func in functions:
            if count >= limit:
                break

            if self.monitor.isCancelled():
                exit()
            if count % 50 == 0:
                logger.info(f"Prepared {count} functions locally...")
                self.monitor.setProgress(count)

            try:
                existing = self._find_existing_object(func, existing_index)
                if existing is not None:
                    # Keep it in the mapping so the call tree still links to it
                    functions_objects_dict[func] = existing
                    self.skipped_existing += 1
                    logger.info(
                        f"{func.getName()} is already in the event, skipping (object {existing.uuid})"
                    )
                    continue

                # Step 1: Create the objects locally
                obj = self._create_object_from_function(func)

                event.add_object(obj)

                functions_objects_dict[func] = obj
                existing_index.setdefault(
                    func.getEntryPoint().getOffset(), []
                ).append(obj)
                count += 1

            except Exception as e:
                logger.error(f"Failed to prepare object for {func.getName()}: {e}")
                failed_object_creations.append(func.getName())
                fail_count += 1

        self.monitor.setIndeterminate(True)

        # Step 2: Push to MISP (nothing to push when every function was already there)
        if not self.offline and self.misp and count:
            # Let failures propagate: the caller must not report a success
            self.monitor.setMessage(f"Pushing {count} objects to MISP...")
            logger.info(f"Pushing {count} objects to MISP...")
            check_misp_response(
                self.misp.update_event(event), f"Pushing {count} objects to MISP"
            )

        # Call Tree Relations
        if call_tree:
            logger.info("Processing call tree relations...")
            self.create_call_tree_relations(
                event, limit=limit, functions_objects_dict=functions_objects_dict
            )

        return count, fail_count, failed_object_creations

    def dispose(self):
        logger.info("Disposing of program and decompiler")
        self.decompiler.closeProgram()
        self.decompiler.dispose()

    def get_function_at_address(self, address):

        func = self.ghidraProgram.getFunctionManager().getFunctionAt(address)

        if func is None:
            raise ValueError(f"No function found at address {address}")

        return func

    def get_event(self, event_uuid):
        """Fetch an event from MISP, raising if it is missing or not accessible."""
        event = check_misp_response(
            self.misp.get_event(event_uuid, pythonify=True),
            f"Retrieving event {event_uuid}",
        )
        if not isinstance(event, MISPEvent):
            raise ValueError(f"No event found with uuid {event_uuid}")
        return event

    def get_misp_url(self, uuid):

        if self.offline or self.misp_config is None:
            return f"offline-event:{uuid}"

        return f"{self.misp_config['url']}/events/view/{uuid}"

    def get_fid_hashes(self, func):
        """FID (full, specific) hashes of a function as hex strings, or (None, None)."""
        hash_function = self.FIDservice.hashFunction(func)
        if not hash_function:
            return None, None
        return (
            fid_hash_hex(hash_function.getFullHash()),
            fid_hash_hex(hash_function.getSpecificHash()),
        )

    def find_functions_in_misp(self, hashes, exclude_event_uuids=(), chunk_size=200):
        """
        Look FID hashes up in MISP, a chunk of values per request.

        Returns {hash: [match]} where a match describes a ghidra-function object
        holding that hash: relation (fid-fh-hash / fid-fx-hash), name, object_id,
        event_id, event_uuid and event_info.
        """
        hashes = sorted({h for h in hashes if h})
        exclude = set(exclude_event_uuids)
        found = []

        # Events exported with the version 1 template hold the hashes without their
        # leading zeros, later ones with 16 digits: ask MISP for both forms.
        values = sorted({form for h in hashes for form in fid_hash_forms(h)})

        for start in range(0, len(values), chunk_size):
            if self.monitor.isCancelled():
                exit()
            result = check_misp_response(
                self.misp.search(
                    controller="attributes",
                    value=values[start : start + chunk_size],
                    type_attribute="hex",
                ),
                "Searching function hashes in MISP",
            )
            for attr in result.get("Attribute", []):
                event = attr.get("Event") or {}
                if attr.get("object_relation") not in ("fid-fh-hash", "fid-fx-hash"):
                    continue
                if not attr.get("object_id") or event.get("uuid") in exclude:
                    continue
                found.append(
                    {
                        "hash": str(attr["value"]).lower(),
                        "relation": attr["object_relation"],
                        "object_id": str(attr["object_id"]),
                        "event_id": str(attr["event_id"]),
                        "event_uuid": event.get("uuid"),
                        "event_info": event.get("info", ""),
                        "name": None,
                    }
                )

        # The name of a matched function is another attribute of the same object
        names = {}
        event_ids = sorted({m["event_id"] for m in found})
        for start in range(0, len(event_ids), chunk_size):
            if self.monitor.isCancelled():
                exit()
            result = check_misp_response(
                self.misp.search(
                    controller="attributes",
                    eventid=event_ids[start : start + chunk_size],
                    object_relation="function-name",
                ),
                "Fetching matched function names from MISP",
            )
            for attr in result.get("Attribute", []):
                if attr.get("object_relation") == "function-name":
                    names[str(attr.get("object_id"))] = attr["value"]

        by_key = {}
        for match in found:
            match["name"] = names.get(match["object_id"])
            by_key.setdefault(fid_hash_key(match["hash"]), []).append(match)

        # Answer under the hashes the caller asked for, whatever form MISP holds
        matches = {}
        for h in hashes:
            if fid_hash_key(h) in by_key:
                matches[str(h).lower()] = by_key[fid_hash_key(h)]
        return matches
