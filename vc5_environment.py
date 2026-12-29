"""Pinned VC5 tools, DLL checks and a clean build environment shared by every worker."""
import ctypes, hashlib, json, os, pathlib, struct, subprocess
ROOT = pathlib.Path(__file__).resolve().parents[1]
from ws_paths import TOOLKIT
TOOLCHAINS = ROOT / "local/toolchains"  # installed by `ws toolchain install` (toolkit/toolchains/*.toml)
SDK = TOOLCHAINS / "vc5"
MANIFEST = TOOLKIT / "vc5/toolchain.json"
VC = SDK / "DEVSTUDIO/VC"
SHARED = SDK / "DEVSTUDIO/SHAREDIDE/BIN"
TOOLS = {
    "cl": "DEVSTUDIO/VC/BIN/CL.EXE",
    "c2": "DEVSTUDIO/VC/BIN/C2.EXE",
    "link": "DEVSTUDIO/VC/BIN/LINK.EXE",
    "lib": "DEVSTUDIO/VC/BIN/LIB.EXE",
    "dumpbin": "DEVSTUDIO/VC/BIN/DUMPBIN.EXE",
    "editbin": "DEVSTUDIO/VC/BIN/EDITBIN.EXE",
    "nmake": "DEVSTUDIO/VC/BIN/NMAKE.EXE",
    "cvtres": "DEVSTUDIO/VC/BIN/CVTRES.EXE",
    "bscmake": "DEVSTUDIO/VC/BIN/BSCMAKE.EXE",
    "rc": "DEVSTUDIO/SHAREDIDE/BIN/RC.EXE",
}
CLEAN = {"CL", "_CL_", "LINK", "_LINK_", "ML", "_ML_", "INCLUDE", "LIB", "LIBPATH",
         "VCINSTALLDIR", "VSINSTALLDIR", "WINDOWSSDKDIR", "WINDOWSSDKVERSION"}
DYNAMIC_RUNTIMES = ("MSVCP50.DLL", "MSPDB50.DLL", "MSDIS100.DLL")
OPTIONAL_TOOLS = {"link5sp3": {"executable": "link.exe", "dependencies": {"mspdb50.dll", "cvpack.exe", "msdis100.dll"}},
                  "ml": {"executable": "ml.exe", "dependencies": {"vcruntime140.dll"}},
                  "tasm": {"executable": "tasm32.exe", "dependencies": set()}}

class ToolchainError(RuntimeError):
    pass

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def sdk_path(relative):
    path = (SDK / pathlib.PureWindowsPath(relative)).resolve()
    if not path.is_relative_to(SDK.resolve()):
        raise ToolchainError("Toolchain path escapes the private SDK: " + relative)
    return path

def pin_path(value):
    """Optional-tool pins are relative to local/toolchains, or absolute for an external installation (ml)."""
    path = pathlib.Path(os.path.expandvars(value))
    return path if path.is_absolute() else TOOLCHAINS / path

def tool_path(tool):
    name = tool.lower().removesuffix(".exe")
    if name in ("cl6", "link6"):
        from vc6_environment import compiler
        return compiler(name)
    if name in OPTIONAL_TOOLS:
        config = optional_tool(name)
        return pin_path(config["path"]).resolve()
    if name not in TOOLS:
        raise ToolchainError("Unknown checked tool: " + tool)
    return sdk_path(TOOLS[name])

def optional_tool(name, manifest=None):
    if name not in OPTIONAL_TOOLS:
        raise ToolchainError("Unknown optional tool: " + name)
    if manifest is None:
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    config = manifest.get("optional_tools", {}).get(name)
    if not isinstance(config, dict) or not config.get("path") or not config.get("sha256"):
        raise ToolchainError("Optional x86 assembler is not configured in toolkit/vc5/toolchain.json")
    if set(config) - {"path", "sha256", "file_version", "purpose", "dependencies"}:
        raise ToolchainError("Unsupported optional assembler configuration fields")
    executable = pin_path(config["path"])
    if executable.name.casefold() != OPTIONAL_TOOLS[name]["executable"]:
        raise ToolchainError("Optional assembler requires its reviewed executable path")
    dependencies = config.get("dependencies")
    if not isinstance(dependencies, list) or len(dependencies) != len(OPTIONAL_TOOLS[name]["dependencies"]):
        raise ToolchainError("Optional assembler requires its exact pinned app-local dependencies")
    names = set()
    for item in [config, *dependencies]:
        allowed = ({"path", "sha256", "file_version", "purpose", "dependencies"} if item is config
                   else {"path", "sha256", "file_version", "purpose"})
        if not isinstance(item, dict) or set(item) - allowed:
            raise ToolchainError("Invalid optional assembler pin record")
        path = pin_path(item.get("path", ""))
        digest = item.get("sha256", "")
        if not item.get("path") or path.resolve().parent != executable.resolve().parent:
            raise ToolchainError("Optional assembler pins must stay in the reviewed executable directory")
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ToolchainError("Invalid optional assembler SHA-256 pin")
        if item is not config:
            names.add(path.name.casefold())
    if names != OPTIONAL_TOOLS[name]["dependencies"]:
        raise ToolchainError("Optional assembler dependency filenames differ from the reviewed set")
    return config


def windows_api_system_dirs(kernel):
    """Use the Windows directory API, never ambient path variables."""
    kernel.GetSystemWindowsDirectoryW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
    kernel.GetSystemWindowsDirectoryW.restype = ctypes.c_uint32
    buffer = ctypes.create_unicode_buffer(32768)
    count = kernel.GetSystemWindowsDirectoryW(buffer, len(buffer))
    if not count or count >= len(buffer):
        raise ToolchainError("Windows directory query failed")
    windows = pathlib.Path(buffer.value).resolve()
    return [(windows / directory).resolve() for directory in ("SysWOW64", "System32")]


def api_set_loader_host(kernel, name, permitted_fallbacks):
    """Obtain a Windows-system runtime handle; DLL initialization can occur."""
    if not permitted_fallbacks or name not in permitted_fallbacks:
        raise ToolchainError("API-set loader fallback is not authorized for this pinned import: " + name)
    quiet_loader_errors()
    kernel.LoadLibraryExW.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_uint32]
    kernel.LoadLibraryExW.restype = ctypes.c_void_p
    kernel.GetModuleFileNameW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32]
    kernel.GetModuleFileNameW.restype = ctypes.c_uint32
    kernel.FreeLibrary.argtypes = [ctypes.c_void_p]
    kernel.FreeLibrary.restype = ctypes.c_int
    module = kernel.LoadLibraryExW(name, None, 0x00000800)  # LOAD_LIBRARY_SEARCH_SYSTEM32 only.
    if not module:
        raise ToolchainError("Windows-system API-set load query failed: " + name +
                             " (error " + str(ctypes.get_last_error()) + ")")
    try:
        buffer = ctypes.create_unicode_buffer(32768)
        count = kernel.GetModuleFileNameW(module, buffer, len(buffer))
        if not count or count >= len(buffer):
            raise ToolchainError("API-set host path is unavailable or truncated: " + name)
        actual = pathlib.Path(buffer.value).resolve()
        if actual.parent not in windows_api_system_dirs(kernel) or actual.name.casefold() != "ucrtbase.dll":
            raise ToolchainError("API-set query returned an unexpected non-system/runtime host: " + str(actual))
        data = actual.read_bytes()
        if len(data) < 0x40 or data[:2] != b"MZ":
            raise ToolchainError("Windows API-set query host is not a PE image")
        pe = struct.unpack_from("<I", data, 0x3c)[0]
        if pe + 26 > len(data) or data[pe:pe+4] != b"PE\0\0":
            raise ToolchainError("Windows API-set query host is not a PE image")
        machine = struct.unpack_from("<H", data, pe+4)[0]
        expected_machine = 0x8664 if ctypes.sizeof(ctypes.c_void_p) == 8 else 0x14c
        expected_magic = 0x20b if expected_machine == 0x8664 else 0x10b
        if machine != expected_machine or struct.unpack_from("<H", data, pe+24)[0] != expected_magic:
            raise ToolchainError("Windows API-set query host architecture differs from the Python process")
        return {"host": actual.name, "method": "system-loader-fallback",
                "python_host": {"path": str(actual), "machine": hex(machine), "sha256": sha(actual)},
                "scope": "Current Python-host loader query; real x86 sibling independently checked"}
    finally:
        if not kernel.FreeLibrary(module):
            raise ToolchainError("Windows-system API-set query handle release failed: " + name)


def api_set_host(name, *, permitted_fallbacks=None):
    """Query the running Windows schema, without loading an imported tool DLL."""
    if os.name != "nt":
        raise ToolchainError("Windows API-set resolution is unavailable: " + name)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetModuleHandleW.argtypes = [ctypes.c_wchar_p]
    kernel.GetModuleHandleW.restype = ctypes.c_void_p
    kernel.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    kernel.GetProcAddress.restype = ctypes.c_void_p
    module = kernel.GetModuleHandleW("kernelbase.dll")
    presence = kernel.GetProcAddress(module, b"IsApiSetImplemented") if module else None
    query = kernel.GetProcAddress(module, b"GetApiSetModuleBaseName") if module else None
    if not presence or not query:
        raise ToolchainError("Documented Windows API-set query is unavailable: " + name)
    available = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_char_p)(presence)
    contract = name.removesuffix(".dll").encode("ascii")
    if not available(contract):
        raise ToolchainError("Windows API-set contract is unavailable: " + name)
    get_name = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.c_char_p, ctypes.c_uint32,
                                 ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32))(query)
    buffer = ctypes.create_unicode_buffer(260)
    required = ctypes.c_uint32()
    status = get_name(contract, len(buffer), buffer, ctypes.byref(required))
    host = buffer.value
    if status & 0xFFFFFFFF == 0x80004001:  # Observed E_NOTIMPL only.
        return api_set_loader_host(kernel, name, permitted_fallbacks)
    if (status < 0 or not host or required.value < 1 or required.value > len(buffer)
            or required.value != len(host) + 1 or pathlib.PureWindowsPath(host).name != host):
        raise ToolchainError("Windows API-set host resolution failed: " + name +
                             " (HRESULT " + hex(status & 0xFFFFFFFF) + ")")
    return {"host": host, "method": "documented-schema-query", "python_host": None}


def pe_imports(path):
    """Read x86 PE imports without loading a DLL or invoking an inspection tool."""
    data = path.read_bytes()
    if data[:2] != b"MZ":
        raise ToolchainError("Not a PE tool/runtime: " + str(path))
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    machine, count = struct.unpack_from("<HH", data, pe + 4)
    optional_size = struct.unpack_from("<H", data, pe + 20)[0]
    optional = pe + 24
    if data[pe:pe+4] != b"PE\0\0" or machine != 0x14C or struct.unpack_from("<H", data, optional)[0] != 0x10B:
        raise ToolchainError("Expected an x86 PE32 tool/runtime: " + str(path))
    sections = [struct.unpack_from("<8sIIIIIIHHI", data, optional + optional_size + 40*i) for i in range(count)]
    def offset(rva):
        for sec in sections:
            if sec[2] <= rva < sec[2] + sec[3]:
                return sec[4] + rva - sec[2]
        raise ToolchainError("Unbacked PE import directory: " + str(path))
    import_rva, size = struct.unpack_from("<II", data, optional + 104)
    if not import_rva:
        return []
    imports = []
    for i in range(4096):
        desc = struct.unpack_from("<IIIII", data, offset(import_rva + 20*i))
        if not any(desc):
            return imports
        start = offset(desc[3]); end = data.find(b"\0", start, start+256)
        if end < 0:
            raise ToolchainError("Invalid PE import name: " + str(path))
        name = data[start:end].decode("ascii")
        if pathlib.PureWindowsPath(name).name != name:
            raise ToolchainError("Unexpected import path: " + name)
        imports.append(name)
    raise ToolchainError("Unterminated PE import directory: " + str(path))

def pe_import_symbols(path):
    """Read named/ordinal imports and exports without loading a DLL."""
    data = path.read_bytes()
    header = struct.unpack_from('<I', data, 60)[0]
    optional = header + 24
    count = struct.unpack_from('<H', data, header + 6)[0]
    size = struct.unpack_from('<H', data, header + 20)[0]
    sections = [struct.unpack_from('<8sIIII', data, optional + size + 40*i) for i in range(count)]
    def offset(rva):
        for _, _, va, raw_size, raw in sections:
            if va <= rva < va + raw_size:
                return raw + rva - va
        raise ToolchainError('Unbacked PE symbol directory: ' + str(path))
    def string(rva):
        start = offset(rva)
        return data[start:data.index(0, start)].decode('ascii')
    imports = {}
    rva = struct.unpack_from('<I', data, optional + 104)[0]
    if rva:
        i = 0
        while True:
            descriptor = struct.unpack_from('<IIIII', data, offset(rva) + 20*i)
            i += 1
            if not any(descriptor):
                break
            names = set()
            thunk = offset(descriptor[0] or descriptor[4])
            j = 0
            while True:
                name = struct.unpack_from('<I', data, thunk + 4*j)[0]
                j += 1
                if not name:
                    break
                names.add(name & 0xffff if name & 0x80000000 else string(name + 2))
            imports[string(descriptor[3]).lower()] = names
    exports = set()
    rva = struct.unpack_from('<I', data, optional + 96)[0]
    if rva:
        directory = struct.unpack_from('<IIHHIIIIIII', data, offset(rva))
        for i in range(directory[6]):
            if struct.unpack_from('<I', data, offset(directory[8]) + 4*i)[0]:
                exports.add(directory[5] + i)
        for i in range(directory[7]):
            exports.add(string(struct.unpack_from('<I', data, offset(directory[9]) + 4*i)[0]))
    return imports, exports

def system_dirs(ambient):
    windows = pathlib.Path(ambient.get("SystemRoot", ambient.get("WINDIR", r"C:\Windows")))
    return [p for p in (windows/"SysWOW64", windows/"System32", windows) if p.is_dir()]

def preflight(ambient=None, *, tool=None):
    if tool and tool.lower().removesuffix(".exe") in ("cl6", "link6"):
        from vc6_environment import dune_preflight as vc6_preflight
        return vc6_preflight(ambient)
    ambient = os.environ if ambient is None else ambient
    manifest_path = MANIFEST
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    components = list(manifest["components"])
    for key in ("app_local_linker_runtime", "app_local_pdb_runtime", "app_local_disassembler_runtime"):
        if key not in manifest:
            raise ToolchainError("Missing recorded VC5 runtime: " + key)
        components.append(manifest[key])
    pins = {}
    for item in components:
        path = sdk_path(item["path"])
        if not path.is_file():
            raise ToolchainError("Missing private VC5 file: " + str(path))
        actual = sha(path)
        if actual != item["sha256"]:
            raise ToolchainError("VC5 file hash differs from its reviewed manifest: " + str(path))
        pins[str(path).casefold()] = {"path": str(path), "sha256": actual}
    for name in DYNAMIC_RUNTIMES:
        path = (VC / "BIN" / name).resolve()
        if str(path).casefold() not in pins:
            raise ToolchainError("Missing pinned app-local helper: " + str(path))
    for relative in TOOLS.values():
        if str(sdk_path(relative)).casefold() not in pins:
            raise ToolchainError("Tool is not pinned in the manifest: " + relative)
    selected = tool.lower().removesuffix(".exe") if tool else None
    optional = optional_tool(selected, manifest) if selected in OPTIONAL_TOOLS else None
    if selected and selected not in TOOLS and selected not in OPTIONAL_TOOLS:
        raise ToolchainError("Unknown checked tool: " + str(tool))
    private = [VC/"BIN", SHARED]
    if optional:
        for item in [optional, *optional["dependencies"]]:
            path = pin_path(item["path"]).resolve()
            if not path.is_file():
                raise ToolchainError("Missing pinned optional assembler file: " + str(path))
            actual = sha(path)
            if actual != item["sha256"]:
                raise ToolchainError("Optional assembler file hash differs from reviewed manifest: " + str(path))
            key = str(path).casefold()
            if key in pins:
                raise ToolchainError("Duplicate optional assembler pin: " + str(path))
            pins[key] = {"path": str(path), "sha256": actual}
            if path.parent not in private:
                private.append(path.parent)
    permitted_fallbacks = set()
    if optional:
        for item in [optional, *optional["dependencies"]]:
            permitted_fallbacks.update(name.lower() for name in pe_imports(pin_path(item["path"]))
                                       if name.lower().startswith(("api-", "ext-")))
        reviewed_contracts = {"api-ms-win-crt-" + family + "-l1-1-0.dll"
                              for family in ("heap", "convert", "time", "string", "stdio", "runtime",
                                             "environment", "filesystem", "process", "conio", "math", "locale")} if selected == "ml" else set()
        if permitted_fallbacks != reviewed_contracts:
            raise ToolchainError("Pinned optional assembler API-set imports differ from its reviewed contract set")
    system = system_dirs(ambient)
    queue = [pathlib.Path(x["path"]) for x in pins.values()]
    checked = set(); dependencies = []
    while queue:
        path = queue.pop()
        key = str(path.resolve()).casefold()
        if key in checked:
            continue
        checked.add(key)
        for name in pe_imports(path):
            api_set = name.lower().startswith(("api-", "ext-"))
            resolution = api_set_host(name.lower(), permitted_fallbacks=permitted_fallbacks) if api_set else None
            host = resolution["host"] if resolution else name
            if api_set:
                if host.casefold() != "ucrtbase.dll":
                    raise ToolchainError("Pinned MASM API-set resolved outside the reviewed UCRT host family: " + host)
                folders = windows_api_system_dirs(ctypes.WinDLL("kernel32", use_last_error=True))
            else:
                folders = [path.parent, *private, *system]
            found = next((folder/host for folder in folders if (folder/host).is_file()), None)
            if found is None:
                raise ToolchainError("Missing VC5 DLL " + name + " required by " + str(path))
            if selected == 'link5sp3':
                required = pe_import_symbols(path)[0][name.lower()]
                available = pe_import_symbols(found)[1]
                missing = required - available
                if missing:
                    raise ToolchainError('Missing imported entry points in ' + str(found) + ': ' + repr(sorted(missing, key=str)))
            is_private = (found.resolve().is_relative_to(SDK.resolve()) or
                          found.resolve().parent in [folder.resolve() for folder in private])
            if is_private:
                if str(found.resolve()).casefold() not in pins:
                    raise ToolchainError("Unpinned private VC5 DLL: " + str(found))
                queue.append(found)
            dependency = {"tool": path.name, "dll": name, "path": str(found), "private": is_private}
            if api_set:
                pe_imports(found)  # Resolve a real x86 host, not a 64-bit System32 substitute.
                dependency.update(api_set_host=host, host_sha256=sha(found),
                                  x86_host_path=str(found), x86_host_machine="0x14c",
                                  api_set_resolution=resolution)
            dependencies.append(dependency)
    fingerprint_inputs = {"manifest": sha(manifest_path), "launcher": sha(pathlib.Path(__file__)),
                          "files": sorted(pins.values(), key=lambda x: x["path"])}
    if optional:
        fingerprint_inputs["optional_tool"] = selected
        fingerprint_inputs["api_set_dependencies"] = [d for d in dependencies if "api_set_host" in d]
    fingerprint = hashlib.sha256(json.dumps(fingerprint_inputs, sort_keys=True).encode()).hexdigest()
    return {"status": "ready", "sdk": str(SDK), "fingerprint": fingerprint,
            "files": list(pins.values()), "dependencies": dependencies}

def quiet_loader_errors():
    if os.name == "nt":
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetErrorMode.restype = ctypes.c_uint
        kernel.SetErrorMode.argtypes = [ctypes.c_uint]
        # Process-local and inherited by child tools; never changes other apps.
        kernel.SetErrorMode(kernel.GetErrorMode() | 0x0001 | 0x0002 | 0x8000)

def environment(ambient=None, *, tool=None):
    if tool and tool.lower().removesuffix(".exe") in ("cl6", "link6"):
        from vc6_environment import dune_environment as vc6_environment
        return vc6_environment(ambient, linker=tool.lower().removesuffix(".exe") == "link6")
    quiet_loader_errors()
    source = dict(os.environ if ambient is None else ambient)
    preflight(source, tool=tool)
    env = {k: v for k, v in source.items() if k.upper() not in CLEAN}
    path = [str(VC/"BIN"), str(SHARED), *map(str, system_dirs(source))]
    # NMAKE can spawn the pinned VC6 compiler for VQA alongside VC5. Retain VC5 helper precedence.
    if tool and tool.lower().removesuffix('.exe') == 'nmake' and (TOOLKIT / 'vc6/toolchain.json').is_file():
        from vc6_environment import dune_preflight as vc6_preflight, configuration
        vc6_preflight(source)
        path.append(str(configuration()[1] / 'Common/MSDev98/Bin'))
    path += source.get("PATH", "").split(os.pathsep)
    seen = set(); unique = []
    for value in path:
        if value and value.casefold() not in seen:
            seen.add(value.casefold()); unique.append(value)
    env["PATH"] = os.pathsep.join(unique)
    env["INCLUDE"] = os.pathsep.join(map(str, (VC/"INCLUDE", VC/"ATL/INCLUDE")))
    env["LIB"] = str(VC/"LIB")
    env["VCINSTALLDIR"] = str(VC)
    env["VSINSTALLDIR"] = str(SDK/"DEVSTUDIO")
    return env

def default_temp(ambient):
    """Callers without their own TEMP get a short one under local/tmp: sandboxed sessions may not let tools installed by
    the session write to %TEMP%, and the VC5 front end fails (C1001) with long TEMP paths."""
    import ws_paths
    temp = ws_paths.worker_temp("vc5")
    temp.mkdir(parents=True, exist_ok=True)
    return dict(os.environ if ambient is None else ambient, TEMP=str(temp), TMP=str(temp))

def run_tool(tool, args, *, ambient=None, native_vc6=None, **kwargs):
    if "env" in kwargs or "shell" in kwargs:
        raise ToolchainError("Use the shared toolchain environment; shell/env overrides are not supported")
    if ambient is None:
        ambient = default_temp(ambient)
    if not native_vc6 and tool.lower().removesuffix('.exe') == 'nmake' and not any(str(a).lower() in ('/n', '-n') for a in args):
        for argument in args:
            if str(argument).upper().startswith('VC6ROOT='):
                from vc6_environment import configuration
                if pathlib.Path(str(argument).split('=', 1)[1]).resolve() != configuration()[1]:
                    raise ToolchainError('NMAKE VC6ROOT differs from the pinned VC6 installation')
            if str(argument).upper().startswith('VC5SP3ROOT='):
                if pathlib.Path(str(argument).split('=', 1)[1]).resolve() != tool_path('link5sp3').parent:
                    raise ToolchainError('NMAKE VC5SP3ROOT differs from the pinned SP3 linker directory')
                preflight(ambient, tool='link5sp3')
    kwargs.setdefault("creationflags", subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
    if native_vc6:
        import vc6_environment
        env = vc6_environment.environment(ambient, tool=tool, profile=native_vc6)
        executable = vc6_environment.configuration(native_vc6)[1] / vc6_environment.TOOLS[tool.lower().removesuffix('.exe')]
    else:
        env = environment(ambient, tool=tool)
        executable = tool_path(tool)
    result = subprocess.run([str(executable), *map(str, args)], env=env, **kwargs)
    loader_status = result.returncode & 0xFFFFFFFF
    if loader_status in (0xC0000135, 0xC000007B, 0xC0000142, 0xC0000139):
        raise ToolchainError(str(executable) + " loader failed with status " + hex(loader_status) + "; run ws toolchain check")
    return result
