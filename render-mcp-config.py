"""Render this machine's MCP configuration from the workspace layout.

Writes (all gitignored):
- local/tools/diffzilla/host/mcp-host.json  the diffzilla MCP host config (backend, port, token file, allowed roots);
- local/tools/diffzilla/host/token.private  a loopback auth token, created once and then kept;
- .mcp.json                                 from .mcp.json.template.

The host config lives in the workspace, not in %APPDATA%: every value in it is specific to this workspace, and the
Claude desktop app (MSIX) redirects AppData writes into its package folder, where other programs do not see them.
Values come from local/workspace.local.json:
  {"diffzilla": {"port": 8766, "extra_roots": {"image": ["D:/path/to/binaries"]}},
   "mcp": {"IDA_MCP_PYTHON": "...", "IDA_MCP_SERVER": ".../ida_pro_mcp/server.py", "IDA_MCP_RPC": "http://127.0.0.1:13337"}}
An .mcp.json server marked "optional" is kept only when every placeholder it uses is configured.
"""
import json
import pathlib
import re
import secrets

import ws_paths
from ws_paths import ROOT, LOCAL

PLACEHOLDER = re.compile(r'\$\{([A-Z_]+)\}')
DEFAULT_PORT = 8766


def host_dir():
    return ws_paths.tool_root('diffzilla') / 'host'


def render_host(settings):
    directory = host_dir(); directory.mkdir(parents=True, exist_ok=True)
    token = directory / 'token.private'
    if not token.exists():
        token.write_text(secrets.token_urlsafe(48) + '\n', encoding='utf-8')
    roots = {
        'project': list(ws_paths.projects().values()),  # every game's project plus workspace.toml [projects]
        'image': [ROOT, LOCAL / 'originals'],
        'output': [LOCAL],
        'object': [LOCAL],
        'import': [LOCAL / 'inputs', LOCAL / 'archive'],
    }
    for kind, extra in settings.get('extra_roots', {}).items():
        roots[kind] = roots.get(kind, []) + [pathlib.Path(x) for x in extra]
    for kind, paths in roots.items():
        for path in paths:
            if path.is_relative_to(LOCAL):
                path.mkdir(parents=True, exist_ok=True)  # the host only accepts existing roots
    config = {
        'backend': str(ws_paths.tool_root('diffzilla') / 'bin' / 'diffzilla-service.exe'),
        'token_file': str(token),
        'port': settings.get('port', DEFAULT_PORT),
        'working_directory': str(ROOT),
        'roots': {kind: [str(p) for p in paths if p.exists()] for kind, paths in roots.items()},
    }
    path = directory / 'mcp-host.json'
    path.write_text(json.dumps(config, indent=2) + '\n', encoding='utf-8', newline='\n')
    return path


def render_mcp(values):
    template = json.loads((ROOT / '.mcp.json.template').read_text(encoding='utf-8'))
    servers, skipped = {}, []
    for name, server in template['mcpServers'].items():
        text = json.dumps({k: v for k, v in server.items() if k != 'optional'})
        missing = sorted(set(PLACEHOLDER.findall(text)) - set(values))
        if missing:
            if 'optional' not in server:
                raise SystemExit(name + ' needs ' + ', '.join(missing) + ' in local/workspace.local.json')
            skipped.append(name)
            continue
        servers[name] = json.loads(PLACEHOLDER.sub(lambda m: values[m[1]].replace('\\', '/'), text))
    (ROOT / '.mcp.json').write_text(json.dumps({'mcpServers': servers}, indent=2) + '\n', encoding='utf-8', newline='\n')
    return sorted(servers), skipped


def main():
    settings = ws_paths.local_config()
    host = render_host(settings.get('diffzilla', {}))
    values = {'WORKSPACE': ROOT.as_posix(), 'DIFFZILLA_HOST_CONFIG': host.as_posix(), **settings.get('mcp', {})}
    servers, skipped = render_mcp(values)
    print(json.dumps({'host_config': str(host), 'servers': servers, 'skipped_optional': skipped}))


if __name__ == '__main__':
    main()
