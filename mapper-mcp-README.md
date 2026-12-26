# diffzilla MCP server

Server name: diffzilla. The workspace `.mcp.json` runs `python -m diffzilla_mcp connect --config local/tools/diffzilla/host/mcp-host.json` with
`local/tools/diffzilla/venv` (component `diffzilla-mcp-venv`, pinned mcp==2.2.0), so edits in a diffzilla checkout cannot break it. MCP clients that
read the workspace `.mcp.json` share this registration. A project-scoped server needs approval once in the client before its tools appear. Keep
machine-specific paths and private configuration local; never commit credentials.

`diffzilla-mcp connect` starts or reuses one authenticated loopback HTTP host on the configured port, then bridges each client's stdio to it. Closing
a bridge does not stop the shared backend or other clients' jobs.

The host profile is `local/tools/diffzilla/host/mcp-host.json`, written by `toolkit/render-mcp-config.py`: the trusted backend path, the token file,
the port (8766 by default; `local/workspace.local.json`) and the allowed project, image, output, object and import roots. The adapter refuses unknown
keys, so re-render after installing a new diffzilla. The credential is loaded into process environments, never stored in the tracked workspace, client
config or command arguments. The backend does not inherit it. GUI settings live beside it in `gui.ini`.

## Checking the installation

The check requires Dune's live project digest to match `project_snapshot_digest` in `games/dune2000/config/reference.json`.
The distributed selector has a null digest, so this check cannot pass on a fresh checkout. Setup preserves the selector.
Use the check only with a matching recorded digest. Do not change a historical selection just to run it.

`toolkit/check-mapper-mcp.py` starts the server using the stdio command in the workspace `.mcp.json`. It checks two simultaneous clients,
exact tool-name agreement with `diffzilla_mcp.schemas.TOOLS`, the image and project digests, and a guarded draft apply/preview/check/discard.
For a separate HTTP check, run it again with `--http` while the host is running. Output goes to `local/scratch/mcp-install`.

`--export` also starts a module export job. Build Dune first so `local/build/dune2000/native/objects/code/moviecode/gametime.obj` exists.

```bash
local/tools/diffzilla/venv/Scripts/python.exe -B toolkit/check-mapper-mcp.py --export
```

The selector's `project_snapshot_digest` covers the whole project. Its `mapping_digest` covers the package and excludes comparison settings
in `diff.toml`. The check labels the live snapshot digest `mapping_digest` in its output.
Run comparisons through `ws compare` and `ws unit ... --compare`.

Normal client startup starts the host. Restart a client to load a newly registered server into its tool catalog.

## Backend and upgrades

The native backend must advertise every method the MCP layer requires (`service.capabilities` against `diffzilla_mcp.schemas.METHODS`). A stale
`diffzilla-service.exe` fails startup with "Native backend is missing required methods". diffzilla is installed as the components `diffzilla` and
`diffzilla-mcp-venv` (`ws toolchain install`); stop the host first. Do not overwrite a running backend or change authentication, roots or policy
merely to make startup succeed.

Job journals keep per-project outcomes under `<project root>/.local/diffzilla/service/jobs`. If an upgrade reports "jobs: invalid journal schema",
stop and keep the journals, the exact error, the job IDs and the install receipts. Where readable, inspect retained jobs with `job.list`/`job.status`;
reconcile uncertain mapping publications through `operation.status` before another write. Do not blindly retry a lost job start.

Do not delete or move journals so the backend can rebuild them: they record outcomes that distinguish a completed publication from interrupted work,
and cancellation does not roll back published artifacts. Check compatibility with a reader known to support the journals, or a reviewed migration. Do
not assume older binaries can read newer metadata or journals.

Follow [live diffzilla edits](https://github.com/OpenTS-Developers/Decomp_Rules/blob/main/skills/comparison/SKILL.md#live-diffzilla-edits) and the server's workflow resource. Workers use independent drafts,
generation guards and pinned private exports; coordinate overlapping structural edits and active-reference integration. Native transaction receipts
and Git commits are different records.

Protocol, roots and authentication: `docs/reference/mcp.md` in the diffzilla source distribution.

Rollback: reinstall the previous `diffzilla` and `diffzilla-mcp-venv` packs with `ws toolchain install ID --from PACK`; projects converted to a newer
revision need their pre-conversion commit as well.