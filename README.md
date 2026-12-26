# Decomp_Toolkit

The tools of the OpenTS matching decompilations. They install and run the original compilers, build each game, and score the result against the
original executable with [diffzilla](https://github.com/OpenTS-Developers/diffzilla). They also help to find out why a function does not match.

They work inside [Decomp_Workspace](https://github.com/OpenTS-Developers/Decomp_Workspace), where this repository is checked out as `toolkit/`. They do not run on
their own.

## Use

Everything goes through the `ws` command, from the workspace root:

```powershell
.\ws.cmd --help
```

`ws COMMAND --help` describes one command.

Run the old compilers, linkers and SDK tools only through `ws`. They depend on their exact versions, on their environment and on short paths, and a wrong
combination can still produce an object that looks valid. `ws` checks the tools against recorded hashes and sets up the environment itself.

No compiler or game executable is stored here. The manifests in [`toolchains/`](toolchains/) hold the hashes, and `ws setup` installs the files from
release packs into the workspace's `local/` folder.

## Guides

- [Why does this VC6 function not match?](vc6/diagnostics.md) covers calls, inlining, stack slots, registers and instruction order.
- [Measure a VC6 inlining prediction](vc6/measured.md)
- [Diagnose a Dune 2000 (VC5) function](docs/vc5-diagnosis.md)
- [Order of uninitialized variables](docs/variable-order.md): `ws suffixes`
- [Import ordering](docs/import-order.md): the period `qsort` components
- [VC5 intermediate language](vc5il/README.md)
- [diffzilla MCP host](mapper-mcp-README.md)

## Contributing

Fork the repository and open a pull request against `main`. Run the tests in `tests/`. A change to a build tool must leave every game's comparison as it was.

## License

MIT; see [LICENSE](LICENSE).
