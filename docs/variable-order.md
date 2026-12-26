# Order of uninitialized variables

Install `numpy` in the Python environment that runs `ws` before using `ws suffixes`.

VC6 puts an object's uninitialized variables in the order of a hash of their names. A variable whose original name we do not know
therefore lands in another place. `ws suffixes GAME` finds a suffix with a fitting hash for each of these names, from the last build and
comparison, and writes them to one list, `bss_suffixes.toml`. A game turns the list on with one line in its `build.vc6.toml`:

~~~toml
bss_suffixes = "bss_suffixes.toml"
~~~

The build then compiles every file with its own suffixes (`/DName=Name_zzAB`) and takes them out of the object again, so the source, the
linker map and the comparison keep the plain names. The PDB is the exception: it shows the suffixes. After adding, removing or renaming
variables, build, compare, run `ws suffixes GAME` again and build once more.

The suffixes cannot move:

- explicitly zeroed variables (`= 0`, `= NULL`, `= false`): they follow the others in declaration order, so correct the source;
- the `$S` guards of local statics: the compiler numbers them itself.

VC5 uses the same hash. Dune's `build.vc5.toml` names such a list too, but that list is edited by hand: `ws suffixes` does not cover Dune.

Real names and real source order come first. The list only holds what is still unknown.
