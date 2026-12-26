"""Statement-order sweep for one or more modules: initperm.py (initializers, then --stores), apply_perms.py --verify, and
write only when the combined TU-net is positive; repeat until a pass finds nothing (cumulative, as later runs can become
positive once earlier ones are applied). Writes to the source tree (VC5IL_DUNE); review and commit the diff afterwards.
usage: permsweep.py MODULE [MODULE...] [--passes 3] [--min-gain 1]"""
import sys, re, subprocess, pathlib, argparse
HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE.parents[1] / 'local' / 'scratch' / 'vc5il'

def run(args):
    return subprocess.run([sys.executable, '-I', '-u', *map(str, args)], capture_output=True, text=True, errors='replace').stdout

ap = argparse.ArgumentParser(); ap.add_argument('modules', nargs='+'); ap.add_argument('--passes', type=int, default=3)
ap.add_argument('--min-gain', type=float, default=1.0); a = ap.parse_args()
for module in a.modules:
    total = 0.0
    for p in range(a.passes):
        gained = False
        for mode in ('init', 'stores'):
            extra = ['--stores', '--max-run', '4'] if mode == 'stores' else []
            res = run([HERE / 'initperm.py', module, '--min-gain', a.min_gain, *extra])
            hits = [l for l in res.splitlines() if ' order ' in l]
            if not hits: continue
            log = OUT / ('permsweep_%s_%s.log' % (module.replace('/', '_'), mode))
            log.write_text('=== %s %s\n%s\n' % (mode, module, '\n'.join(hits)), encoding='utf-8')
            ver = run([HERE / 'apply_perms.py', module, log, *(['--stores'] if mode == 'stores' else []), '--verify'])
            m = re.search(r'combined\s+TU\s+([+-][\d.]+)', ver)
            net = float(m.group(1)) if m else 0.0
            print('%s pass %d %s: %d candidates, combined %+.2f' % (module, p, mode, len(hits), net), flush=True)
            if net >= a.min_gain:
                out = run([HERE / 'apply_perms.py', module, log, *(['--stores'] if mode == 'stores' else []), '--write'])
                print('\n'.join('    ' + l for l in out.splitlines() if l.strip()), flush=True)
                total += net; gained = True
        if not gained: break
    print('%s: %+.2f B written' % (module, total), flush=True)
