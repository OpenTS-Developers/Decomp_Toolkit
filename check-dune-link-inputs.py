"""Check the Dune build's LINK inputs, VQALib payloads and member extraction."""
import argparse,json
from pathlib import Path
import ws_paths
from dune_nmake import ROOT,verify_link,compile_commands

def normalized(command):
    result=[]
    for a in command:
        if a.startswith(('/Fo','/Fd','/Fp')):a=a[:3]+'<output>'
        elif '.asm,' in a:a=a.split(',')[0]+',<output>'
        result.append(a.replace('\\','/'))
    return result

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out',type=Path,default=ws_paths.build_root('dune2000')/'native',help='Build output directory (default local/build/dune2000/native)')
    ap.add_argument('--baseline-build',type=Path,help='Optional prior build-summary JSON with actual commands')
    args=ap.parse_args()
    result=verify_link(args.out)
    if args.baseline_build:
        baseline=json.loads(args.baseline_build.read_text())
        expected={r['source']:normalized(r['command']) for r in baseline['results']}
        # The current audit command log, never the historical DSP, is the settings authority.
        if Path(baseline.get('native_output','')).resolve()!=args.out.resolve():
            raise ValueError('Supplied build audit must describe this native output directory')
        actual=compile_commands((args.baseline_build.parent/'nmake.log').read_text())
        actual={source:normalized(command) for source,command in actual.items()}
        if actual!=expected:raise ValueError('Build commands differ from the supplied build audit')
        result['compiler_commands_equal_audit']=len(actual)
    path=args.out/'checks.json'
    path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({k:v for k,v in result.items() if k not in ('resources','artifacts')}))

if __name__=='__main__':main()
