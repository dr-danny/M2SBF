"""Run the post-defense H2 check without modifying the frozen research package."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    inputs, out = args.inputs.resolve(), args.out.resolve()
    here = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as sandbox:
        shutil.copytree(here.parent / 'research', Path(sandbox) / 'research',
                        ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        subprocess.run(['git', 'apply', str(here / 'exclude-selection-tags.patch')],
                       cwd=sandbox, check=True)
        subprocess.run([sys.executable, '-m', 'research.pipeline', '--inputs',
                        str(inputs), '--out', str(out)], cwd=sandbox, check=True)
    audit = json.loads((out / 'input-audit.json').read_text())
    results = json.loads((out / 'experiment-results.json').read_text())
    actual = {r['suite']: tuple(r['paired'][k] for k in ('improved', 'tied', 'worse'))
              for r in results['comparisons'] if r['analytics'] == 'module_analytics'
              and r['milestone'] == 0.25}
    counts = [audit['exclusions'].get('sensitivity_excluded_' + tag, 0)
              for tag in ('priority', 'phidbr')]
    if (counts != [46, 16] or audit['counts']['eligible_records'] != 257 or
            actual != {'in_sample': (20, 16, 0), 'held_out': (18, 18, 0)}):
        raise SystemExit(f'Locked-input regression: exclusions={counts}, outcomes={actual}')
    print('25% remaining modules (better, tied, worse):', actual)


if __name__ == '__main__':
    main()
