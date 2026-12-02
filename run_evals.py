import argparse
import json
from pathlib import Path
from engine import DataStore, DEFAULT_POLICY, validate_policy
from evaluations import suite, export_zip

def main():
    parser = argparse.ArgumentParser(description='Evaluate the real Calderwick data pack')
    parser.add_argument('--data'); parser.add_argument('--policy'); parser.add_argument('--output', default='runtime/evaluations')
    args = parser.parse_args()
    policy = validate_policy(json.loads(Path(args.policy).read_text()) if args.policy else DEFAULT_POLICY)
    data = DataStore(args.data)
    result = suite(data, policy)
    out = Path(args.output); out.mkdir(parents=True, exist_ok=True)
    (out / 'evaluation.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    (out / 'golden-cases-and-traces.zip').write_bytes(export_zip(result, policy))
    (out / 'data-manifest.json').write_text(json.dumps(data.manifest, indent=2), encoding='utf-8')
    import zipfile
    with zipfile.ZipFile(out / 'golden-cases-and-traces.zip') as z:
        z.extractall(out)
    print(json.dumps({'data': data.stats, **result['summary'], 'methodology': result['methodology'], 'output': str(out.resolve())}, indent=2))
    return 0 if result['summary']['golden_pass'] == 20 and result['summary']['extra_pass'] == 5 and not result['summary']['unsafe_grants'] else 1

if __name__ == '__main__':
    raise SystemExit(main())
