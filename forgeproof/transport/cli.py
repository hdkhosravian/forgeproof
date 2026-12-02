"""Typed command-line client for the local offline fixture controller."""
import argparse
import sys

from forgeproof.core.canonical import canonical_json, parse_json
from .unix import fixture_call


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket', required=True)
    parser.add_argument('--version', type=int, default=1)
    operations = parser.add_subparsers(dest='op', required=True)
    submit = operations.add_parser('submit')
    submit.add_argument('--intent', required=True)
    submit.add_argument('--request-json', required=True)
    status = operations.add_parser('status')
    status.add_argument('--task', required=True)
    replay = operations.add_parser('replay')
    replay.add_argument('--task', required=True)
    replay.add_argument('--cursor', type=int, required=True)
    args = parser.parse_args()
    if args.op == 'submit':
        params = {'intent': args.intent, 'request': parse_json(args.request_json.encode('utf-8'))}
    elif args.op == 'status':
        params = {'task': args.task}
    else:
        params = {'task': args.task, 'cursor': args.cursor}
    try:
        response = fixture_call(args.socket, {'version': args.version, 'op': args.op, 'params': params})
    except (OSError, ValueError, PermissionError):
        print('fixture controller unavailable', file=sys.stderr)
        return 2
    sys.stdout.buffer.write(canonical_json(response) + b'\n')
    return 0 if response.get('ok') is True else 2


if __name__ == '__main__':
    sys.exit(main())
