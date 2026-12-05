"""Typed command-line client for the local offline fixture controller."""
import argparse
import sys

from forgeproof.core.canonical import canonical_json, parse_json
from .unix import INVALID, UNAVAILABLE, fixture_call


def _fail(message, code):
    """Local failures also emit a typed document so callers can tell retryable from terminal ones."""
    print(message, file=sys.stderr)
    sys.stdout.buffer.write(canonical_json({'ok': False, 'error': message, 'code': code}) + b'\n')
    return 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket', required=True)
    parser.add_argument('--version', type=int, default=1)
    parser.add_argument('--timeout', type=float, default=3, help='seconds to wait for a reply; raise it for submit with --pipeline')
    operations = parser.add_subparsers(dest='op', required=True)
    submit = operations.add_parser('submit')
    submit.add_argument('--intent', required=True)
    source = submit.add_mutually_exclusive_group(required=True)
    source.add_argument('--request-json')
    source.add_argument('--request-stdin', action='store_true')
    status = operations.add_parser('status')
    status.add_argument('--task', required=True)
    fetch = operations.add_parser('fetch')
    fetch.add_argument('--task', required=True)
    fetch.add_argument('--recipient', required=True)
    fetch.add_argument('--builder-id', required=True)
    fetch.add_argument('--builder-key', required=True)
    fetch.add_argument('--excluded-key', action='append', required=True)
    replay = operations.add_parser('replay')
    replay.add_argument('--task', required=True)
    replay.add_argument('--cursor', type=int, required=True)
    replay.add_argument('--limit', type=int)
    replay.add_argument('--compact', action='store_true')
    action = operations.add_parser('action')
    action.add_argument(
        '--action',
        choices=('steer', 'pause', 'cancel', 'amend', 'continue_epoch', 'assisted_import', 'recover'),
        required=True,
    )
    args = parser.parse_args()
    trusted_builders = None
    excluded_keys = None
    try:
        if args.op == 'submit':
            data = sys.stdin.buffer.read(65537) if args.request_stdin else args.request_json.encode('utf-8')
            if len(data) > 65536:
                return _fail('fixture request too large', INVALID)
            params = {'intent': args.intent, 'request': parse_json(data)}
        elif args.op == 'status':
            params = {'task': args.task}
        elif args.op == 'fetch':
            builder_key = bytes.fromhex(args.builder_key)
            excluded = tuple(bytes.fromhex(value) for value in args.excluded_key)
            if len(builder_key) != 32 or any(len(key) != 32 for key in excluded):
                raise ValueError('invalid fixture trust key')
            trusted_builders = {args.builder_id: builder_key}
            excluded_keys = excluded
            params = {'task': args.task}
        elif args.op == 'replay':
            params = {'task': args.task, 'cursor': args.cursor}
            if args.limit is not None:
                params['limit'] = args.limit
            if args.compact:
                params['compact'] = True
        else:
            data = sys.stdin.buffer.read(65537)
            if len(data) > 65536:
                return _fail('fixture request too large', INVALID)
            params = parse_json(data)
    except ValueError:
        return _fail('invalid fixture request', INVALID)
    operation = args.action if args.op == 'action' else args.op
    try:
        response = fixture_call(args.socket, {'version': args.version, 'op': operation, 'params': params}, timeout=args.timeout)
    except (OSError, ValueError, PermissionError):
        return _fail('fixture controller unavailable', UNAVAILABLE)
    if args.op == 'fetch' and response.get('ok') is True:
        from forgeproof.delivery.verify_packet import verify_fixture_bundle
        try:
            verify_fixture_bundle(response['result'], expected_task=args.task, expected_recipient=args.recipient,
                                  trusted_builders=trusted_builders, excluded_keys=excluded_keys)
        except (ValueError, KeyError, TypeError):
            return _fail('fixture packet verification failed', INVALID)
    sys.stdout.buffer.write(canonical_json(response) + b'\n')
    return 0 if response.get('ok') is True else 2


if __name__ == '__main__':
    sys.exit(main())
