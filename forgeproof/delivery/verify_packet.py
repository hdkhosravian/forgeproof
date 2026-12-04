"""Independent exact-byte verification of a retrieved offline fixture bundle."""
import base64
import binascii
import hashlib

from forgeproof.build.binding import SignedFixtureBuildRecord, verify_fixture_build_signature
from forgeproof.core.canonical import parse_json
from forgeproof.core.records import canonical_record


def verify_fixture_bundle(encoded, *, expected_task, expected_recipient, trusted_builders, excluded_keys,
                          revoked=(), current_frontier=None):
    """Verify the packet against independently configured fixture builder trust.

    ``revoked`` names signers revoked after publication; ``current_frontier`` is the live
    ``(evidence_revision, triaged_through)``. Either one invalidates a packet that was valid at publication.
    """
    names = {'manifest', 'base_bundle', 'patch', 'build_record', 'subject'}
    if (type(encoded) is not dict or set(encoded) != names or
            type(expected_task) is not str or not expected_task or
            type(expected_recipient) is not str or not expected_recipient or
            not isinstance(excluded_keys, (tuple, list, set, frozenset)) or not excluded_keys or
            any(type(value) is not str or len(value) > 65536 for value in encoded.values())):
        raise ValueError('invalid fixture bundle inputs')
    try:
        raw = {name: base64.b64decode(value, validate=True) for name, value in encoded.items()}
        if sum(map(len, raw.values())) > 40000:
            raise ValueError('fixture bundle exceeds transport limit')
        manifest_bytes, _ = canonical_record(raw['manifest'])
        if manifest_bytes != raw['manifest']:
            raise ValueError('noncanonical fixture manifest')
        manifest = parse_json(manifest_bytes)
        body = manifest['body']
        validity = body['validity']
        if validity['build_signer'] in revoked:
            raise ValueError('fixture build signer revoked since publication')
        if current_frontier is not None and tuple(current_frontier) != (
                validity.get('evidence_revision'), validity.get('triaged_through')):
            raise ValueError('evidence frontier advanced since publication')
        build_canonical, build_digest = canonical_record(raw['build_record'])
        if (manifest['type'] != 'DeliveryManifest' or body['task'] != expected_task or
                body['recipient'] != expected_recipient or validity['target_status'] != 'MATCHED_AT_OBSERVATION' or
                type(validity.get('evidence_revision')) is not int or
                validity.get('evidence_revision') != validity.get('triaged_through') or
                not body['obligations'] or not body['receipts'] or
                build_canonical != raw['build_record'] or build_digest != body['build'] or
                hashlib.sha256(raw['base_bundle']).hexdigest() != 'f6ab5bbe3b47059501cdbf3d5c0460ef0e14f7e2109b6602b957b220e26550cd' or
                hashlib.sha256(raw['base_bundle']).hexdigest() != validity['base_bundle_blob'] or
                hashlib.sha256(raw['patch']).hexdigest() != body['patch'] or body['patch'] != validity['patch_blob'] or
                hashlib.sha256(raw['build_record']).hexdigest() != validity['build_blob'] or
                hashlib.sha256(raw['subject']).hexdigest() != body['subject']):
            raise ValueError('fixture bundle identity mismatch')
        record = SignedFixtureBuildRecord(raw['build_record'], build_digest, validity['build_signer'],
                                          bytes.fromhex(validity['build_signature']))
        build = verify_fixture_build_signature(record, trusted_builders=trusted_builders, excluded_keys=excluded_keys)['body']
        if (build['base'] != validity['target_object'] or build['patch'] != body['patch'] or
                build['tree'] != body['tree'] or build['products'][0]['sha256'] != body['subject'] or
                build['products'][0]['length'] != len(raw['subject'])):
            raise ValueError('fixture build does not match packet')
        return raw
    except (binascii.Error, KeyError, TypeError, IndexError) as exc:
        raise ValueError('invalid fixture bundle') from exc
