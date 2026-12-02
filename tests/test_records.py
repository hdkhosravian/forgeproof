"""Record identity vectors and boundary rejection cases."""
import json
import unittest

from forgeproof.core.records import canonical_record


class RecordIdentityTest(unittest.TestCase):
    def test_fixed_vector_and_order(self):
        raw = b'{"version":1,"type":"SnapshotManifest","body":{"tree":"c","patch":"b","materials":[],"base":"a"}}'
        expected = b'{"body":{"base":"a","materials":[],"patch":"b","tree":"c"},"type":"SnapshotManifest","version":1}'
        encoded, digest = canonical_record(raw)
        self.assertEqual(encoded, expected)
        self.assertEqual(digest, "735bab5523cead51516b22dc45ac454ccbba6cdccc86a3dbcea4121c825ea36c")
        self.assertEqual(canonical_record(expected), (encoded, digest))

    def test_type_is_bound(self):
        snapshot = {"type": "SnapshotManifest", "version": 1,
                    "body": {"base": "a", "materials": [], "patch": "b", "tree": "c"}}
        build = {"type": "BuildRecord", "version": 1, "body": {**snapshot["body"],
                 "recipe": {}, "toolchain": "t", "build_platform": "p", "target_platform": "p",
                 "observation": {}, "products": []}}
        self.assertNotEqual(canonical_record(json.dumps(snapshot).encode())[1],
                            canonical_record(json.dumps(build).encode())[1])

    def test_bad_envelope_and_fields_fail(self):
        examples = [
            b'{"type":"NoSuchType","version":1,"body":{}}',
            b'{"type":"SnapshotManifest","version":2,"body":{}}',
            b'{"type":"SnapshotManifest","version":true,"body":{}}',
            b'{"type":"SnapshotManifest","version":1,"body":{"base":"a"}}',
            b'{"type":"SnapshotManifest","version":1,"body":{"base":"a","patch":"b","tree":"c","materials":{}}}',
            b'{"type":"SnapshotManifest","version":1,"version":1,"body":{}}',
        ]
        for raw in examples:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                canonical_record(raw)

    def test_lease_utc_and_generation(self):
        lease = {"type": "Lease", "version": 1, "body": {"epoch": "e", "workload": "w",
                 "incarnation": "i", "generation": 1, "deadline": "2026-12-02T00:00:00Z"}}
        canonical_record(json.dumps(lease).encode())
        for field, value in (("deadline", "2026-02-30T00:00:00Z"),
                             ("deadline", "2026-12-02T00:00:00+00:00"),
                             ("generation", -1), ("generation", True)):
            invalid = {**lease, "body": {**lease["body"], field: value}}
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                canonical_record(json.dumps(invalid).encode())

    def test_bounds_on_blob_length_and_state_versions(self):
        blob = {"type": "BlobReference", "version": 1,
                "body": {"entity": "task-1", "blob": "a" * 64, "length": 0}}
        canonical_record(json.dumps(blob).encode())
        with self.assertRaises(ValueError):
            canonical_record(json.dumps({**blob, "body": {**blob["body"], "length": -1}}).encode())
        state = {"type": "TaskState", "version": 1,
                 "body": {"task": "t", "submission": {}, "scope": ["a"], "criteria": ["c"],
                          "contract_version": 1, "plan_version": 1, "history": []}}
        canonical_record(json.dumps(state).encode())
        for field, value in (("contract_version", 0), ("contract_version", -1), ("plan_version", 0)):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                canonical_record(json.dumps({**state, "body": {**state["body"], field: value}}).encode())
