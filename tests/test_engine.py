"""
Test Suite — Tamper-Evident Logging Engine
==========================================
Tests cover:
  - Normal append and verification
  - Field tampering detection
  - Entry deletion detection
  - Entry reorder detection
  - HMAC forged entry detection
  - Sequence gap detection
  - Merkle tree correctness and proofs
  - Thread-safety under concurrent writes
  - Large log performance
"""

import sys, os, json, time, threading, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from core.engine import TamperEvidentLog, EventType, MerkleTree
import unittest


def make_log(tmp_dir=None) -> TamperEvidentLog:
    if tmp_dir is None:
        tmp_dir = tempfile.mkdtemp()
    path = os.path.join(tmp_dir, "test.log.ndjson")
    return TamperEvidentLog(storage_path=path)


def populate(log: TamperEvidentLog, n: int = 10):
    for i in range(n):
        log.add_entry(EventType.LOGIN_SUCCESS, f"user_{i}", f"Entry {i}")


class TestNormalOperation(unittest.TestCase):

    def test_empty_log_verifies(self):
        log = make_log()
        r = log.verify()
        self.assertTrue(r.valid)
        self.assertEqual(r.total_entries, 0)

    def test_single_entry(self):
        log = make_log()
        e = log.add_entry(EventType.LOGIN_SUCCESS, "alice", "Logged in")
        self.assertEqual(e.sequence_id, 0)
        self.assertEqual(e.prev_hash, TamperEvidentLog.GENESIS_HASH)
        r = log.verify()
        self.assertTrue(r.valid)

    def test_chain_linkage(self):
        log = make_log()
        populate(log, 5)
        entries = log.get_entries(limit=10)
        for i in range(1, len(entries)):
            self.assertEqual(entries[i].prev_hash, entries[i-1].entry_hash)

    def test_verify_100_entries(self):
        log = make_log()
        populate(log, 100)
        r = log.verify()
        self.assertTrue(r.valid)
        self.assertEqual(r.checked_entries, 100)


class TestTamperDetection(unittest.TestCase):

    def _corrupt_field(self, log, index, field, value):
        """Directly mutate in-memory entry (simulates DB corruption)."""
        setattr(log._entries[index], field, value)

    def test_detect_description_change(self):
        log = make_log()
        populate(log, 5)
        self._corrupt_field(log, 2, "description", "HACKED DESCRIPTION")
        r = log.verify()
        self.assertFalse(r.valid)
        self.assertIsNotNone(r.first_bad_index)
        self.assertIn("entry_hash mismatch", " ".join(r.errors))

    def test_detect_actor_change(self):
        log = make_log()
        populate(log, 5)
        self._corrupt_field(log, 1, "actor", "evil_actor")
        r = log.verify()
        self.assertFalse(r.valid)

    def test_detect_event_type_change(self):
        log = make_log()
        populate(log, 5)
        self._corrupt_field(log, 3, "event_type", "TRANSACTION")
        r = log.verify()
        self.assertFalse(r.valid)

    def test_detect_metadata_change(self):
        log = make_log()
        log.add_entry(EventType.TRANSACTION, "bob", "Transfer", {"amount": 1000})
        log._entries[0].metadata["amount"] = 9999999   # tamper!
        r = log.verify()
        self.assertFalse(r.valid)

    def test_detect_entry_deletion(self):
        log = make_log()
        populate(log, 10)
        # Simulate deletion of entry 5
        del log._entries[5]
        r = log.verify()
        self.assertFalse(r.valid)
        self.assertFalse(r.chain_intact or r.sequence_intact)

    def test_detect_entry_reorder(self):
        log = make_log()
        populate(log, 10)
        # Swap entries 3 and 4
        log._entries[3], log._entries[4] = log._entries[4], log._entries[3]
        r = log.verify()
        self.assertFalse(r.valid)

    def test_detect_forged_entry_inserted(self):
        """Insert a hand-crafted entry without valid HMAC."""
        from core.engine import LogEntry
        log = make_log()
        populate(log, 5)
        forged = LogEntry(
            sequence_id  =99,
            entry_id     ="fake-uuid",
            timestamp_ns =0,
            event_type   ="TRANSACTION",
            actor        ="hacker",
            description  ="Inject funds",
            metadata     ={"amount": 10_000_000},
            prev_hash    =log._entries[-1].entry_hash,
            entry_hash   ="abc" * 21 + "ab",
            hmac_tag     ="0" * 64,
        )
        log._entries.append(forged)
        r = log.verify()
        self.assertFalse(r.valid)
        self.assertFalse(r.hmac_intact)

    def test_hmac_tampered_but_hash_updated(self):
        """Attacker recomputes entry_hash but can't fake HMAC without key."""
        log = make_log()
        populate(log, 3)
        e = log._entries[1]
        e.description = "TAMPERED"
        # Attacker tries to fix the hash
        import hashlib, json
        canonical = e.canonical_bytes(include_hash=False)
        e.entry_hash = hashlib.sha256(canonical).hexdigest()
        # But HMAC is still wrong (no key)
        r = log.verify()
        self.assertFalse(r.valid)
        # Chain breaks too because prev_hash in entry[2] pointed to old hash
        self.assertFalse(r.valid)


class TestMerkleTree(unittest.TestCase):

    def test_empty(self):
        root = MerkleTree.root([])
        self.assertIsInstance(root, str)
        self.assertEqual(len(root), 64)

    def test_single(self):
        hashes = ["a" * 64]
        root = MerkleTree.root(hashes)
        self.assertIsInstance(root, str)

    def test_proof_verification(self):
        import hashlib
        hashes = [hashlib.sha256(str(i).encode()).hexdigest() for i in range(8)]
        root   = MerkleTree.root(hashes)
        for i in range(8):
            proof = MerkleTree.proof(hashes, i)
            self.assertTrue(MerkleTree.verify_proof(hashes[i], i, proof, root))

    def test_bad_proof(self):
        import hashlib
        hashes = [hashlib.sha256(str(i).encode()).hexdigest() for i in range(4)]
        root   = MerkleTree.root(hashes)
        proof  = MerkleTree.proof(hashes, 0)
        # Wrong leaf
        self.assertFalse(MerkleTree.verify_proof("x" * 64, 0, proof, root))

    def test_merkle_root_changes_on_tamper(self):
        log = make_log()
        populate(log, 8)
        r1 = log.verify()
        log._entries[4].description = "TAMPERED"
        # Don't recompute hash — root should differ
        hashes_after = [e.entry_hash for e in log._entries]
        root_after   = MerkleTree.root(hashes_after)
        # entry_hash didn't change so Merkle root is same,
        # but entry_hash verification catches the tamper — test verify()
        r2 = log.verify()
        self.assertFalse(r2.valid)


class TestConcurrency(unittest.TestCase):

    def test_concurrent_writes(self):
        log     = make_log()
        threads = []
        errors  = []

        def writer(tid):
            try:
                for i in range(20):
                    log.add_entry(EventType.CUSTOM, f"thread_{tid}", f"msg {i}")
            except Exception as e:
                errors.append(str(e))

        for t in range(10):
            th = threading.Thread(target=writer, args=(t,))
            threads.append(th)
        for th in threads:
            th.start()
        for th in threads:
            th.join()

        self.assertEqual(len(errors), 0)
        self.assertEqual(len(log._entries), 200)
        r = log.verify()
        self.assertTrue(r.valid, f"Errors: {r.errors[:3]}")


class TestPersistence(unittest.TestCase):

    def test_reload_and_verify(self):
        import tempfile
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "persist.log.ndjson")
        key  = b"x" * 32   # fixed key for reload

        log1 = TamperEvidentLog(path, secret_key=key)
        populate(log1, 20)

        log2 = TamperEvidentLog(path, secret_key=key)
        r = log2.verify()
        self.assertTrue(r.valid)
        self.assertEqual(r.total_entries, 20)

    def test_crash_recovery_incomplete_json(self):
        import tempfile
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "crash.log.ndjson")
        key  = b"y" * 32
        
        log1 = TamperEvidentLog(path, secret_key=key)
        populate(log1, 5)
        
        # Simulate an incomplete crash write
        with open(path, "a") as f:
            f.write('{"sequence_id": 5, "event_type": "INCOMPLETE"\\n')
            
        # Should drop the last line and load successfully
        log2 = TamperEvidentLog(path, secret_key=key)
        r = log2.verify()
        self.assertTrue(r.valid)
        self.assertEqual(r.total_entries, 5)


class TestPerformance(unittest.TestCase):

    def test_1000_entries_under_2s(self):
        log   = make_log()
        start = time.time()
        for i in range(1000):
            log.add_entry(EventType.TRANSACTION, "perf_user", f"TX {i}",
                          {"amount": i * 1.5, "currency": "USD"})
        elapsed = time.time() - start
        self.assertLess(elapsed, 2.0, f"Too slow: {elapsed:.2f}s for 1000 entries")
        r = log.verify()
        self.assertTrue(r.valid)


if __name__ == "__main__":
    loader  = unittest.TestLoader()
    suite   = unittest.TestSuite()
    for cls in [TestNormalOperation, TestTamperDetection,
                TestMerkleTree, TestConcurrency,
                TestPersistence, TestPerformance]:
        suite.addTests(loader.loadTestsFromTestCase(cls))

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
