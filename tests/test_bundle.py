import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import bundle


class BundleTests(unittest.TestCase):
    def test_rejects_links_traversal_and_devices(self):
        for name, kind in (("../escape", tarfile.REGTYPE), ("/escape", tarfile.REGTYPE),
                           ("link", tarfile.SYMTYPE), ("device", tarfile.CHRTYPE)):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "bad.tgz"
                with tarfile.open(path, "w:gz") as archive:
                    member = tarfile.TarInfo(name)
                    member.type = kind
                    archive.addfile(member, io.BytesIO())
                with self.assertRaises(ValueError):
                    bundle.check_archive(path)

    def test_round_trip_and_corrupt_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = {"bin/helm": b"\x7fELF\x02\x01" + b"\0" * 12 + b"\x3e\x00" + b"fake-for-offline-test", "charts/controller.tgz": b"controller", "charts/runners.tgz": b"runners"}
            for index, data in enumerate(inputs.values()):
                (root / str(index)).write_bytes(data)
            lock = root / "lock.json"
            lock.write_text(json.dumps({name: bundle.sha256(data) for name, data in inputs.items()}))
            target = root / "out.tgz"
            with patch.object(bundle, "reviewed_commit", return_value="c" * 40):
                bundle.build(root / "0", root / "1", root / "2", target, lock)
            result = bundle.check_archive(target)
            self.assertEqual(len(result["files"]), 6)
            (root / "0").write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "reviewed digest"):
                bundle.build(root / "0", root / "1", root / "2", target, lock)


if __name__ == "__main__":
    unittest.main()
