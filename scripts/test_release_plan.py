import hashlib
import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import release_plan as plan


class ReleasePlanTest(unittest.TestCase):
    def setUp(self):
        self.payload = {plan.ARM: b"binary", plan.IOS: b"archive"}
        self.payload[plan.CHECKSUM] = (
            hashlib.sha256(b"archive").hexdigest().encode() + b"\n"
        )
        self.draft = {
            "draft": True,
            "tag_name": "v1",
            "target_commitish": "a" * 40,
            "assets": [
                {
                    "name": name,
                    "id": n,
                    "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
                }
                for n, (name, data) in enumerate(self.payload.items())
            ],
        }

    def select(self):
        return plan.select([self.draft], "v1", "a" * 40)

    def stage(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp) / "prebuilt"
            plan.stage(
                self.select(),
                directory,
                lambda i, out: out.write(list(self.payload.values())[i]),
            )
            return {p.name: p.read_bytes() for p in directory.iterdir()}

    def test_prebuilt(self):
        self.assertEqual(self.payload, self.stage())
        built = {b["asset"] for b in plan.matrix(self.select())}
        self.assertEqual(
            built,
            {
                "crust-linux-amd64",
                "crust-linux-arm64",
                "crust-windows-amd64.exe",
                "crust-darwin-amd64",
            },
        )

    def test_partial(self):
        cli, archive, checksum = self.draft["assets"]
        self.draft["assets"] = [cli]
        self.assertNotIn(plan.IOS, self.select())
        self.assertEqual(len(plan.matrix(self.select())), 4)
        self.draft["assets"] = [archive, checksum]
        self.assertIn(plan.IOS, self.select())
        self.assertEqual(len(plan.matrix(self.select())), 5)
        for item in (archive, checksum):
            self.draft["assets"] = [item]
            with self.assertRaises(ValueError):
                self.select()

    def test_wrong_ref(self):
        self.assertEqual(plan.select([self.draft], "v2", "a" * 40), {})
        with self.assertRaises(ValueError):
            plan.select([self.draft], "v1", "b" * 40)
        self.draft["draft"] = False
        self.assertEqual(self.select(), {})

    def test_tampering(self):
        self.payload[plan.ARM] = b"changed"
        with self.assertRaisesRegex(ValueError, "Invalid staged asset"):
            self.stage()
        self.payload[plan.ARM] = b"binary"
        self.payload[plan.CHECKSUM] = b"bad"
        self.draft["assets"][2]["digest"] = (
            "sha256:" + hashlib.sha256(b"bad").hexdigest()
        )
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            self.stage()

    def test_manual_build_ignores_drafts(self):
        with TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            with patch.dict(
                os.environ,
                GITHUB_EVENT_NAME="workflow_dispatch",
                GITHUB_OUTPUT=str(out),
            ):
                plan.main()
            values = dict(line.split("=", 1) for line in out.read_text().splitlines())
            self.assertEqual(len(json.loads(values["builds"])), 5)
            self.assertEqual(values["ios"], "false")
            self.assertEqual(values["staged"], "false")
