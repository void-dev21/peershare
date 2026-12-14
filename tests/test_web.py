"""Lab UI API tests. They use the in-process engine on localhost."""

import filecmp
import io
import os
import shutil
import tempfile
import time
import unittest
from types import SimpleNamespace

from fastapi.testclient import TestClient

from peershare.web.manager import WebError
from peershare.web.server import create_app
from peershare.web.status import direct_tcp_status, nat_view, punch_status


def _peer(**kwargs):
    base = dict(
        nat_config=None,
        punch_results={},
        direct_results={},
        _connecting=set(),
        conns={},
        _endpoint=None,
        _relay_client=None,
        _udp=None,
        listen_port=0,
        tracker_observed=None,
        sha1_failures=0,
        have=set(),
        is_complete=False,
    )
    base.update(kwargs)
    return SimpleNamespace(**base)


class StatusTests(unittest.TestCase):
    def test_punch_success_is_separate_from_tcp(self):
        config = SimpleNamespace(
            enable_hole_punch=True, stun_servers=(), enable_upnp=False,
            enable_natpmp=False, manual_public_ip=None,
        )
        peer = _peer(
            nat_config=config,
            punch_results={b"ab": True},
            direct_results={b"ab": "failed"},
        )
        self.assertEqual(punch_status(peer), "Successful")
        self.assertEqual(direct_tcp_status(peer), "Failed")
        self.assertIn("does not establish", nat_view(peer)["separation_note"])

    def test_classic_peer_has_not_attempted_nat(self):
        view = nat_view(_peer())
        self.assertEqual(view["stun"], "Not attempted")
        self.assertEqual(view["port_mapping"], "Not attempted")
        self.assertEqual(view["udp_hole_punch"], "Not attempted")
        self.assertEqual(view["direct_tcp"], "Not attempted")
        self.assertEqual(view["relay"], "Unavailable")


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="peershare-ui-")
        self._client = TestClient(create_app(self.tmp))
        self.client = self._client.__enter__()

    def tearDown(self):
        self._client.__exit__(None, None, None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_settings_reject_a_bad_tracker_address(self):
        response = self.client.post("/api/settings", json={"tracker": "not-a-port"})
        self.assertEqual(response.status_code, 400)

    def test_download_rejects_a_path_escape(self):
        self.client.post("/api/settings", json={"tracker": "127.0.0.1:9", "classic": True})
        meta = io.BytesIO(b"{}")
        response = self.client.post(
            "/api/files/download",
            files={"meta": ("x.meta.json", meta, "application/json")},
            data={"destination": "../escape.bin"},
        )
        self.assertEqual(response.status_code, 400)

    def test_share_download_stop_and_live_status(self):
        tracker = self.client.post("/api/tracker/start", json={"port": 0}).json()
        self.assertTrue(tracker["running"])
        self.client.post("/api/settings", json={
            "tracker": tracker["address"],
            "listen_host": "127.0.0.1",
            "classic": True,
            "stun": False,
            "upnp": False,
            "natpmp": False,
            "punch": False,
            "relay": "",
        })
        payload = os.urandom(60_000)
        shared = self.client.post(
            "/api/files/share",
            files={"file": ("lab.bin", io.BytesIO(payload), "application/octet-stream")},
        )
        self.assertEqual(shared.status_code, 200, shared.text)
        seeder = shared.json()
        self.assertEqual(seeder["role"], "Seeder")
        self.assertEqual(seeder["sha1"], "verified")
        self.assertEqual(seeder["filename"], "lab.bin")

        with open(seeder["meta_path"], "rb") as handle:
            meta_bytes = handle.read()
        downloaded = self.client.post(
            "/api/files/download",
            files={"meta": ("lab.meta.json", io.BytesIO(meta_bytes), "application/json")},
            data={"destination": "lab-copy.bin"},
        )
        self.assertEqual(downloaded.status_code, 200, downloaded.text)
        leecher = downloaded.json()

        deadline = time.monotonic() + 20
        view = leecher
        while time.monotonic() < deadline:
            rows = self.client.get("/api/transfers").json()["transfers"]
            view = next(item for item in rows if item["id"] == leecher["id"])
            if view["state"] == "complete":
                break
            time.sleep(0.1)
        self.assertEqual(view["state"], "complete")
        self.assertEqual(view["sha1"], "verified")
        self.assertEqual(view["progress"], 100.0)
        self.assertTrue(filecmp.cmp(seeder["file_path"], view["file_path"], shallow=False))

        network = self.client.get("/api/network").json()["peers"]
        leecher_net = next(item for item in network if item["transfer_id"] == leecher["id"])
        self.assertEqual(leecher_net["nat"]["direct_tcp"], "Connected")
        self.assertEqual(leecher_net["nat"]["udp_hole_punch"], "Not attempted")
        self.assertIn("does not establish", leecher_net["nat"]["separation_note"])

        peers = self.client.get("/api/peers").json()["peers"]
        self.assertTrue(peers)
        allowed = {"Mapped TCP", "Private IP", "Observed IP", "Relay", "Unknown"}
        self.assertTrue(all(row["method"] in allowed for row in peers))
        self.assertTrue(all(row["status"] == "connected" for row in peers))

        with self.client.websocket_connect("/ws") as socket:
            snap = socket.receive_json()
        self.assertTrue(any(item["id"] == leecher["id"] for item in snap["transfers"]))

        logs = "\n".join(entry["message"] for entry in self.client.get("/api/logs").json()["logs"])
        self.assertIn("file transfer started", logs)
        self.assertIn("SHA-1 verification successful", logs)
        self.assertIn("tracker connected", logs)

        stopped = self.client.post(f"/api/transfers/{seeder['id']}/stop")
        self.assertEqual(stopped.status_code, 200)
        self.assertEqual(stopped.json()["state"], "stopped")
        self.assertEqual(stopped.json()["id"], seeder["id"])
        self.assertFalse(self.client.app.state.manager.get_transfer(seeder["id"]).peer._running)

    def test_connection_test_does_not_invent_a_peer(self):
        tracker = self.client.post("/api/tracker/start", json={"port": 0}).json()
        self.client.post("/api/settings", json={
            "tracker": tracker["address"],
            "classic": True,
            "relay": "",
            "listen_host": "127.0.0.1",
        })
        result = self.client.post("/api/network/test").json()
        self.assertEqual(result["stun"], "Not attempted")
        self.assertEqual(result["port_mapping"], "Not attempted")
        self.assertEqual(result["udp_hole_punch"], "Not attempted")
        self.assertEqual(result["direct_tcp"], "Not attempted")
        self.assertEqual(result["relay"], "Unavailable")
        self.assertEqual(result["tracker"], "Reachable")
        self.assertTrue(any("second peer" in line or "LAN-only" in line for line in result["details"]))

    def test_stun_failure_and_relay_reachability(self):
        relay = self.client.post("/api/relay/start", json={"port": 0}).json()
        self.client.post("/api/settings", json={
            "classic": False,
            "stun": True,
            "stun_servers": "127.0.0.1:9",
            "stun_timeout": 0.3,
            "upnp": False,
            "natpmp": False,
            "punch": True,
            "relay": relay["address"],
            "listen_host": "127.0.0.1",
            "tracker": "",
        })
        result = self.client.post("/api/network/test").json()
        self.assertEqual(result["stun"], "Failed")
        self.assertEqual(result["port_mapping"], "Not attempted")
        self.assertEqual(result["udp_hole_punch"], "Not attempted")
        self.assertEqual(result["direct_tcp"], "Not attempted")
        self.assertEqual(result["relay"], "Inactive")
        self.assertTrue(any("second peer" in line for line in result["details"]))
        self.assertIn("does not establish", result["separation_note"])


class ManagerGuardTests(unittest.TestCase):
    def test_web_error_carries_status(self):
        err = WebError("missing", 404)
        self.assertEqual(err.status, 404)


if __name__ == "__main__":
    unittest.main()
