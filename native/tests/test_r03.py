"""Host-only parser and containment tests; fixtures are never VM evidence."""

import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from r03_disk import decode_snapshot, inspect, DISK_BYTES
from r03_run import disposable
from r03_verify import verify


def snapshot():
    raw = bytearray(64 + 32 * 80 + 3)
    raw[:8] = b"PHIFS003"
    struct.pack_into("<Q", raw, 8, 7)
    struct.pack_into("<I", raw, 32, 1001)
    struct.pack_into("<BBHHHIII", raw, 64, 1, 0, 0o777, 0, 0, 1, 0, 0)
    at = 144
    struct.pack_into("<BBHHHIII", raw, at, 2, 4, 0o600, 0, 0, 1, 1001, 3)
    raw[at + 24 : at + 28] = b"file"
    raw[at + 80 : at + 83] = bytes((0, 255, 42))
    return raw


class R03HostTests(unittest.TestCase):
    def test_independent_decoder_checks_binary_data_and_owner_labels(self):
        result = decode_snapshot(snapshot())
        self.assertEqual(result["generation"], 7)
        self.assertEqual(result["transaction_uid"], 1001)
        file = result["entries"]["/file"]
        self.assertEqual((file["owner"], file["mode"], file["bytes"]), (1001, 0o600, 3))
        self.assertEqual(
            file["sha256"], hashlib.sha256(bytes((0, 255, 42))).hexdigest()
        )

    def test_decoder_rejects_cycles_reserved_fields_and_truncation(self):
        good = snapshot()
        variants = [good[:-1], good + b"x"]
        for offset, value in ((36, 1), (144 + 4, 1), (144 + 1, 49), (144 + 6, 1)):
            bad = good.copy()
            bad[offset] = value
            variants.append(bad)
        for raw in variants:
            with self.subTest(raw=raw[:180]), self.assertRaises(ValueError):
                decode_snapshot(raw)

    def test_disk_decoder_distinguishes_blank_from_corrupt_and_checks_size(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / "fixture.img"
            p.write_bytes(bytes(DISK_BYTES))
            self.assertIsNone(inspect(p)["active"])
            with p.open("r+b") as stream:
                stream.seek(64 * 512)
                stream.write(b"invalid commit")
            self.assertTrue(inspect(p)["contains_corruption"])
            p.write_bytes(b"small")
            with self.assertRaises(ValueError):
                inspect(p)

    def test_execution_contract_rejects_unknown_fields_duplicate_keys_and_fake_types(
        self,
    ):
        manifest = {"mode": "r03", "commit": "a" * 40, "source_sha256": "b" * 64}
        boot = {
            "schema": 1,
            "seq": 0,
            "event": "boot",
            "commit": "a" * 40,
            "source_sha256": "b" * 64,
            "mode": "r03",
            "nonce": "c" * 32,
        }
        variants = [
            dict(boot, authority="CONTROL"),
            dict(boot, seq=False),
            dict(boot, schema=True),
            dict(boot, event="simulated_success"),
        ]
        for value in variants:
            with self.assertRaises(ValueError):
                verify(
                    "PHI " + json.dumps(value), manifest, "c" * 32, "format", 33, False
                )
        with self.assertRaises(ValueError):
            verify(
                'PHI {"schema":1,"schema":1}', manifest, "c" * 32, "format", 33, False
            )

    def test_runner_rejects_physical_and_external_execution_targets(self):
        for path in (Path("/dev/null"), Path("/dev/sda"), Path("/tmp/other.img")):
            with self.subTest(path=path), self.assertRaises(ValueError):
                disposable(path)


class SecondaryStageTests(unittest.TestCase):
    def test_secondary_stage_rejects_substituted_identity_authority_and_leaks(self):
        from r03_verify import verify_secondary_stage
        expected = {"rights": 71, "uid": 0, "image_sha256": "a"*64, "manifest_sha256": "b"*64}
        stage = dict(bdf=48, slot=8, owner=108, rights=71, uid=0, epoch=1,
                     image_sha256="a"*64, manifest_sha256="b"*64, root=4096,
                     entry=0x401000, pages=20, signature_verified=True,
                     substitution_denied=True, tamper_denied=True, mmio_mapped=False,
                     dma_mapped=False, scheduled=False, seq=10)
        release = dict(owner=108, root=4096, pages_reclaimed=20, owner_pages=0,
                       scheduled=False, seq=20)
        verify_secondary_stage(stage, release, expected)
        for key, value in (("bdf",40), ("slot",0), ("owner",100), ("rights",15),
                           ("manifest_sha256","c"*64), ("signature_verified",False),
                           ("substitution_denied",False), ("tamper_denied",False),
                           ("mmio_mapped",True), ("dma_mapped",True), ("scheduled",True)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                verify_secondary_stage(dict(stage, **{key:value}), release, expected)
        for key, value in (("owner_pages",1), ("pages_reclaimed",19), ("root",8192), ("seq",9)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                verify_secondary_stage(stage, dict(release, **{key:value}), expected)
        with self.assertRaises(ValueError):
            verify_secondary_stage(stage, release, None)


class SecondaryExchangeTests(unittest.TestCase):
    def test_wire_and_ring3_reports_are_bound_to_host_challenge(self):
        from secondary_wire import _exchange_frames, _packet, verify_exchange
        nonce = "12345678" + "0"*24
        challenge = bytes(range(16))
        hello, reply, ack = _exchange_frames(nonce, challenge)
        raw = _packet(hello) + _packet(ack)
        inbound = _packet(reply)
        a,b = (int.from_bytes(challenge[i:i+8], "little") for i in (0,8))
        reports = [dict(event="r03_user_report",slot=8,code=code,a=a,b=b)
                   for code in (0x4e1,0x4e2)]
        verify_exchange(raw, inbound, nonce, reports)
        for bad in (_packet(hello), raw+_packet(ack), raw[:-1],
                    _packet(hello)+_packet(ack[:34]+bytes(16)+ack[50:])):
            with self.assertRaises(ValueError):
                verify_exchange(bad, inbound, nonce, reports)
        with self.assertRaises(ValueError):
            verify_exchange(raw, inbound, nonce, reports[:1])
        with self.assertRaises(ValueError):
            verify_exchange(raw, inbound, nonce, [reports[0],dict(reports[1],b=0)])
        with self.assertRaises(ValueError):
            verify_exchange(raw, inbound, "87654321"+"0"*24, reports)


class DualServiceWireTests(unittest.TestCase):
    def test_incomplete_dual_service_capture_cannot_qualify(self):
        from secondary_wire import verify_service_wire, _packet
        from network_peer import STARTUP_MLD
        nonce = "12345678" + "0"*24
        with self.assertRaises(ValueError):
            verify_service_wire(b"", b"", {}, nonce)
        with self.assertRaises(ValueError):
            verify_service_wire(_packet(STARTUP_MLD), b"", {}, nonce)
        with self.assertRaises(ValueError):
            verify_service_wire(b"\x00", b"", {}, nonce)


class DualServiceRouteTests(unittest.TestCase):
    def test_actual_lookup_denials_and_transaction_order_are_required(self):
        from r03_verify import verify_dual_service_routes
        def event(sender, receiver, operation, seq):
            return dict(sender=sender, receiver=receiver, operation=operation, seq=seq)
        ipc = [event(109,108,42,1), event(102,101,16,2),
               event(102,109,48,3), event(102,109,49,4),
               event(109,108,40,5), event(109,108,41,6),
               event(102,109,50,7), event(102,109,52,8),
               event(102,101,17,10)]
        denied = [dict(slot=2, number=4, result=-13),
                  dict(slot=9, number=4, result=-13),
                  dict(slot=9, number=4, result=-13),
                  dict(slot=9, number=6, result=-9)]
        result = dict(seq=9)
        verify_dual_service_routes(ipc, denied, result)
        for i in range(len(denied)):
            with self.subTest(missing=i), self.assertRaises(ValueError):
                verify_dual_service_routes(ipc, denied[:i]+denied[i+1:], result)
        with self.assertRaises(ValueError):
            verify_dual_service_routes(ipc, [dict(e,number=3) if e["number"] == 4 else e
                                             for e in denied], result)
        with self.assertRaises(ValueError):
            verify_dual_service_routes(ipc+[event(102,108,40,6)], denied, result)
        with self.assertRaises(ValueError):
            verify_dual_service_routes(ipc[:-1]+[event(102,101,17,7)], denied, result)


class LivePeerRecoveryTests(unittest.TestCase):
    def test_peer_identity_survives_primary_generation_change(self):
        from r03_verify import verify_live_peer
        base = dict(nic_pid=108,nic_root=4096,nic_generation=1,service_pid=109,
                    service_root=8192,nic_pages=20,service_pages=12,dma_pages=32,
                    dma_sha256="a"*64,irq_count=0,binding_verified=True)
        rows = [dict(base,stage=i,primary_generation=g,primary_live=live)
                for i,g,live in ((0,1,True),(1,1,False),(2,2,True))]
        driver = dict(pid=108,root=4096)
        service = dict(pid=109,root=8192)
        verify_live_peer(rows,driver,service)
        for k,value in (("nic_root",12288),("service_pid",1109),("nic_generation",2),
                        ("dma_sha256","b"*64),("primary_live",True),("binding_verified",False)):
            with self.subTest(k=k), self.assertRaises(ValueError):
                verify_live_peer([rows[0],dict(rows[1],**{k:value}),rows[2]],driver,service)
        with self.assertRaises(ValueError):
            verify_live_peer(rows[::2],driver,service)


class StoragePeerRecoveryTests(unittest.TestCase):
    def test_storage_peer_cannot_change_identity_or_lose_progress(self):
        from r03_verify import verify_storage_peer
        base = dict(driver_pid=100,driver_root=4096,service_pid=101,service_root=8192,
                    generation=1,dma_pages=32,dma_sha256="a"*64,binding_verified=True)
        rows = [dict(base,stage=i,nic_retired=i>0,irq_count=n) for i,n in enumerate((10,10,33))]
        driver,service = dict(pid=100,root=4096),dict(pid=101,root=8192)
        verify_storage_peer(rows,driver,service)
        for k,value in (("driver_root",12288),("generation",2),("dma_sha256","b"*64),
                        ("binding_verified",False),("nic_retired",False),("irq_count",10)):
            with self.subTest(k=k), self.assertRaises(ValueError):
                verify_storage_peer([rows[0],rows[1],dict(rows[2],**{k:value})],driver,service)
        with self.assertRaises(ValueError):
            verify_storage_peer(rows[::2],driver,service)


class SecondaryDmaRetirementTests(unittest.TestCase):
    def test_requester_drain_and_revocation_are_bound(self):
        from r03_verify import verify_secondary_dma_fault
        fault = dict(seq=2,sid=48,iova=0x200000,reason=5,canary_preserved=True)
        drain = dict(seq=6,sid=48,generation=1,records=1,canary_preserved=True)
        checkpoints = [dict(seq=n) for n in (1,3,4,5,7)]
        self.assertEqual(verify_secondary_dma_fault([fault],[drain],*checkpoints),fault)
        for k,value in (("sid",40),("iova",0x10000000),("reason",0),("canary_preserved",False)):
            with self.subTest(k=k), self.assertRaises(ValueError):
                verify_secondary_dma_fault([dict(fault,**{k:value})],[drain],*checkpoints)
        for k,value in (("sid",40),("generation",2),("records",0),("seq",3),("canary_preserved",False)):
            with self.subTest(k=k), self.assertRaises(ValueError):
                verify_secondary_dma_fault([fault],[dict(drain,**{k:value})],*checkpoints)
        with self.assertRaises(ValueError):
            verify_secondary_dma_fault([fault],[],*checkpoints)


class SecondaryDmaWireArtifactTests(unittest.TestCase):
    def test_exact_zero_frame_is_negative_and_only_terminal_in_verified_profile(self):
        from secondary_wire import classify_service_guest
        from network_peer import STARTUP_MLD
        # Fixed observed valid guest ARP frame, not VM qualification evidence.
        arp = bytes.fromhex("ffffffffffff52540036900108060001080006040001525400369001c0000202000000000000c0000201000000000000000000000000000000000000")
        valid = [STARTUP_MLD, arp]
        parsed, count = classify_service_guest(valid+[bytes(60)], verified_dma_retirement=True)
        self.assertEqual([kind for kind,_ in parsed],
                         ["STARTUP_MLD_ARTIFACT","ARP_REQUEST","DMA_BLOCKED_ZERO_FRAME"])
        self.assertEqual(count,1)
        self.assertEqual(classify_service_guest(valid, verified_dma_retirement=True)[1],0)
        with self.assertRaises(ValueError):
            classify_service_guest(valid+[bytes(60)])
        for bad in (valid+[bytes(60),bytes(60)], [STARTUP_MLD,bytes(60),arp],
                    valid+[bytes(59)], valid+[bytes(61)], valid+[bytes(59)+b"\x01"]):
            with self.assertRaises(ValueError):
                classify_service_guest(bad, verified_dma_retirement=True)


class SecondaryRestartFenceTests(unittest.TestCase):
    def test_restart_needs_quiet_hardware_and_fresh_identity(self):
        from r03_verify import verify_nic_restart_receipts
        quiet = dict(seq=10,vector=66,generation=1,start_tick=20,tick=22,
                     quiet_ticks=1,drained=1,pba_clear=True,pending=False,in_service=False)
        restart = dict(seq=12,generation=2,fresh_pid=1108,preauthorized_budget=1,
                       old_grants_restored=False,primary_preserved=True)
        drained = [dict(seq=9,vector=66,generation=1,tick=21)]
        verify_nic_restart_receipts(quiet,restart,drained)
        for k,value in (("pba_clear",False),("pending",True),("quiet_ticks",0),("drained",2)):
            with self.assertRaises(ValueError):
                verify_nic_restart_receipts(dict(quiet,**{k:value}),restart,drained)
        for k,value in (("fresh_pid",108),("generation",1),("old_grants_restored",True),("primary_preserved",False)):
            with self.assertRaises(ValueError):
                verify_nic_restart_receipts(quiet,dict(restart,**{k:value}),drained)


class SecondaryRecoveryWaitTests(unittest.TestCase):
    def test_blocking_wait_requires_authenticated_recovery_and_timer_progress(self):
        from r03_verify import verify_nic_recovery_wait
        requested = dict(seq=10,tick=3)
        blocked = dict(seq=11,tick=3,slot=2,kind="NIC_RECOVERY")
        recovered = dict(seq=20,tick=5)
        wake = dict(seq=21,tick=6,slot=2,kind="NIC_RECOVERY")
        completion = dict(seq=30)
        verify_nic_recovery_wait([blocked],[wake],requested,recovered,completion)
        for bad in (dict(wake,seq=19),dict(wake,tick=3),dict(wake,tick=131),
                    dict(wake,slot=9),dict(wake,kind="NIC_RECOVERY_TIMEOUT")):
            with self.assertRaises(ValueError):
                verify_nic_recovery_wait([blocked],[bad],requested,recovered,completion)
        with self.assertRaises(ValueError):
            verify_nic_recovery_wait([], [wake], requested,recovered,completion)
        with self.assertRaises(ValueError):
            verify_nic_recovery_wait([blocked],[wake,wake],requested,recovered,completion)


class SecondaryDmaRestartTests(unittest.TestCase):
    def test_dma_restart_accepts_only_exact_pre_exchange_artifact(self):
        from secondary_wire import classify_service_guest
        from network_peer import STARTUP_MLD
        arp = bytes.fromhex("ffffffffffff52540036900108060001080006040001525400369001c0000202000000000000c0000201000000000000000000000000000000000000")
        for prefix in ([], [STARTUP_MLD]):
            parsed,count = classify_service_guest(prefix+[bytes(60),arp],verified_dma_restart=True)
            self.assertEqual(count,1)
            self.assertEqual(parsed[-2:], [("DMA_BLOCKED_ZERO_FRAME",b""),("ARP_REQUEST",b"")])
            self.assertEqual(classify_service_guest(prefix+[arp],verified_dma_restart=True)[1],0)
            for bad in (prefix+[arp,bytes(60)],prefix+[bytes(60),bytes(60),arp],
                        prefix+[bytes(59),arp],prefix+[bytes(61),arp],
                        prefix+[bytes(59)+b"\x01",arp]):
                with self.assertRaises(ValueError):
                    classify_service_guest(bad,verified_dma_restart=True)
        with self.assertRaises(ValueError):
            classify_service_guest([bytes(60),arp],verified_dma_retirement=True)
        with self.assertRaises(ValueError):
            classify_service_guest([bytes(60),arp],verified_dma_retirement=True,verified_dma_restart=True)

    def test_dma_drain_precedes_quiet_fence(self):
        from r03_verify import verify_dma_restart_fence
        drain,checkpoint,quiet = dict(seq=5),dict(seq=6),dict(seq=9)
        irq = dict(seq=8)
        verify_dma_restart_fence(drain,checkpoint,quiet,[irq])
        for bad in (dict(seq=6),dict(seq=10)):
            with self.assertRaises(ValueError):
                verify_dma_restart_fence(bad,checkpoint,quiet,[irq])
        with self.assertRaises(ValueError):
            verify_dma_restart_fence(drain,checkpoint,quiet,[dict(seq=4)])


if __name__ == "__main__":
    unittest.main()
