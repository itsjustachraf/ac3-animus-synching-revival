"""End-to-end check over loopback: plays the PS3's side of a full login and an
Animus Synching sync, using the same packet formats the game sends."""
import os
import socket
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "server"))
# keep test output out of the real log
os.environ.setdefault("PIVOTS_CAPTURE_DIR", tempfile.mkdtemp(prefix="pivots-test-"))

import animus  # noqa: E402
from ddl import Reader, Writer  # noqa: E402
from kerberos import TicketStore, derive_key, kerberos_decrypt, kerberos_encrypt  # noqa: E402
from prudp import (F_HAS_SIZE, F_NEED_ACK, F_RELIABLE, RC4, T_CONNECT, T_DATA, T_DISCONNECT, T_SYN,  # noqa: E402
                   Packet,
                   unwrap_payload, wrap_payload)
from rv_server import RvServer  # noqa: E402
from services import PROTOCOL_VERSION, Services  # noqa: E402

ACCESS_KEY = "cYoqGd4f"
KEY_SUM = sum(ACCESS_KEY.encode()) & 0xFF
STREAM_KEY = b"CD&ML"

# A real upload captured from the game: four packs with their positions.
UPLOAD = bytes.fromhex(
    "04000000" "9827f45f01000000" "a127f45f01000000" "3bd89bd601000000" "9b27f45f01000000"
    "04000000"
    "03000000" "65b98fc2b2f53c44fcfb743f"
    "03000000" "a846edc2a4107f43598b973f"
    "03000000" "c78a03c1238dce43282a883f"
    "03000000" "0d742942" "12d7bc43" "bd8e0041"
    "4c2c205200000000")


class FakeConsole:
    def __init__(self, port, vport=0x3F, sock=None):
        self.addr = ("127.0.0.1", port)
        self.vport = vport
        self.sock = sock or socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(3)
        self.seq = 1
        self.call = 1

    def _recv(self):
        data, _ = self.sock.recvfrom(65535)
        return Packet.parse(data, KEY_SUM)[0]

    def connect(self, payload=b""):
        syn = Packet()
        syn.src, syn.dst, syn.type, syn.flags = self.vport, 0x31, T_SYN, F_NEED_ACK
        self.sock.sendto(syn.build(KEY_SUM), self.addr)
        self.server_sig = self._recv().conn_sig

        con = Packet()
        con.src, con.dst, con.type = self.vport, 0x31, T_CONNECT
        con.flags = F_RELIABLE | F_NEED_ACK | (F_HAS_SIZE if payload else 0)
        con.session, con.signature, con.seq, con.conn_sig = 0x4F, self.server_sig, self.seq, 0x1234
        con.payload = wrap_payload(payload, RC4(STREAM_KEY)) if payload else b""
        self.sock.sendto(con.build(KEY_SUM), self.addr)
        self.seq += 1
        reply = self._recv()
        return unwrap_payload(reply.payload, RC4(STREAM_KEY))[0] if reply.payload else b""

    def disconnect(self):
        bye = Packet()
        bye.src, bye.dst, bye.type, bye.flags = self.vport, 0x31, T_DISCONNECT, F_RELIABLE | F_NEED_ACK
        bye.session, bye.signature, bye.seq = 0x4F, self.server_sig, self.seq
        self.sock.sendto(bye.build(KEY_SUM), self.addr)
        self.seq += 1

    def call_method(self, protocol, method, params=b""):
        if protocol >= 0x7F:
            header = struct.pack("<BHII", 0xFF, protocol, self.call, method)
        else:
            header = struct.pack("<BII", 0x80 | protocol, self.call, method)
        body = header + params
        self.call += 1

        data = Packet()
        data.src, data.dst, data.type, data.flags = self.vport, 0x31, T_DATA, F_RELIABLE | F_NEED_ACK
        data.session, data.signature, data.seq, data.fragment = 0x4F, self.server_sig, self.seq, 0
        data.payload = wrap_payload(struct.pack("<I", len(body)) + body, RC4(STREAM_KEY))
        self.sock.sendto(data.build(KEY_SUM), self.addr)
        self.seq += 1
        while True:
            p = self._recv()
            if p.dst != self.vport:
                continue
            if p.type == T_DATA and p.payload:
                message = unwrap_payload(p.payload, RC4(STREAM_KEY))[0]
                offset = 7 if message[4] == 0x7F else 5
                self.ok = message[offset] == 1
                return Reader(message[offset + 9:] if self.ok else message[offset + 1:])


class FlowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        tickets = TicketStore()
        services = Services(tickets, "prudps:/address=127.0.0.1;port=21901;CID=1;PID=2;sid=1;stream=3;type=2",
                            store=animus.Store(cls.tmp.name))
        RvServer("127.0.0.1", 21900, ACCESS_KEY, services).start()
        RvServer("127.0.0.1", 21901, ACCESS_KEY, services, secure=True, tickets=tickets).start()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_login_and_animus_sync(self):
        auth = FakeConsole(21900)
        auth.connect()
        name = "test_player"
        reply = auth.call_method(10, 1, Writer().string(name).bytes())
        self.assertEqual(reply.u32(), 0x00010001)
        pid = reply.u32()
        user_key = derive_key("PS3NPDummyPwd", pid)
        session, valid = kerberos_decrypt(user_key, reply.buffer())
        self.assertTrue(valid)

        reply = auth.call_method(10, 3, struct.pack("<II", pid, 2))
        self.assertEqual(reply.u32(), 0x00010001)
        session, valid = kerberos_decrypt(user_key, reply.buffer())
        self.assertTrue(valid)
        session_key, ticket = session[:16], session[24:]

        secure = FakeConsole(21901)
        check = kerberos_encrypt(session_key, struct.pack("<III", pid, 0, 0xAABBCCDD))
        answer = secure.connect(Writer().buffer(ticket).buffer(check).bytes())
        self.assertEqual(struct.unpack("<II", answer), (4, 0xAABBCCDE))

        reply = secure.call_method(11, 4, Writer().u32(1).string("prudp:/address=127.0.0.1").bytes())
        self.assertEqual(reply.u32(), 0x00010001)
        self.assertEqual(secure.call_method(100, 1).string(), PROTOCOL_VERSION)

        # Nothing is hidden before the game has uploaded the player's own pivots,
        # or one of their starting pivots could end up hidden.
        self.assertEqual(secure.call_method(102, 2).u32(), 0)
        secure.call_method(102, 1, UPLOAD)
        reply = secure.call_method(102, 2)
        self.assertGreater(reply.u32(), 4)        # the 4 uploaded plus hidden ones
        reply.u32()
        self.assertEqual(reply.u64(), 0x15FF42798)
        self.assertEqual(reply.u32(), pid)
        self.assertEqual(reply.string(), name)

        reply = secure.call_method(102, 5, struct.pack("<Q", 0x15FF427A1))
        reply.u32()
        self.assertEqual(reply.u64(), 0x15FF427A1)

        # Syncing a pivot the player doesn't own yet is how it's found: it must come
        # back as theirs, in the inventory (an error here disconnects the console).
        reply = secure.call_method(102, 5, struct.pack("<Q", 0x24C685582))
        self.assertTrue(secure.ok)
        reply.u32()
        self.assertEqual(reply.u64(), 0x24C685582)
        self.assertEqual(reply.u32(), pid)
        self.assertEqual(reply.string(), name)
        reply.u32()
        self.assertEqual(reply.u8(), 1)

        position = struct.pack("<3f", 10.0, 20.0, 1.5)
        hide = struct.pack("<QQI", 0x24C685582, 0x1234, 3) + position
        hide_id = secure.call_method(102, 4, hide).u32()
        self.assertGreater(hide_id, 0)
        reply = secure.call_method(102, 5, struct.pack("<Q", 0x24C685582))
        self.assertEqual(reply.u32(), hide_id)

        # Plant one of the uploaded packs, then log in again: the game re-uploads the
        # home positions, and the plant has to survive that.
        planted = struct.pack("<QQI", 0x1D69BD83B, 0x52202C4C, 3) + struct.pack("<3f", -9.8, 465.8, 1.2)
        planted_id = secure.call_method(102, 4, planted).u32()
        secure.call_method(102, 1, UPLOAD)
        caches = self.read_caches(secure.call_method(102, 2))
        hide, state, position, _ = caches[0x1D69BD83B]
        self.assertEqual((hide, state), (planted_id, 2))
        self.assertAlmostEqual(position[1], 465.8, places=3)
        self.assertEqual(caches[0x15FF427A1][:2], (0, 1))     # never planted: in inventory

        secure.call_method(102, 6, struct.pack("<Q", 0x1D69BD832))
        secure.call_method(102, 7, struct.pack("<Q", 0x15FF42798))
        secure.call_method(102, 3, struct.pack("<II", 1, hide_id))

        reply = secure.call_method(102, 2)
        caches = self.read_caches(reply)
        mine = {k: v for k, v in caches.items() if v[3] == pid}
        self.assertEqual(len(mine), 5)
        self.assertEqual(caches[0x15FF42798][:2], (0, 1))     # reclaimed
        self.assertEqual(caches[0x24C685582][:2], (0, 1))     # cleared by hide id
        self.assertEqual(caches[0x1D69BD83B][1], 2)           # still planted
        self.assertEqual(reply.u32(), 1)                      # one collected pack
        self.assertEqual(reply.u64(), 0x1D69BD832)

        # Someone else's pivot: planted, hidden by the server. Syncing it makes it
        # the player's, and the next missing pivot gets hidden in its place.
        hidden = sorted(k for k, v in caches.items() if v[3] == animus.HIDER_ID)
        self.assertTrue(hidden)
        self.assertEqual(caches[hidden[0]][1], 2)
        reply = secure.call_method(102, 5, struct.pack("<Q", hidden[0]))
        reply.u32(), reply.u64()
        self.assertEqual(reply.u32(), pid)
        caches = self.read_caches(secure.call_method(102, 2))
        self.assertEqual(caches[hidden[0]][3], pid)
        self.assertEqual(caches[hidden[0]][1], 1)
        now_hidden = [k for k, v in caches.items() if v[3] == animus.HIDER_ID]
        self.assertNotIn(hidden[0], now_hidden)
        self.assertTrue(now_hidden)

        # Claiming one in the world arrives as Clear with that spot's hide id.
        target = sorted(now_hidden)[0]
        secure.call_method(102, 3, struct.pack("<II", 1, caches[target][0]))
        caches = self.read_caches(secure.call_method(102, 2))
        self.assertEqual(caches[target][3], pid)
        self.assertEqual(caches[target][1], 1)
        self.assertNotIn(target, [k for k, v in caches.items() if v[3] == animus.HIDER_ID])

        self.assertEqual(secure.call_method(5003, 1).u32(), 0)

        auth.sock.close()
        secure.sock.close()

    @staticmethod
    def read_caches(reply):
        caches = {}
        for _ in range(reply.u32()):
            hide_id, pack = reply.u32(), reply.u64()
            owner = reply.u32()
            reply.string(), reply.u32()
            state = reply.u8()
            reply.u64()
            position = [reply.f32() for _ in range(reply.u32())]
            caches[pack] = (hide_id, state, position, owner)
        return caches

    def test_connections_sharing_a_socket(self):
        # The game's main and telemetry connections use one UDP socket and differ
        # only by PRUDP port. One of them leaving must not take the other down.
        main = FakeConsole(21900, vport=0x3F)
        main.connect()
        tracking = FakeConsole(21900, vport=0x3E, sock=main.sock)
        tracking.connect()
        tracking.disconnect()
        self.assertEqual(main.call_method(100, 1).string(), PROTOCOL_VERSION)
        main.sock.close()


if __name__ == "__main__":
    unittest.main()
