"""RMC handlers for the calls AC3 makes during login and Animus Synching.

Every handler returns (True, payload) for success or (False, error_code).
Calls I haven't decoded yet get 64 zero bytes: in Quazal's encoding that reads
as an empty value for nearly every type (0, empty list/map, false, ""), which
keeps the client moving instead of leaving outputs uninitialised.
"""
import animus
from common import log
from ddl import Reader, Writer
from kerberos import derive_key

QRESULT_OK = 0x00010001
RV_INVALID_USERNAME = 0x80030064

# Build stamp the client compares against Versioning's answer (string at 0x1E7BF58).
PROTOCOL_VERSION = "2012-07-10  11:34:42.80"

# Client-side constants: the Tracking account, and the password every PS3 account
# uses (set by JobSonyNPLogin alongside "DummySonyNP@quazal.com").
PASSWORDS = {"Tracking": "JaDe!"}
PSN_PASSWORD = "PS3NPDummyPwd"

# Protocol ids
AUTHENTICATION = 10
SECURE_CONNECTION = 11
UBI_ACCOUNT = 29
TRACKING = 36
LOCALIZATION = 39
SONY_NP = 83
KEEPALIVE = 71
VERSIONING = 100
TRACKING_EXT = 101
ANIMUS = 102
CUSTOM_AWARDS = 104
OVERLORD_NEWS = 5002
OVERLORD_CORE = 5003
OVERLORD_FRIENDS = 5005

EMPTY_LIST = Writer().u32(0).bytes()


class Services:
    def __init__(self, tickets, secure_url, store=None):
        self.tickets = tickets
        self.secure_url = secure_url
        self.store = store or animus.Store()
        self.pids = {}
        self.handlers = {
            (AUTHENTICATION, 1): self.login,
            (AUTHENTICATION, 3): self.request_ticket,
            (SECURE_CONNECTION, 1): self.register,
            (SECURE_CONNECTION, 4): self.register,
            (VERSIONING, 1): self.protocol_version,
            (ANIMUS, 1): self.animus_upload,
            (ANIMUS, 2): self.animus_fetch,
            (ANIMUS, 3): self.animus_clear,
            (ANIMUS, 4): self.animus_hide,
            (ANIMUS, 5): self.animus_pack,
            (ANIMUS, 6): self.animus_collect,
            (ANIMUS, 7): self.animus_reclaim,
            (LOCALIZATION, 2): self.set_locale,
            (SONY_NP, 2): self.empty_list,          # which PSN friends have Ubisoft accounts
            (OVERLORD_FRIENDS, 1): self.empty_list,
            (OVERLORD_CORE, 1): self.empty_list,    # settings map
            (TRACKING, 4): self.empty_list,         # tracking configuration map
            (CUSTOM_AWARDS, 3): self.empty_list,
            (UBI_ACCOUNT, 3): self.ubi_account,
        }

    def handle(self, client, proto, method, params):
        if proto == KEEPALIVE:
            return True, b""
        handler = self.handlers.get((proto, method))
        if handler is None:
            log("rmc", "unhandled proto %d method %d (%d bytes) -> empty reply" % (
                proto, method, len(params)))
            return True, bytes(64)
        return handler(client, Reader(params))


    def pid_for(self, user):
        if user not in self.pids:
            self.pids[user] = 0x1001 if user == "Tracking" else 0x2000 + len(self.pids)
        return self.pids[user]

    def user_of(self, client):
        if client.username:
            return client.username
        for user, pid in self.pids.items():
            if pid == client.pid:
                return user
        return "pid_%s" % client.pid

    @staticmethod
    def password_for(user):
        return PASSWORDS.get(user, PSN_PASSWORD)

    @staticmethod
    def display(user):
        return user if user in PASSWORDS else "<psn user>"

    def login(self, client, r):
        user = r.string()
        pid = self.pid_for(user)
        client.username, client.pid = user, pid
        client.user_key = derive_key(self.password_for(user), pid)
        ticket = self.tickets.issue(pid, client.user_key)

        w = Writer().u32(QRESULT_OK).u32(pid).buffer(ticket)
        w.string(self.secure_url).u32(0).string("")   # RVConnectionData
        w.string("")                                  # return message
        log("rmc", "login %s -> pid %#x" % (self.display(user), pid))
        return True, w.bytes()

    def request_ticket(self, client, r):
        source, target = r.u32(), r.u32()
        if client.user_key is None:
            user = next((u for u, p in self.pids.items() if p == source), None)
            if user is None:
                return False, RV_INVALID_USERNAME
            client.user_key = derive_key(self.password_for(user), source)
        ticket = self.tickets.issue(source, client.user_key)
        log("rmc", "ticket for pid %#x -> %#x" % (source, target))
        return True, Writer().u32(QRESULT_OK).buffer(ticket).bytes()

    def register(self, client, r):
        urls = [r.string() for _ in range(r.u32())]
        connection_id = 0x10000 + (client.pid or 0)
        public_url = urls[0] if urls else "prudp:/"
        return True, Writer().u32(QRESULT_OK).u32(connection_id).string(public_url).bytes()

    @staticmethod
    def ubi_account(client, r):
        # GetAccount -> (UbiAccount, bool exists). Zeros read as a blank account that
        # doesn't exist. Answering with an error instead stops the login sequence.
        return True, bytes(128)


    @staticmethod
    def protocol_version(client, r):
        return True, Writer().string(PROTOCOL_VERSION).bytes()

    @staticmethod
    def set_locale(client, r):
        log("rmc", "locale %s" % r.string())
        return True, b""

    @staticmethod
    def empty_list(client, r):
        return True, EMPTY_LIST


    def _player(self, client):
        user = self.user_of(client)
        return user, self.store.load(user)

    def animus_upload(self, client, r):
        upload = animus.parse_upload(r.data)
        if upload is None:
            log("rmc", "animus upload: could not parse %d bytes" % len(r.data))
            return True, b""
        user, player = self._player(client)
        player.sync(upload)
        self.store.save(user, player)
        log("rmc", "animus upload: %d packs" % len(player.packs))
        return True, b""

    def animus_fetch(self, client, r):
        user, player = self._player(client)
        if player.hide_missing():
            self.store.save(user, player)
        planted = sum(1 for p in player.packs.values() if p["planted"] is not None)
        log("rmc", "animus fetch: %d packs (%d planted), %d hidden for you, %d collected" % (
            len(player.packs), planted, len(player.hidden), len(player.collected)))
        return True, animus.fetch_response(player, user, client.pid or 0)

    def animus_pack(self, client, r):
        pack_id = r.u64()
        user, player = self._player(client)
        if player.discover(pack_id):
            player.hide_missing()
            self.store.save(user, player)
            log("rmc", "animus pack %#x: found (%d of %d pivots now)" % (
                pack_id, len(player.packs), len(animus.ALL_PACKS)))
        else:
            log("rmc", "animus pack %#x" % pack_id)
        return True, animus.pack_response(player, user, client.pid or 0, pack_id)

    def animus_hide(self, client, r):
        pack_id, world = r.u64(), r.u64()
        position = animus.parse_position(r)
        user, player = self._player(client)
        hide_id = player.hide(pack_id, world, position)
        self.store.save(user, player)
        log("rmc", "animus hide %#x at %s -> hide id %d" % (
            pack_id, [round(v, 1) for v in position], hide_id))
        return True, Writer().u32(hide_id).bytes()

    def animus_collect(self, client, r):
        pack_id = r.u64()
        user, player = self._player(client)
        player.collected.add(pack_id)
        self.store.save(user, player)
        log("rmc", "animus collect %#x" % pack_id)
        return True, b""

    def animus_reclaim(self, client, r):
        pack_id = r.u64()
        user, player = self._player(client)
        player.reclaim(pack_id)
        self.store.save(user, player)
        log("rmc", "animus reclaim %#x" % pack_id)
        return True, b""

    def animus_clear(self, client, r):
        hide_ids = {r.u32() for _ in range(min(r.u32(), animus.MAX_ITEMS))}
        user, player = self._player(client)
        claimed = player.clear(hide_ids)
        self.store.save(user, player)
        log("rmc", "animus clear %s" % sorted(hide_ids))
        for pack_id in claimed:
            log("rmc", "animus claimed %#x (%d of %d pivots now)" % (
                pack_id, len(player.packs), len(animus.ALL_PACKS)))
        return True, b""
