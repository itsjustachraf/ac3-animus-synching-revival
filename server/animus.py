"""Animus Synching data (AnimusDataCachingProtocol, id 102).

Packs are in-world entities, identified by the game's 64-bit object ids. The
player hides them at a position; each hidden pack gets a hide id from the
server. Layouts and behaviour come from scimitar_final.elf:

  method 1  Upload(List<u64> packs, List<List<float>> positions, u64 world)
  method 2  Fetch() -> List<AnimusDataPackCache>, List<AnimusDataPackCollectionItem>
  method 3  Clear(List<u32> hideIds)
  method 4  Hide(u64 pack, u64 world, List<u32> position) -> u32 hideId
  method 5  GetPack(u64 pack) -> AnimusDataPackCache
  method 6  Collect(u64 pack)
  method 7  Reclaim(u64 pack)

  AnimusDataPackCache (0xA3E6E0)
      u32 hideId | u64 packId | u32 ownerId | String ownerName | u32 secondsHidden | u8 state | u64 worldId | List<u32> position

  AnimusDataPackCollectionItem (0xA3EA10)
      u64 packId | u32 | u32 | bool decrypted

Upload always carries the packs' home positions, never where they are planted.
The planted spot only ever reaches the server through Hide. Clear does two jobs:
taking back the player's own plants, and claiming a pivot someone else hid, in
which case it carries that pivot's hide id. Collect is the Decrypt button.

The client keeps a local record per pack (0xA1F220). A cache whose ownerId
matches the player becomes one of "my" packs; anything else is shown as another
player's. For my packs, state 1 means "in the inventory" and any other value
means "planted". The game shows how long a pack has been hidden as
secondsHidden plus the time since it received the record (0xA104C8), so the
server has to remember when each pack was planted.

Finding a pivot: the player syncs a pivot object in the world (the progress bar),
the object switches to state 8 and the game asks GetPack about it (0x19E1568).
If the answer is one of the player's packs in the inventory, the object becomes
"acquired" and the game shows the found notification (0x19E62F0). So GetPack on
a pack the player doesn't have yet is the moment it's found. Answering with an
error makes the console drop the connection.
"""
import json
import os
import random
import re
import struct
import time

from common import ROOT
from ddl import Reader, Writer

MAX_ITEMS = 4096
STATE_HOME = 1
STATE_PLANTED = 2

# The game's twelve pivots, "Pack 0" to "Pack 11" in Bootstrap.forge.
ALL_PACKS = [
    0x15FF42798, 0x15FF4279B, 0x15FF4279E, 0x15FF427A1, 0x15FF427A4, 0x15FF427A7,
    0x1D69BD832, 0x1D69BD835, 0x1D69BD838, 0x1D69BD83B, 0x24C685582, 0x24C685584,
]

# Missing pivots get hidden under this owner. Any id that isn't the player's makes
# the game treat the pack as someone else's (record status 3) and scan for it.
FIRST_WORLD = 0x52202C4C       # the world the starter pivots and all test plants report
HIDER_ID = 0x1001
HIDER_NAME = "AnimusCloud"
# The game only fetches once per connection, so hide everything that's missing
# (as far as free spots allow).
HIDDEN_AT_ONCE = len(ALL_PACKS)

# Spots on FIRST_WORLD where a pivot was planted during testing. The player's own
# spots always come first; these fill in when there aren't enough, so a new player
# still gets every missing pivot on the first connect. (The starter pivots' home spots from
# Bootstrap.forge aren't used: one of them is inside a house you can't enter.)
HIDING_SPOTS = [
    [-109.5, 234.3, 1.1],
    [-123.5, 265.9, 1.1],
    [-99.5, 267.0, 0.8],
    [-524.4, 63.8, 3.7],
    [-13.2, 466.2, 1.1],
    [-225.2, -250.8, 24.9],
    [-230.3, 773.6, 1.0],
    [423.2, 26.5, 0.9],
    [95.8, -490.7, 0.9],
    [-48.017, 270.038, 1.189],
    [-77.091, 636.736, 9.823],
    [-134.4, 215.607, 2.124],
    [-71.722, 310.97, 1.055],
    [-111.768, 316.232, 0.978],
    [-108.162, 344.416, 1.08],
    [45.487, 292.889, 1.138],
    [156.352, 218.538, 1.47],
    [349.512, 84.56, 2.11],
    [-160.12, -188.22, 33.606],
    [-196.764, -181.167, 35.716],
    [264.156, 260.574, 1.187],
    [-49.573, 300.629, 0.85],
    [121.047, -380.087, 4.543],
    [-409.425, 34.863, 6.641],
]


def parse_upload(params):
    r = Reader(params)
    try:
        count = r.u32()
        if count > MAX_ITEMS:
            return None
        packs = [r.u64() for _ in range(count)]

        count = r.u32()
        if count > MAX_ITEMS:
            return None
        positions = []
        for _ in range(count):
            n = r.u32()
            positions.append([r.f32() for _ in range(n)])

        world = r.u64() if r.remaining() >= 8 else 0
    except Exception:
        return None
    return {"packs": packs, "positions": positions, "world": world}


def parse_position(r):
    """List<u32> holding raw floats."""
    count = r.u32()
    return [struct.unpack("<f", struct.pack("<I", r.u32()))[0] for _ in range(min(count, 16))]


class Player:
    """One player's Animus Synching state.

    packs: {pack id: {"home": [x, y, z], "home_world": id,
                      "planted": [x, y, z] or None, "planted_world": id, "hide_id": n}}
    Each pack keeps its own worlds: the game's "open map" uses them.
    """

    def __init__(self, data=None):
        data = data or {}
        self.world = data.get("world", 0)
        self.next_hide_id = data.get("next_hide_id", 1)
        self.packs = {int(k): self._normalise(v) for k, v in data.get("packs", {}).items()}
        self.collected = set(data.get("collected", []))
        self.hidden = {int(k): v for k, v in data.get("hidden", {}).items()}
        # Places the player has planted at, as [x, y, z, world]. Older saves
        # didn't store the world; all of those came from FIRST_WORLD.
        self.spots = [s if len(s) > 3 else list(s) + [FIRST_WORLD] for s in data.get("spots", [])]
        self.recent_spots = data.get("recent_spots", [])

    @staticmethod
    def _normalise(pack):
        if "home" in pack:
            return pack
        # Earlier versions stored a single position and gave every pack a hide id.
        return {"home": pack.get("position", []), "planted": None, "hide_id": 0}

    def to_json(self):
        return {
            "world": self.world,
            "next_hide_id": self.next_hide_id,
            "packs": {str(k): v for k, v in self.packs.items()},
            "collected": sorted(self.collected),
            "hidden": {str(k): v for k, v in self.hidden.items()},
            "spots": self.spots,
            "recent_spots": self.recent_spots,
        }

    def hide_missing(self):
        """Hide the pivots the player is missing. Returns True if anything changed."""
        if not self.world:
            # no upload yet, so we don't know which pivots are theirs
            return False
        changed = False
        for pack_id in list(self.hidden):
            if pack_id in self.packs:
                del self.hidden[pack_id]
                changed = True
        missing = [p for p in ALL_PACKS if p not in self.packs and p not in self.hidden]
        while missing and len(self.hidden) < HIDDEN_AT_ONCE:
            spot = self._free_spot()
            if spot is None:
                break
            pack_id = missing.pop(0)
            self.hidden[pack_id] = {"position": spot, "world": self.world,
                                    "hide_id": self.next_hide_id, "hidden_at": int(time.time())}
            self.next_hide_id += 1
            changed = True
        return changed

    def _free_spot(self):
        taken = [h["position"] for h in self.hidden.values()]
        taken += [p["planted"] for p in self.packs.values() if p["planted"]]
        def free(spots):
            return [s for s in spots
                    if s[2] >= 0                                    # below sea level: water
                    and all(_distance(s, t) > 10.0 for t in taken)]

        options = free([s[:3] for s in self.spots if not self.world or s[3] == self.world])
        if not options and self.world == FIRST_WORLD:
            options = free(HIDING_SPOTS)
        if not options:
            return None
        # avoid reusing the last few spots if there's a choice
        fresh = [s for s in options if all(_distance(s, r) > 10.0 for r in self.recent_spots)]
        spot = list(random.choice(fresh or options))
        self.recent_spots = (self.recent_spots + [spot])[-4:]
        return spot

    def remember_spot(self, position, world):
        if len(position) < 3:
            return
        same_world = [s for s in self.spots if s[3] == world]
        if all(_distance(position, s) > 10.0 for s in same_world):
            self.spots.append([round(v, 3) for v in position[:3]] + [world])

    def sync(self, upload):
        """Upload lists the player's packs with their home positions. Planted spots stay."""
        self.world = upload["world"]
        packs = {}
        for i, pack_id in enumerate(upload["packs"]):
            home = upload["positions"][i] if i < len(upload["positions"]) else []
            pack = self.packs.get(pack_id) or {"planted": None, "hide_id": 0}
            pack["home"] = home
            pack["home_world"] = upload["world"]
            packs[pack_id] = pack
        for pack_id, pack in self.packs.items():   # never lose a planted pack
            if pack_id not in packs and pack["planted"] is not None:
                packs[pack_id] = pack
        self.packs = packs

    def discover(self, pack_id):
        """A pivot the player just synced in the world becomes theirs."""
        if pack_id in self.packs:
            return False
        spot = self.hidden.pop(pack_id, None)
        # GetPack only carries the id; the next upload fills in the real home spot.
        home = list(spot["position"]) if spot else [0.0, 0.0, 0.0]
        self.packs[pack_id] = {"home": home, "home_world": self.world, "planted": None,
                               "hide_id": 0, "found_at": int(time.time())}
        return True

    def hide(self, pack_id, world, position):
        hide_id = self.next_hide_id
        self.next_hide_id += 1
        pack = self.packs.setdefault(pack_id, {"home": position, "home_world": world,
                                               "planted": None, "hide_id": 0})
        pack["planted"] = position
        pack["planted_world"] = world or self.world
        pack["hide_id"] = hide_id
        pack["planted_at"] = int(time.time())
        self.remember_spot(position, pack["planted_world"])
        if world:
            self.world = world
        return hide_id

    def _unplant(self, pack):
        pack["planted"] = None
        pack["hide_id"] = 0
        pack.pop("planted_at", None)
        pack.pop("planted_world", None)

    def reclaim(self, pack_id):
        if pack_id in self.packs:
            self._unplant(self.packs[pack_id])

    def clear(self, hide_ids):
        """Clear empties hiding spots. For the player's own plants that means taking
        them back; for someone else's it's how the game reports claiming that pivot.
        Returns the packs the player just claimed."""
        for pack in self.packs.values():
            if pack["hide_id"] and pack["hide_id"] in hide_ids:
                self._unplant(pack)
        claimed = [p for p, spot in self.hidden.items() if spot["hide_id"] in hide_ids]
        for pack_id in claimed:
            self.discover(pack_id)
        if claimed:
            self.hide_missing()
        return claimed


class Store:
    """Keeps each player's state in data/animus/<psn id>.json."""

    def __init__(self, root=None):
        self.dir = os.path.join(root or ROOT, "data", "animus")
        os.makedirs(self.dir, exist_ok=True)

    def _path(self, user):
        return os.path.join(self.dir, re.sub(r"[^A-Za-z0-9_.-]", "_", user) + ".json")

    def load(self, user):
        try:
            with open(self._path(user), encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return Player()
        if isinstance(data.get("packs"), list):     # first format: the raw upload
            player = Player()
            player.sync({"packs": data["packs"], "positions": data.get("positions", []),
                         "world": data.get("world", data.get("tail", 0))})
            return player
        return Player(data)

    def save(self, user, player):
        with open(self._path(user), "w", encoding="utf-8") as f:
            json.dump(player.to_json(), f, indent=1)


def _write_cache(w, player, pack_id, owner_id, owner_name):
    pack = player.packs[pack_id]
    planted = pack["planted"] is not None
    position = pack["planted"] if planted else pack["home"]
    world = pack.get("planted_world") if planted else pack.get("home_world")
    w.u32(pack["hide_id"])
    w.u64(pack_id)
    w.u32(owner_id)
    w.string(owner_name)
    # planted: time in the ground; in the inventory: time since it was found
    # (the decrypt wait counts from that)
    since = pack.get("planted_at") if planted else pack.get("found_at")
    w.u32(max(0, int(time.time()) - since) if since else 0)
    w.u8(STATE_PLANTED if planted else STATE_HOME)
    w.u64(world or player.world)
    w.u32(len(position))
    for value in position:
        w.f32(value)


def _distance(a, b):
    return sum((x - y) ** 2 for x, y in zip(a[:3], b[:3])) ** 0.5


def _write_hidden(w, player, pack_id):
    spot = player.hidden[pack_id]
    w.u32(spot["hide_id"])
    w.u64(pack_id)
    w.u32(HIDER_ID)
    w.string(HIDER_NAME)
    w.u32(max(0, int(time.time()) - spot["hidden_at"]))
    w.u8(STATE_PLANTED)
    w.u64(spot["world"] or player.world)
    w.u32(len(spot["position"]))
    for value in spot["position"]:
        w.f32(value)


def fetch_response(player, user, owner_id):
    w = Writer()
    w.u32(len(player.packs) + len(player.hidden))
    for pack_id in sorted(player.packs):
        _write_cache(w, player, pack_id, owner_id, user)
    for pack_id in sorted(player.hidden):
        _write_hidden(w, player, pack_id)
    w.u32(len(player.collected))
    for pack_id in sorted(player.collected):
        w.u64(pack_id).u32(0).u32(0).u8(1)
    return w.bytes()


def pack_response(player, user, owner_id, pack_id):
    """The cache for one of the player's packs."""
    w = Writer()
    _write_cache(w, player, pack_id, owner_id, user)
    return w.bytes()
