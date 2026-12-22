# How AC3's online side works

These are my notes from bringing Animus Synching back. Addresses refer to
`scimitar_final.elf` from the Asian release (BLJM60516, update 2.00).

## Getting online, step by step

### 1. Online config (HTTP)

```
GET /OnlineConfigService.svc/GetOnlineConfigPSN?onlineConfigID=...&target=client&psnTicket=...
Host: onlineconfigservice.ubi.com
```

The reply is a JSON array of `{"Name": ..., "Values": [...]}`. Ubisoft's server
still answers today, but with `[]`, and that's the whole reason the game says
the server is unavailable: it never learns where to log in.

The keys that matter:

| Key | Purpose |
|---|---|
| `SandboxUrlPS3` | Address of the authentication server |
| `SandboxUrlPrivPS3` | Same, for the private sandbox |
| `TrackingSandboxURLPS3` | Telemetry server |
| `ANIMUSSYNCHING_ENABLED` | Turns the feature on |
| `PassportKillSwitch` | Uplay Passport switch |
| `SKIP_AWARDS_SYNC`, `SKIP_FRIENDS_SYNC`, `SKIP_LOCAL_CODE_SYNC` | Let me skip steps of the post-login sequence |

### 2. PRUDP

This is the original Quazal flavour, not Nintendo's NEX fork. The type/flags
field is a single byte: type in the low 3 bits, flags in the upper 5.

```
src u8 | dst u8 | type+flags u8 | session u8 | signature u32 | seq u16
[SYN/CONNECT: conn signature u32] [DATA: fragment u8] [size u16 if flagged]
payload | checksum u8
```

- The access key is `cYoqGd4f`. The checksum is seeded with its byte sum (`0xE1`).
- The game connects to stream 3, port 1.
- Payloads are a compression byte (0, or zlib) plus the data, RC4'd with
  `CD&ML`. The RC4 state starts fresh for every packet, on the secure server too.

### 3. Logging in

1. **`Authentication.Login(username)`** on the authentication server. The
   username is the PSN online ID; Tracking logs in as `Tracking`.
2. The reply carries a Kerberos-style ticket. The client derives its key by
   running MD5 over the password `65000 + pid % 1024` times (the constants sit in
   an object at `0x26CE630`), then expects RC4 plus an HMAC-MD5.
3. **`Authentication.RequestTicket(pid, 2)`** asks for a ticket to the secure
   server. It decrypts to a 16-byte session key, the target pid, and an opaque
   ticket.
4. The client connects to the secure server and sends that ticket, plus a check
   value encrypted with the session key. The server proves it read the ticket by
   answering `u32 4, u32 check + 1`.
5. **`SecureConnection.Register` / `RegisterEx`** finishes the login.

Passwords are constants in the client:

| Account | Password | Where |
|---|---|---|
| `Tracking` | `JaDe!` | `0x1E9A728` |
| Any PSN account | `PS3NPDummyPwd` | Set in the `JobSonyNPLogin` constructor (`0x29AE40`), next to the auto-create email `DummySonyNP@quazal.com` |

### 4. After login

Right after login, the game runs through these, roughly in this order:

| Protocol | Id | What it wants |
|---|---|---|
| Overlord Core | 5003 | Settings map |
| Localization | 39 | Sets the locale |
| SonyNP | 83 | Which PSN friends have Ubisoft accounts |
| Overlord Friends | 5005 | Friends mapping |
| UbiAccountManagement | 29 | `GetAccount` → (UbiAccount, exists) |
| Versioning | 100 | A string that must equal `2012-07-10  11:34:42.80` |
| TrackingExtension | 101 | Telemetry |
| Overlord News | 5002 | News |
| Overlord Awards | 5006 | Award definitions (one call per award) |
| PlayerStats | 55 | Stats |
| AnimusDataCaching | 102 | Animus Synching data |
| CustomAwards | 104 | Award list |
| Keepalive | 71 | Once a minute |

Protocols numbered 5000 and up go out with the extended id form: `0x7F`
followed by a `u16`.

Two of these will break the login if you get them wrong. The Versioning string
is compared with `strcmp` in `0xA1E064`, and a mismatch shows up as "server not
available". For GetAccount, an error reply stops the whole sequence, while
zeros (a blank account that doesn't exist) let it carry on.

## Animus Synching (protocol 102)

### The twelve pivots

The game has exactly twelve pivots. Bootstrap.forge lists them as `AnimusDataPack`
objects named "Pack 0" to "Pack 11", followed by the home spots of the four you
start with:

| Pack | Id | | Pack | Id |
|---|---|---|---|---|
| 0 | `0x15FF42798` (starter) | | 6 | `0x1D69BD832` |
| 1 | `0x15FF4279B` (starter) | | 7 | `0x1D69BD835` |
| 2 | `0x15FF4279E` | | 8 | `0x1D69BD838` |
| 3 | `0x15FF427A1` (starter) | | 9 | `0x1D69BD83B` (starter) |
| 4 | `0x15FF427A4` | | 10 | `0x24C685582` |
| 5 | `0x15FF427A7` | | 11 | `0x24C685584` |

Each world forge has `Online_DataFragment*` templates carrying
`AnimusDataCacheCollectibleComponent`; the pivot objects in the world are
spawned from those, not placed in the map data.

### Methods

| Method | Call | What the game uses it for |
|---|---|---|
| 1 | Upload(`List<u64>` packs, `List<List<float>>` positions, `u64` world) | Right after connecting: the packs it owns and their home spots |
| 2 | Fetch() | Right after the upload: rebuilds its whole pivot list |
| 3 | Clear(`List<u32>` hide ids) | Taking your own plants back, and claiming someone else's pivot |
| 4 | Hide(`u64` pack, `u64` world, `List<u32>` position) → `u32` hide id | Planting a pivot where you stand |
| 5 | GetPack(`u64` pack) → cache | A pivot's progress bar completed: who owns it now |
| 6 | Collect(`u64` pack) | The Decrypt button (`ACHDecryptDataPack`) |
| 7 | Reclaim(`u64` pack) | Picking one of your own plants back up |

I worked these out from the job classes behind each call. Each job's
completion handler shows what the game changes in its local 64-byte pack record
(`0xA1A0F0` clear, `0xA1A408` hide, `0xA22E18` get, `0xA1A530` collect,
`0xA1A300` reclaim). The Fetch job is built by `0xA27474` and finished by
`0xA37BE0`.

### Records

```
AnimusDataPackCache (0xA3E6E0)
    u32 hideId | u64 packId | u32 ownerId | String ownerName
    u32 secondsHidden | u8 state | u64 worldId | List<u32> position (raw floats)

AnimusDataPackCollectionItem (0xA3EA10)
    u64 packId | u32 | u32 | bool decrypted
```

`0xA1F220` turns each cache into the game's local record:

- `ownerId` is yours and `state == 1`: status 1, in your inventory
- `ownerId` is yours, any other state: status 2, planted
- anyone else's: status 3, a pivot someone hid for you to find. The world object
  switches to "hidden" and its position is registered with the scanner, which
  draws the shrinking green zone on the map.

The game shows times as `secondsHidden` plus the time since it got the record
(`0xA104C8`), so the server has to remember when each pivot was planted, and when
each one was found (that's what the wait before decrypting runs from). For every
`CollectionItem` the game copies `decrypted` onto the matching record (`+0x35`).

### How a session goes

1. On connect the game sends Upload, then Fetch. That's the only Fetch of the
   session: the manager's update loop only fetches when its "loaded" flag is
   clear, and nothing clears it again until the next connect. So everything the
   player should be able to find has to be in that first answer.
2. Planting sends Hide with the exact spot where the player stands.
3. Walking up to someone else's pivot and claiming it sends Clear with that
   pivot's hide id. The pivot becomes the player's.
4. A pivot object whose progress bar fills goes to state 8 and the game asks
   GetPack about it (`0x19E1568`). If the answer says it's the player's, they get
   the "found" popup. Answering with an error drops the connection.
5. `0x19E1418` checks whether every pivot in the world is the player's. When it
   is, the game marks the feature complete; in my run "Head in the Cloud"
   unlocked right after, once a short dialogue played in Pivots Info. The trophy is
   decided by the game, not the server.

### Without other players

Originally the pivots you hunted were ones other players had planted. With
nobody else around, the server hides the ones the player is missing under a
second owner (`AnimusCloud`), all at once:

- Spots are places where a pivot was planted, since someone was standing there.
  Every Hide position the player sends is remembered with its world and used
  first; when none of those is free, 24 built-in spots from my own playthrough
  fill in (`HIDING_SPOTS`, only on that world). They're picked at random, never within 10 m of one of the player's own planted pivots,
  and the last few used are skipped when there's a choice.
- The starter pivots' home spots from Bootstrap aren't used. Pack 3's
  (-118.6, 255.1) is inside a house that can't be entered.
- Nothing is hidden before the first Upload, or a starter pivot could end up
  hidden.

### Pivot selection quirk

`ACHHideDataPack(index)` only plants the chosen pivot when the index is greater
than 0 (`0x1B51300`, `ble cr6`). With 0 it picks a random available pivot
(`0x19E11F8`, LCG `x * 1664525 + 1013904223`). Indices start at 0, so the first
pivot in the world list can't be planted on purpose. That's in the game itself,
and the server can't work around it.

### Gotchas

- If Fetch comes back empty, the client uploads again, over and over.
- Sending the upload bytes back as the Fetch answer makes the game build garbage
  packs, and it crashes on the main menu.
- Before the server sent `state` 2 for planted pivots, every plant fell back
  into the inventory on the next connect.
- A secondsHidden of 0 restarts every progress bar and timer on reconnect.

## Still to do

- Decode `UbiAccount`, the Overlord awards (5001, 5006), news and PlayerStats
  (55) calls, which are currently answered with empty data.
- Leaderboards: the old rankings are gone with Ubisoft's servers, but the game
  could be given new ones.
- Try the other regions.
