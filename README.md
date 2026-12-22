# AC3 Animus Synching Revival

A local server for Animus Synching (Pivots Info and the Map) in Assassin's Creed
III on PS3, so the single-player pivots work again, including the Head in the
Cloud trophy.

Ubisoft shut down the game's online services, so Animus Synching only says
*"The Ubisoft server is not available at this time"*. This runs those services on
your PC. The game logs in to it and you can plant pivots, track down hidden ones
with the green zone on the map, and claim them like before.

The game isn't patched and nothing changes on the console, so official firmware
is fine.

## Status

| Part | State |
|---|---|
| Online config, login, secure connection, version check | Working |
| Planting, reclaiming, plants and timers surviving restarts | Working |
| Hidden pivots, the green zone, claiming them | Working |
| Collecting all 12 pivots, Head in the Cloud | Working (unlocked in normal play) |
| Friends, Uplay rewards, news, stats, leaderboards | Answered with empty data for now |

Tested on the Asian release (BLJM60516, update 2.00). Other regions run
the same engine and will most likely work, but the server checks the game's build
string, so a different build could be turned away. I haven't been able to try
them yet.

## How the pivots work here

The game has twelve pivots. You start with four. Originally, the rest were ones
other players had planted around the world, and you found them by following the
shrinking green zone on the map.

Nobody else is online any more, so the server hides the pivots you're missing
itself, all of them at once, and they show up on the map when you connect. Claim
one and it's yours. Once you have all twelve, the game gives you Head in the Cloud.

The hiding spots are places where someone actually stood and planted a pivot, so
you can always reach them. Every spot where you plant one gets remembered, and
those are used first. Until you've planted in enough places, the server fills in
with a couple dozen spots from my own playthrough. If a pivot
ever lands somewhere you can't reach, open an issue with roughly where it was.

There's a bug in the game itself: when you plant from Pivots Info, you can't pick
the first pivot in its list. Choosing it plants a random one instead.

## How it works

A small Python program on your PC does three things:

1. DNS: when the PS3 looks up `onlineconfigservice.ubi.com`, it gets the PC's
   address instead. Every other lookup works as normal.
2. Config: it serves the game's online config, which tells AC3 to use the local
   servers instead of Ubisoft's.
3. Servers: it runs the Quazal Rendez-Vous services the game expects (login,
   secure connection and the Animus data caching protocol).

```
PS3 ──► Windows PC
          ├─ DNS for onlineconfigservice.ubi.com ─► this PC
          ├─ HTTP :80     online config
          ├─ UDP  :21005  authentication server
          └─ UDP  :21006  secure server
```

Everything else the PS3 does (PSN, store, other games) is left alone.

## Network setups

There are two ways to get the PS3's lookup to the PC.

**A. PS3 plugged into your router** (most people). Set the PS3's primary
DNS to your PC's address and run with `--dns-server`. The PC answers the Ubisoft
lookup itself and resolves everything else through its own connection.

```bat
START_PIVOTS.bat --dns-server --pc-ip 192.168.1.20
```

On the PS3: Settings → Network Settings → Internet Connection Settings → Custom,
leave IP on automatic, set DNS to manual with your PC's address as primary.
Give the PC a fixed address in your router so it doesn't change.

**B. PS3 getting its internet through the PC** (Windows Internet Connection
Sharing over Ethernet). Then the server catches the lookup on its way through,
and the PS3 can stay on fully automatic settings. This is the default:

```bat
START_PIVOTS.bat
```

It assumes the usual sharing addresses (PC `192.168.137.1`, PS3 `192.168.137.50`).
If yours differ:

```bat
START_PIVOTS.bat --ps3 192.168.137.20 --pc-ip 192.168.137.1
```

Use B if you can't or don't want to set a custom DNS on the PS3. It only touches
that one lookup and leaves the rest of the PS3's traffic alone.

## Requirements

- Windows 10 or 11
- Python 3.10 or newer
- Administrator rights (to catch the DNS lookup in setup B, or to use port 53 in setup A)
- Assassin's Creed III for PS3, signed in to PSN

## Getting started

```bat
pip install -r requirements.txt
```

1. Pick your network setup above.
2. Double-click `START_PIVOTS.bat` (or run it with your options) and accept the
   admin prompt. The first time, it adds firewall rules so devices on your local
   network can reach the PC on TCP 80 and UDP 21005-21006 (and UDP 53 for setup A).
3. Start AC3. The game connects on its own while the "Press Start" screen is up.
4. Load your save and open Animus Synching.

Start the server before the game. If you restart the server, restart the game
too, since it only asks for the pivot list once per connection.

## Your progress

Your pivots are saved in `data/animus/<PSN id>.json`. To start over, close the
server and delete that file (or move it somewhere as a backup). On the next
connect the game sends its four starter pivots and everything else gets hidden
again.

Logs go to `captures/`. Both folders stay on your machine and aren't committed.

## Project layout

```
server/       the servers (run pivots.py, or START_PIVOTS.bat)
config/       online config and DNS overrides sent to the game
tests/        a loopback test that plays the console's side of a full session
tools/        small reverse-engineering helpers used during development
docs/         notes on the protocol and the game's internals
```

To run the test:

```bat
python -m unittest discover -s tests
```

## Reverse-engineering notes

Everything here was worked out from my own copy of the game: packet captures
from my console and a lot of time in IDA. The details,
including packet layouts, the login flow, the Animus records and how a pivot
session plays out, are in [docs/ANALYSIS.md](docs/ANALYSIS.md).

## Disclaimer

This is a fan preservation project. It isn't affiliated with or endorsed by
Ubisoft or Sony. No game files are included. You need your own copy of the game.
Assassin's Creed is a trademark of Ubisoft Entertainment.

## License

[MIT](LICENSE)
