"""
RF4 Bite Alarm
==============
Watches Russian Fishing 4 traffic (whatever server rf4_x64.exe uses) and alerts when the server
sends the big unprompted "fish arrived" frame while your bait is in the water.

Rule (from captures 01-11):
  armed     : I send CAST (126B)
  disarmed  : I send REEL IN / LANDED (108B), HOOK (96B) or ROD RESET (49B)
  bite      : while armed, a server MSG frame >= 600B that is not exactly 524B
              (524B = periodic world push), not within 1.5 s of the cast
              (first cast at a new spot gets a big 1355B spot-data reply)

Sizes are whole frames (4B length field + payload), reassembled from the TCP
stream - not raw TCP segment sizes.

Usage:
  python rf4_bite_alarm.py                 -> UI
  python rf4_bite_alarm.py --replay a.pcapng b.pcapng   -> test on captures, no UI
"""

import collections
import ctypes
import json
import os
import queue
import re
import struct
import sys
import threading
import time

from fish_names_en import FISH_NAMES_EN

# Run as the built exe (PyInstaller) or as this .py. The exe carries its own files (icon, lake
# list, bell, starting tables) in RES_DIR and keeps everything it writes in DATA_DIR, so an
# update can never touch settings / orders / logs. As a .py both are this folder, as before.
FROZEN = getattr(sys, "frozen", False)
_HERE = os.path.dirname(os.path.abspath(sys.executable if FROZEN else __file__))
RES_DIR = getattr(sys, "_MEIPASS", _HERE)
DATA_DIR = os.path.join(os.environ.get("LOCALAPPDATA", _HERE), "RF4BiteAlarm") if FROZEN else _HERE
os.makedirs(DATA_DIR, exist_ok=True)
LOG_DIR = os.path.join(DATA_DIR, "logs")    # app.log, sessions, self-test output
os.makedirs(LOG_DIR, exist_ok=True)
if FROZEN:
    SELF_CMD = [sys.executable]
else:                                       # as a .py: pythonw.exe, so no console window opens
    _pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    SELF_CMD = [_pyw if os.path.exists(_pyw) else sys.executable, os.path.abspath(__file__)]
if FROZEN:
    # copies this exe starts of itself (overlay on/off, exit watcher, restart, update) are
    # their own app, not a child of this one: without this the exe refuses to start them
    # ("Security validation failure: failed to obtain executable path for parent process")
    os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
try:
    from _build_info import APP_VERSION   # written by the GitHub build
except ImportError:
    APP_VERSION = 0
UPDATE_REPO = "Billkatir/russian-fishing-4-bite-alarm"   # public: updates need no token


def latest_release():
    """Newest release in the repo -> (number, {asset name: download url}), or None.
    Releases are tagged v<N> and carry RF4BiteAlarm.exe"""
    import requests
    r = requests.get(f"https://api.github.com/repos/{UPDATE_REPO}/releases/latest", timeout=20,
                     headers={"Accept": "application/vnd.github+json"})
    if r.status_code == 404:                      # no release yet
        return None
    r.raise_for_status()
    rel = r.json()
    return int(rel["tag_name"].lstrip("v")), {a["name"]: a["browser_download_url"] for a in rel["assets"]}


def download_asset(url):
    """A release file (GitHub answers with a redirect to the file itself)"""
    import requests
    r = requests.get(url, timeout=120)
    r.raise_for_status()
    return r.content


def update_exe(url, log):
    """Swap the running exe for the new one and start it. Windows lets a running exe be
    renamed, not overwritten: old -> .old (deleted on the next start), new in its place"""
    exe = sys.executable
    data = download_asset(url)
    if len(data) < 1_000_000:
        raise ValueError(f"download too small ({len(data)} B)")
    with open(exe + ".new", "wb") as f:
        f.write(data)
    if os.path.exists(exe + ".old"):
        os.remove(exe + ".old")
    os.rename(exe, exe + ".old")
    try:
        os.rename(exe + ".new", exe)
    except OSError:
        os.rename(exe + ".old", exe)                # put the running one back: never no exe
        raise
    log("App updated - restarting")
    start_self()


NPCAP_URL = "https://npcap.com/dist/npcap-1.80.exe"    # fallback if the site can't be read


def npcap_url():
    """Current installer named on npcap.com (old versions can disappear), else NPCAP_URL"""
    import re, requests
    try:
        page = requests.get("https://npcap.com/", timeout=20).text
        found = sorted(set(re.findall(r"dist/npcap-([0-9.]+)\.exe", page)),
                       key=lambda v: [int(x) for x in v.split(".") if x.isdigit()])
        if found:
            return f"https://npcap.com/dist/npcap-{found[-1]}.exe"
    except Exception:
        pass
    return NPCAP_URL


def npcap_installed():
    return os.path.exists(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                                       "System32", "Npcap", "wpcap.dll"))


def install_npcap(log):
    """Npcap (packet capture driver) can't ship inside the exe: fetch the official installer
    and open it. Windows asks Yes, then Next / Install. Returns when it's closed"""
    import requests, tempfile
    log("Npcap is needed to see the game's packets - downloading the installer...")
    path = os.path.join(tempfile.gettempdir(), "npcap-setup.exe")
    r = requests.get(npcap_url(), timeout=120)
    r.raise_for_status()
    with open(path, "wb") as f:
        f.write(r.content)
    log("Npcap installer open - click Yes, then Next / I Agree / Install")
    ctypes.windll.shell32.ShellExecuteW(None, "runas", path, None, None, 1)   # asks for admin
    for _ in range(300):                  # up to 10 min to click through it
        if npcap_installed():
            log("Npcap installed")
            return True
        time.sleep(2)
    return False


APP_LOG = os.path.join(LOG_DIR, "app.log")


def app_log(line):
    """Everything the Events box shows also goes to LOG_DIR/app.log (kept under ~1 MB):
    what happened on another PC can be read afterwards"""
    try:
        if os.path.exists(APP_LOG) and os.path.getsize(APP_LOG) > 1_000_000:
            os.replace(APP_LOG, APP_LOG + ".1")
        with open(APP_LOG, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d ") + line + "\n")
    except OSError:
        pass


def ocr_engine():
    """Windows text reader for the game's English text: an English one if installed (a Greek
    Windows would otherwise read it with the Greek one), else whatever the profile gives"""
    from winsdk.windows.globalization import Language
    from winsdk.windows.media.ocr import OcrEngine
    langs = [l.language_tag for l in OcrEngine.available_recognizer_languages]
    english = sorted((t for t in langs if t.lower().startswith("en")), key=lambda t: t.lower() != "en-us")
    if english:
        return OcrEngine.try_create_from_language(Language(english[0]))
    engine = OcrEngine.try_create_from_user_profile_languages()
    if engine is None:
        raise RuntimeError("no Windows text recognition language installed")
    return engine


def english_ocr_installed():
    from winsdk.windows.media.ocr import OcrEngine
    return any(l.language_tag.lower().startswith("en") for l in OcrEngine.available_recognizer_languages)


def selftest_ocr():
    """On a worker thread, as the app does: on the main thread (COM set up by pywin32) the
    reader's answer never arrives"""
    box = {}

    def work():
        try:
            _selftest_ocr()
        except Exception as e:
            box["err"] = e
    th = threading.Thread(target=work, daemon=True)
    th.start()
    th.join(30)
    if th.is_alive():
        raise RuntimeError("text reader hung")
    if "err" in box:
        raise box["err"]


def _selftest_ocr():
    """The Windows text reader really reads: draw a fish name, read it back"""
    from PIL import Image, ImageDraw, ImageFont
    im = Image.new("RGB", (640, 120), "black")
    try:
        font = ImageFont.truetype("arial.ttf", 56)
    except OSError:
        font = ImageFont.load_default()
    ImageDraw.Draw(im).text((20, 25), "Common Roach", fill="white", font=font)
    path = os.path.join(LOG_DIR, "selftest_ocr.png")
    im.save(path)
    name, _ = read_catch_screen_crop(path)
    os.remove(path)
    if "roach" not in name.lower():
        raise RuntimeError(f"read {name!r}")


def read_catch_screen_crop(path):
    """read_catch_screen on a whole small image (the self-test picture)"""
    import asyncio, io
    from PIL import Image
    from winsdk.windows.media.ocr import OcrEngine
    from winsdk.windows.graphics.imaging import BitmapDecoder
    from winsdk.windows.storage.streams import InMemoryRandomAccessStream, DataWriter

    async def ocr(im):
        buf = io.BytesIO()
        im.save(buf, "PNG")
        stream = InMemoryRandomAccessStream()
        writer = DataWriter(stream)
        writer.write_bytes(buf.getvalue())
        await writer.store_async()
        stream.seek(0)
        bitmap = await (await BitmapDecoder.create_async(stream)).get_software_bitmap_async()
        result = await ocr_engine().recognize_async(bitmap)
        return [line.text for line in result.lines]
    lines = asyncio.run(ocr(Image.open(path)))
    return (lines[0] if lines else ""), ""


def selftest_adapters():
    """Npcap answers through scapy: the network adapters it can capture on"""
    from scapy.all import conf
    names = [i.description for i in conf.ifaces.values()]
    if not names:
        raise RuntimeError("no adapters (Npcap missing?)")


def selftest_hud():
    """The HUD finder works in this build (numpy + the shield picture): put the shield picture
    into a dark 1536x864 frame at 76 %, where the 73 % HUD has it, and find it again"""
    from PIL import Image
    frame = Image.new("RGB", (1536, 864), (30, 20, 20))
    icon = Image.open(SHIELD_TPL).convert("RGB")
    side = round(33 * 0.76 * 864 / 1080)
    frame.paste(icon.resize((side, side), Image.LANCZOS), (902, 819))
    found = locate_hud(frame)
    if not found:
        raise RuntimeError("shield not found")
    x0 = found["shield"][0] * 1536 / 1920
    if abs(x0 - 903) > 3:
        raise RuntimeError(f"found at x {x0:.0f}, not ~903")


def selftest_capture():
    """Packets really arrive: listen on the default adapter (TCP 443, like the app's filter
    style) while fetching a page, as the app listens to the game server"""
    import requests
    from scapy.all import AsyncSniffer, conf
    seen = []
    s = AsyncSniffer(filter="tcp port 443", store=False, iface=conf.iface,
                     prn=lambda p: seen.append(1))
    s.start()
    time.sleep(1.0)
    try:
        requests.get("https://api.github.com", timeout=10)
    except Exception:
        pass
    time.sleep(1.5)
    s.stop()
    if not seen:
        raise RuntimeError("no packets captured")


def start_self(*args):
    """Start a fresh copy of this app (exe or .py) on its own, no console window. It waits
    for this one to close first (the single-copy check at start retries for 8 s)"""
    import subprocess
    subprocess.Popen(SELF_CMD + list(args), close_fds=True, stdin=-3, stdout=-3, stderr=-3,
                     creationflags=0x00000008 | 0x00000200)   # DETACHED_PROCESS | NEW_PROCESS_GROUP


def seed_data():
    """First start of the exe: copy the starting tables it carries into DATA_DIR"""
    import shutil
    for name in ("species_table.json", "learned_rods.json"):
        src, dst = os.path.join(RES_DIR, name), os.path.join(DATA_DIR, name)
        if os.path.exists(src) and not os.path.exists(dst):
            shutil.copyfile(src, dst)

# The server port is assigned per login (9578 one day, 9437 the next), so the app asks
# Windows which server rf4_x64.exe is connected to instead of hard-coding it.
GAME_EXE = "rf4_x64.exe"
BITE_MIN_SIZE = 600
BITE_MAX_SIZE = 5000        # bites seen 657-2384B; a 517750B server push is not a fish
IGNORE_SIZES = {524}
CAST_REPLY_WINDOW = 1.5
REPLY_WINDOW = 0.8          # server replies arrive 0.07-0.3 s after my request(s)
ME_NO_REPLY = {78, 163}     # my msgs the server only ACKs; repeated ones (line updates) are learned
STREAM_REPLY_WINDOW = 0.3  # a server msg this soon after a repeated msg of mine is its reply
SERVER_EVENT_SIZES = (95, 112)   # routine server events (97-110B seen), never a reply; real small
                                 # replies are 140-156B (to my 37B msgs) or 62-84B
STREAM_WINDOW = 10.0        # a msg size I send 3+ times in 10 s is a stream, not a request
# My cast msg changes size with the rod (124/126/127/129B seen; line updates 141/142B too),
# while hook 96B / reel-in 108B / fish gone 93B / rod ready 49B stay the same. So a cast is
# recognised by sequence, not size: rod ready (49B) -> within 30 s a msg of any size that
# the server answers with a big spot-data reply (423 / 1276 / 1391B) -> confirmed when my PC
# then starts its line updates (same size twice within 3 s) -> that msg was the cast, and its
# size is remembered. Rod pod actions (54/81B) also get big replies but no line updates.
CAST_SIZE_RANGE = (100, 400)   # casts seen: 124-129B; rod pod actions (54/81B) and 37B are not
LINE_SIZE_RANGE = (120, 200)   # line updates seen: 141-144B
CAST_REPLY_MIN = 400
CAST_AFTER_READY = 30.0
CAST_CONFIRM_WINDOW = 8.0   # line updates can pause for seconds right after a cast
RODS_FILE = os.path.join(DATA_DIR, "learned_rods.json")
# No "strike now" message exists on the network: small server events (85-110B) come once
# every ~40 s with or without a fish, and F5 strike marks had only routine traffic before
# them. The strike timing is inside the encrypted bite message, played out by the client.
# Global hotkeys (work while the game has focus). RF4 already uses F1, F9 (HUD), F12, B...
MARK_HOTKEY = 0x77          # F8: press in-game when the float actually dips
OVERLAY_HOTKEY = 0x79       # F10: switch between full window and the small overlay
LEFT_HOTKEY = 0x76          # F7: fish left (backup if the 93B "fish gone" msg is missed)
MUTE_HOTKEY = 0x7A          # F11: mute on/off
STRIKE_HOTKEY = 0x74        # F5: "strike now" moment, as I judge it on screen
# Fight: the server sends a fight tick every 2.0 s (562B / 1272B seen), and after a real
# landing a catch-data frame (1275-2222B) that is not a tick size. No ticks for
# FIGHT_SILENCE, or a reel-in with no catch data within CATCH_WAIT = fish lost.
FIGHT_SILENCE = 5.0
LINE_OUT_COUNT = 3          # this many line updates within LINE_OUT_WINDOW s while IDLE -> line is out
LINE_OUT_WINDOW = 5.0
CATCH_WAIT = 1.5
CATCH_MIN_SIZE = 900
CATCH_SHOT_DELAY = 0.3      # s after the catch data: the catch screen (species/weight) is up
CATCH_SHOT_TRIES = 8        # still fading in: retry ~0.3 s apart
CATCH_HOLD = 3.0            # max s that Space/Ctrl are held back so the card stays up
# turn  2,880 
ME_CAST = 126
ME_REEL = 108
ME_HOOK = 96
ME_ROD_READY = 49
# My PC sends 93B when the fish lets go: seen 6/6 times a fish left or escaped
# (incl. 1.8 s / 2.3 s before my "fish left" key presses), never in a landed fight or a quiet wait.
ME_FISH_GONE = 93

IDLE, IN_WATER, BITE, FIGHT = "IDLE", "IN_WATER", "BITE", "FIGHT"


# --------------------------------------------------------------------------
# Stream reassembly + frame parsing
# --------------------------------------------------------------------------

class StreamParser:
    """Reassembles one TCP direction and splits it into game frames.
    Frame: [4B len LE][1B type 00=msg 01=ack][2B seq][6B zero][payload],
    total size = len + 4. A 4-byte zero frame is a PING."""

    MASK = 0xFFFFFFFF

    GAP_TIMEOUT = 0.5       # a packet missing from the capture: skip it after this long

    def __init__(self):
        self.buf = bytearray()
        self.next_seq = None
        self.pending = {}
        self.gap_since = None
        self.resync = True        # True when the buffer may start mid-frame (start / after a gap)
        self.last_msg_seq = None  # game msg counter (bytes 5-6, little endian, +1 per msg)


    def _plausible(self, buf, length):
        """After a gap, random payload bytes can look like a header (once claiming a 1 MB
        frame and swallowing 26 s of traffic). Accept only an ACK or the next msg number."""
        if buf[4] == 1:
            return length == 9
        if self.last_msg_seq is None:
            return length < 20000
        return 1 <= (int.from_bytes(buf[5:7], "little") - self.last_msg_seq) & 0xFFFF <= 64

    def feed(self, seq, data, t=0.0):
        if not data:
            return []
        if self.next_seq is None:
            self.next_seq = seq
        ahead = (seq - self.next_seq) & self.MASK
        if ahead >= 0x80000000:                       # retransmit / overlap
            back = (self.next_seq - seq) & self.MASK
            if back >= len(data):
                return []
            data, seq = data[back:], self.next_seq
        elif ahead > 0:                               # out of order, hold it
            self.pending[seq] = data
            if self.gap_since is None:
                self.gap_since = t
            # gap not filled in time (packet dropped by the capture): skip past it, else
            # everything after it is held back and e.g. my hook is seen 40 s late
            if t - self.gap_since > self.GAP_TIMEOUT or len(self.pending) > 64:
                first = min(self.pending, key=lambda s: (s - self.next_seq) & self.MASK)
                self.buf.clear()
                self.next_seq = first
                self.gap_since = None
                self.resync = True
                return self._drain_pending()
            return []
        self.gap_since = None
        self.buf += data
        self.next_seq = (seq + len(data)) & self.MASK
        return self._drain_pending()

    def _drain_pending(self):
        while self.next_seq in self.pending:
            d = self.pending.pop(self.next_seq)
            self.buf += d
            self.next_seq = (self.next_seq + len(d)) & self.MASK
        return self._frames()

    def _frames(self):
        out = []
        buf = self.buf
        while len(buf) >= 4:
            length = struct.unpack_from("<I", buf)[0]
            if length == 0:
                if self.resync:
                    del buf[0]
                    continue
                out.append(("ping", 4, bytes(4)))
                del buf[:4]
                continue
            if len(buf) < 13:
                break
            if (length > 1_000_000 or buf[4] not in (0, 1) or any(buf[7:13])
                    or (self.resync and not self._plausible(buf, length))):
                del buf[0]                            # mid-frame start: scan for a header
                continue
            if len(buf) < length + 4:
                break
            if buf[4] == 0:
                self.last_msg_seq = int.from_bytes(buf[5:7], "little")
            self.resync = False
            out.append(("ack" if buf[4] == 1 else "msg", length + 4, bytes(buf[:length + 4])))
            del buf[:length + 4]
        return out


# --------------------------------------------------------------------------
# Bite detector (state machine)
# --------------------------------------------------------------------------

class BiteDetector:
    def __init__(self, emit, rods_file=None):
        self.emit = emit          # emit(kind, **data)
        self.state = IDLE
        self.cast_t = None
        self.bite_t = None
        self.fight_tick_t = 0.0
        self.tick_sizes = {}
        self.landing_t = None
        self.reply_due = collections.deque()   # (t, size) of my requests awaiting a reply
        self.cast_sizes = {ME_CAST}   # grows as new rods are seen
        self.recent = collections.deque()
        self.line_sizes = {141}       # my line update sizes (141B; more learned at casts)
        self.answered = set()         # repeated msg sizes the server answers (265B every ~5 s -> 411/1522B)
        self.last_stream = None       # (t, size) of my last repeated msg, until a reply shows up
        self.idle_lines = collections.deque()   # line updates seen while IDLE (line is out after all)
        self.line_out_t = 0.0         # last "line_out" emitted
        self.ready_t = None           # last rod ready (49B)
        self.pending_cast = None      # (t, size, {size: last_t}) waiting for line updates
        self.rods_file = rods_file
        if rods_file:
            import json
            try:
                with open(rods_file, encoding="utf-8") as f:
                    known = json.load(f)
                # drop anything an older version learned wrongly (54/81B rod pod, 37B event reply)
                self.cast_sizes |= {s for s in known.get("cast", [])
                                    if CAST_SIZE_RANGE[0] <= s <= CAST_SIZE_RANGE[1]}
                self.line_sizes |= {s for s in known.get("line", [])
                                    if LINE_SIZE_RANGE[0] <= s <= LINE_SIZE_RANGE[1]}
            except (OSError, ValueError):
                pass

    def _save_rods(self):
        if not self.rods_file:
            return
        import json
        try:
            with open(self.rods_file, "w", encoding="utf-8") as f:
                json.dump({"cast": sorted(self.cast_sizes), "line": sorted(self.line_sizes)}, f)
        except OSError:
            pass

    def _is_stream(self, size, t):
        """Sent repeatedly over time (like line updates ~1/s), not in one burst."""
        while self.recent and t - self.recent[0][0] > STREAM_WINDOW:
            self.recent.popleft()
        repeats = sum(1 for ts, s in self.recent if s == size and t - ts > 0.3)
        self.recent.append((t, size))
        return size in self.line_sizes or (repeats >= 2 and size not in self.answered)

    def _could_be_cast(self, req, due):
        return (CAST_SIZE_RANGE[0] <= req <= CAST_SIZE_RANGE[1]
                and req not in self.line_sizes
                and req not in (ME_HOOK, ME_REEL, ME_FISH_GONE, ME_ROD_READY)
                and self.ready_t is not None and 0 <= due - self.ready_t <= CAST_AFTER_READY
                and (self.cast_t is None or self.cast_t < self.ready_t))

    def _cast(self, t):
        self.cast_t = t
        self.bite_t = None
        self.emit("cast", t=t)
        self._set(IN_WATER, t)

    def _set(self, state, t):
        if state != self.state:
            self.state = state
            self.idle_lines.clear()
            self.emit("state", state=state, t=t)

    def check_timeout(self, t):
        if self.pending_cast and t - self.pending_cast[0] > CAST_CONFIRM_WINDOW:
            self.pending_cast = None              # no line updates followed: not a cast
        if self.state == FIGHT:
            if self.landing_t is not None and t - self.landing_t > CATCH_WAIT:
                self.emit("lost", t=t, why="reeled in, but no catch data came")
                self._set(IDLE, t)
            elif self.landing_t is None and t - self.fight_tick_t > FIGHT_SILENCE:
                self.emit("lost", t=t, why=f"fight ticks stopped for {FIGHT_SILENCE:.0f} s")
                self._set(IDLE, t)

    def fish_left(self, t):
        if self.state == BITE:
            self.emit("left", t=t, since=t - self.bite_t)
            self._set(IN_WATER, t)

    def arm_manually(self, t):
        self.cast_t = t - CAST_REPLY_WINDOW
        self.emit("log", text="Marked bait as already in the water", t=t)
        self._set(IN_WATER, t)

    def on_frame(self, from_server, kind, size, t):
        if kind != "msg":
            return
        if not from_server:
            if self.pending_cast:
                ct, req, seen = self.pending_cast
                if t - ct <= CAST_CONFIRM_WINDOW:
                    # a line update followed (a still float may send only one in 8 s): it was a cast
                    if size == req or size in ME_NO_REPLY or not LINE_SIZE_RANGE[0] <= size <= LINE_SIZE_RANGE[1]:
                        pass                          # a repeated action / status is not a line update
                    elif t - ct > 0.3:
                        self.pending_cast = None
                        self.cast_sizes.add(req)
                        self.line_sizes.add(size)
                        self._save_rods()
                        self.emit("log", text=f"New rod: cast is {req}B - learned", t=t)
                        self._cast(ct)
                    else:
                        seen.setdefault(size, t)
                else:
                    self.pending_cast = None
            stream = self._is_stream(size, t)
            # line updates while IDLE: the line is out (float in the water or hanging) although
            # the rod looks reeled in. Never seen after a landing or a reel-in; after a lost fish
            # and when the app starts mid-cast it is
            if size in self.line_sizes and self.state == IDLE:
                self.idle_lines.append(t)
                while t - self.idle_lines[0] > LINE_OUT_WINDOW:
                    self.idle_lines.popleft()
                if len(self.idle_lines) >= LINE_OUT_COUNT and t - self.line_out_t >= LINE_OUT_WINDOW:
                    self.line_out_t = t
                    self.emit("line_out", t=t)
            if stream and size not in self.line_sizes and size not in ME_NO_REPLY:
                self.last_stream = (t, size)
            if size not in ME_NO_REPLY and not stream and size != ME_FISH_GONE:
                self.reply_due.append((t, size))
            if size == ME_FISH_GONE and self.state == BITE:
                self.emit("left", t=t, since=t - self.bite_t)
                self._set(IN_WATER, t)
            elif size == ME_FISH_GONE and self.state == FIGHT and self.landing_t is None:
                self.emit("lost", t=t, why="fish got off the hook")
                self._set(IDLE, t)
            elif size in self.cast_sizes and size not in self.line_sizes and self.state != FIGHT:
                self._cast(t)                         # can't cast with a fish on
            elif size == ME_HOOK and self.state in (IN_WATER, BITE):
                delay = t - self.bite_t if self.bite_t else None
                if self.state == IN_WATER and self.bite_t:
                    self.emit("log", text=f"Hooked after F7 - fish was still there {delay:.1f} s after bite", t=t)
                self.emit("hook", t=t, delay=delay)
                self.fight_tick_t, self.tick_sizes, self.landing_t = t, {}, None
                self._set(FIGHT, t)
            elif size == ME_REEL and self.state == FIGHT:
                if self.landing_t is None:
                    self.landing_t = t                # landed or lost: decided by catch data
            elif size == ME_REEL:
                self.emit("log", text="Reeled in", t=t)
                self.ready_t = t                      # line fully in = ready to cast (a jig rod sends
                self.idle_lines.clear()               # only this, no separate rod-ready message)
                self._set(IDLE, t)
            elif size == ME_ROD_READY and self.state != FIGHT:
                self.ready_t = t
                self.idle_lines.clear()
                self._set(IDLE, t)
            return

        if self.state == FIGHT:
            if self.landing_t is not None and size >= CATCH_MIN_SIZE and self.tick_sizes.get(size, 0) < 2:
                self.landing_t = None
                self.emit("landed", t=t, size=size)
                self._set(IDLE, t)
            elif size >= 400:
                self.tick_sizes[size] = self.tick_sizes.get(size, 0) + 1
                self.fight_tick_t = t
            return

        # each of my requests gets one reply, which is not a bite (7978B reply to a 32B
        # request; ~20 x 1160B replies when a menu sent ~20 requests at once)
        while self.reply_due and t - self.reply_due[0][0] >= REPLY_WINDOW:
            self.reply_due.popleft()
        # a routine server event landing between my request and its reply is not the reply:
        # it used to use up the slot, so the real 1159B reply looked like a bite
        event = SERVER_EVENT_SIZES[0] <= size <= SERVER_EVENT_SIZES[1]
        # a msg I repeat (so not queued as a request above) that the server answers right away
        # is a request after all: from now on its size is queued like any other
        if self.last_stream and not event and t - self.last_stream[0] <= STREAM_REPLY_WINDOW:
            self.answered.add(self.last_stream[1])
            self.last_stream = None
            if size >= BITE_MIN_SIZE:
                self.emit("log", text=f"Big server frame {size}B = reply to my repeated msg, ignored", t=t)
            return
        if self.reply_due and not event:
            due, req = self.reply_due.popleft()
            if size >= CAST_REPLY_MIN and self.cast_t != due and self._could_be_cast(req, due):
                # maybe a cast from a rod I haven't seen: confirm by the line updates
                self.pending_cast = (due, req, {})
            elif size >= BITE_MIN_SIZE:
                self.emit("log", text=f"Big server frame {size}B = reply to my request, ignored", t=t)
            return

        if BITE_MIN_SIZE <= size <= BITE_MAX_SIZE and size not in IGNORE_SIZES:
            if self.state in (IN_WATER, BITE) and t - self.cast_t > CAST_REPLY_WINDOW:
                self.bite_t = t
                self.emit("bite", t=t, size=size, wait=t - self.cast_t)
                self._set(BITE, t)
            elif self.state != FIGHT:
                self.emit("log", text=f"Big server frame {size}B ignored (state {self.state})", t=t)


class Engine:
    """Feeds scapy packets through the parsers into the detector."""

    def __init__(self, emit, frame_log=None, game_port=None, rods_file=None):
        self.detector = BiteDetector(emit, rods_file)
        self.parsers = {}
        self.frame_log = frame_log          # frame_log(from_server, kind, size, t, data)
        self.packet_log = None              # packet_log(pkt)
        self.game_port = game_port          # None = guess from the first packet (replays)
        self.last_t = self.last_wall = None # newest packet time / when it was read

    def reset(self):
        self.parsers.clear()

    def packet(self, pkt):
        from scapy.layers.inet import IP, TCP
        if TCP not in pkt or IP not in pkt:
            return
        tcp = pkt[TCP]
        if self.game_port is None:
            if 80 in (tcp.sport, tcp.dport) or 443 in (tcp.sport, tcp.dport):
                return
            self.game_port = min(tcp.sport, tcp.dport)   # server port < my ephemeral port
        from_server = tcp.sport == self.game_port
        if not from_server and tcp.dport != self.game_port:
            return
        if self.packet_log:
            self.packet_log(pkt)
        key = (pkt[IP].src, tcp.sport, pkt[IP].dst, tcp.dport)
        if tcp.flags & 0x02:                          # SYN: new connection
            self.parsers.pop(key, None)
            return
        # trim Ethernet padding (short packets are padded to 60B and scapy counts it as data)
        # (big outgoing packets handed to the network card for splitting - "large send
        # offload" - are captured with IP length 0: then keep the whole payload)
        ip = pkt[IP]
        payload = bytes(tcp.payload)
        if ip.len:
            payload = payload[:max(ip.len - ip.ihl * 4 - tcp.dataofs * 4, 0)]
        if not payload:
            return
        parser = self.parsers.setdefault(key, StreamParser())
        t = float(pkt.time)
        self.last_t, self.last_wall = t, time.time()
        self.detector.check_timeout(t)
        for kind, size, data in parser.feed(tcp.seq, payload, t):
            if self.frame_log:
                self.frame_log(from_server, kind, size, t, data)
            self.detector.on_frame(from_server, kind, size, t)


# --------------------------------------------------------------------------
# Game data: the server's messages, decrypted (protocol from github.com/OpenFisherCommunity/
# rf4_server_simulator). A new connection starts with the game sending
#   01 <reconnect 00/01> <u32 len> <login token>        (plain)
# the server answers a 36 B greeting, then every data frame's payload ([u32 len][u8 type][u64 id])
# is RC4 with the token as key, one unbroken keystream per direction. So it only works when the
# capture saw the connection open: start the app before the game. A missed packet breaks the
# keystream for good (until the next login) - then the bite code guess is used, as before.
# --------------------------------------------------------------------------

class RC4:
    def __init__(self, key):
        s, j = list(range(256)), 0
        for i in range(256):
            j = (j + s[i] + key[i % len(key)]) & 255
            s[i], s[j] = s[j], s[i]
        self.s, self.i, self.j = s, 0, 0

    def crypt(self, data):
        s, i, j, out = self.s, self.i, self.j, bytearray(len(data))
        for k, c in enumerate(data):
            i = (i + 1) & 255
            j = (j + s[i]) & 255
            s[i], s[j] = s[j], s[i]
            out[k] = c ^ s[(s[i] + s[j]) & 255]
        self.i, self.j = i, j
        return bytes(out)


FISH_GRADES = {1: "small", 2: "medium", 3: "big", 4: "TROPHY"}
GRADE_COLOUR = {1: "#e6edf3", 2: "#79c0ff", 3: "#f0883e", 4: "#ffd33d"}   # overlay fish name


def fish_objects(plain):
    """Fish objects (type 27) in a decrypted message:
    01 1b000000 | guid 16 | u8 len + species key | u8 grade | f32 length m | u32 weight g"""
    out, k = [], 0
    while (k := plain.find(b"\x01\x1b\x00\x00\x00", k)) >= 0:
        q = k + 5 + 16
        try:
            n = plain[q]
            key = plain[q + 1:q + 1 + n].decode("ascii")
            grade = plain[q + 1 + n]
            length, weight = struct.unpack_from("<fI", plain, q + 2 + n)
            if key and re.fullmatch(r"[a-z0-9._\-]+", key) and 1 <= grade <= 4 and 0 < weight < 10_000_000:
                out.append({"key": key, "grade": grade, "weight": weight, "length": round(length, 3)})
        except (IndexError, struct.error, UnicodeDecodeError):
            pass
        k += 1
    return out


# Message names by (main, sub), from the simulator's handlers (d.Register) - the game's requests
MSG_NAMES = {
    (1, 1): "game version", (1, 2): "game time", (1, 4): "game configs",
    (1, 5): "game configs version", (1, 7): "no reply", (1, 10): "dynamic sonar", (1, 12): "place",
    (1, 13): "enter map", (1, 14): "travel", (1, 15): "no reply", (1, 18): "bool true",
    (3, 1): "profile", (3, 2): "fish stats", (3, 3): "achievements", (3, 7): "check ticket",
    (3, 9): "position report", (3, 10): "boat use", (3, 11): "campfire start",
    (3, 13): "kitchen eat", (3, 14): "tackle aid", (3, 15): "tackle aid",
    (3, 16): "player rewards", (3, 17): "fish trophies", (3, 18): "player warnings",
    (3, 20): "change name", (3, 21): "change region", (3, 23): "verify email",
    (3, 30): "rig sync backpack", (3, 31): "rig sync rig", (3, 33): "buy house tx",
    (3, 37): "place buyout", (3, 38): "place trip tx", (3, 40): "dynamic reward entry",
    (3, 41): "dynamic equipped items", (4, 1): "item count", (4, 4): "item guids",
    (4, 5): "item details", (4, 6): "item move", (4, 7): "item remove", (4, 8): "item use",
    (4, 9): "item set flag", (4, 10): "item set slot", (5, 1): "skills get", (5, 2): "skill learn",
    (5, 3): "skill reset", (5, 4): "skill reset all", (6, 1): "competition list",
    (6, 2): "competition load", (6, 3): "competition results", (6, 4): "competition create",
    (6, 5): "competition change", (6, 6): "competition kick", (6, 7): "competition join",
    (6, 8): "competition leave", (6, 9): "competition change team", (6, 10): "competition ready",
    (6, 11): "competition no reply", (6, 12): "competition start",
    (6, 13): "competition test create", (6, 14): "competition test join", (9, 1): "craft",
    (9, 3): "craft mine", (9, 4): "craft cost", (9, 5): "craft templates",
    (9, 6): "craft add template", (9, 7): "craft delete template", (11, 1): "shortcut snapshot",
    (11, 2): "shortcut bind", (11, 3): "shortcut unbind", (12, 1): "hand throw groundbait",
    (13, 1): "handitem set comp", (13, 2): "handitem remove comp", (13, 3): "handitem remove all",
    (13, 4): "handitem prepare", (13, 5): "dynamic handitem throw",
    (13, 6): "dynamic rig snapshot", (13, 7): "handitem set dist", (14, 1): "cast prepare",
    (14, 2): "cast", (14, 3): "fishing fall", (14, 4): "fishing end", (14, 5): "fishing keep",
    (14, 6): "fishing release", (14, 7): "fishing step", (14, 8): "fishing load",
    (14, 9): "fishing pull", (14, 10): "fishing gen", (14, 11): "fishing hooked",
    (14, 12): "fishing left", (15, 1): "lure set comp", (15, 2): "lure remove comp",
    (16, 1): "reel set comp", (16, 2): "reel remove comp", (17, 1): "rig set type",
    (17, 2): "rod set comp", (17, 3): "rod remove comp", (17, 4): "rig remove all",
    (17, 5): "set quivertip", (17, 6): "rig bait mount", (17, 7): "rod take", (17, 8): "rod put",
    (17, 9): "dynamic rod break", (17, 10): "rod cut line", (17, 11): "dynamic rig snapshot",
    (17, 12): "rod set depth", (17, 13): "rod set clip", (17, 14): "rod set drag",
    (17, 15): "rod set speed", (18, 1): "rod pod set slot", (18, 2): "rod pod set master",
    (19, 1): "mail send message", (19, 2): "mail send item", (19, 3): "mail accept",
    (19, 4): "mail accept all", (19, 5): "mail info", (19, 6): "mail list", (19, 7): "mail get",
    (19, 8): "mail remove", (19, 9): "mail remove all", (20, 1): "market rate",
    (20, 2): "market sell", (20, 3): "market lots", (20, 4): "market sell offer",
    (21, 1): "workshop list", (21, 2): "workshop diag", (21, 3): "workshop preview",
    (21, 4): "workshop order", (21, 5): "workshop redeem", (22, 1): "store list",
    (22, 2): "store buy", (22, 3): "store buy", (22, 4): "store return", (22, 5): "store boats",
    (22, 6): "store atmquery", (23, 1): "store real list", (24, 1): "social move",
    (24, 2): "social current", (24, 3): "social current", (24, 4): "social members",
    (24, 10): "social public", (24, 12): "u32 arr empty", (24, 18): "social user profile",
    (24, 19): "social user card", (24, 21): "social absolute records",
    (24, 22): "social record fish", (24, 24): "social named fish", (25, 1): "world snapshot",
    (25, 2): "world snapshot", (25, 4): "world snapshot", (25, 5): "world snapshot",
    (25, 6): "u64 zero", (27, 1): "trading card sell", (27, 2): "trading card add",
    (27, 3): "trading card remove", (27, 4): "trading card laminate", (28, 1): "environment",
    (28, 2): "fog",
}
# Pushes: messages the server sends on its own
PUSH_NAMES = {(2, 1): "profile", (2, 2): "keepalive", (2, 4): "skill tree", (2, 8): "achievement",
              (3, 3): "achievement state", (4, 21): "items removed", (4, 22): "items changed",
              (14, 14): "FISH BITE", (14, 15): "fish left", (19, 10): "new mail", (24, 27): "chat"}


def msg_strings(plain, least=4, most=12):
    """Readable text in a message (names, keys, chat): ASCII runs of `least`+ chars"""
    found = re.findall(rb"[\x20-\x7e]{%d,}" % least, plain)
    out = [s.decode("ascii") for s in found[:most]]
    return out + [f"... +{len(found) - most}"] if len(found) > most else out


class GameDecoder:
    """Fed every TCP packet (but web). Finds the game's login, then decrypts both sides of that
    connection: emits ("fish", {key, grade, weight, length, t}) for each bite (14/14), and
    ("msg", {t, from_server, marker, call_id, main, sub, name, plain}) for every message.
    The game's side is plain up to its <hermes> frame, then RC4 with the same token."""

    GREETING = 36
    GAP_TIMEOUT = 3.0          # a missing segment not filled this long: keystream lost

    def __init__(self, emit):
        self.emit = emit
        self.conns = {}        # (src, sport, dst, dport) -> stream state, one per direction

    @staticmethod
    def _stream(token, from_server, skip, shared):
        return {"rc4": RC4(token), "next": None, "skip": skip, "buf": bytearray(), "pending": {},
                "gap_t": None, "dead": False, "from_server": from_server, "plain": not from_server,
                "shared": shared}

    def packet(self, pkt):
        from scapy.layers.inet import IP, TCP
        if TCP not in pkt or IP not in pkt:
            return
        ip, tcp = pkt[IP], pkt[TCP]
        data = bytes(tcp.payload)
        if ip.len:
            data = data[:max(ip.len - ip.ihl * 4 - tcp.dataofs * 4, 0)]
        if not data:
            return
        t = float(pkt.time)
        key = (ip.src, tcp.sport, ip.dst, tcp.dport)
        if len(data) > 6 and data[0] == 1 and data[1] in (0, 1):
            n = struct.unpack_from("<I", data, 2)[0]
            token = data[6:6 + n]
            if n == len(token) and token.count(b"|") >= 3:      # the game logging in
                srv = (ip.dst, tcp.dport, ip.src, tcp.sport)
                if data[1]:
                    self.conns.pop(srv, None)
                    self.conns.pop(key, None)
                    self.emit("log", text="Game data: reconnect - can't follow it. Alarm app must be running before RF4 starts")
                    return
                shared = {"calls": {}}                  # call_id -> name of my request
                me = self._stream(token, False, 0, shared)
                self.conns = {srv: self._stream(token, True, self.GREETING, shared), key: me}
                self.emit("log", text=f"Game data: login seen ({ip.dst}:{tcp.dport}) - reading exact fish")
                self.emit("live", on=True)
                me["next"] = (tcp.seq + 6 + n) & 0xFFFFFFFF
                if data[6 + n:]:                        # frames right behind the login
                    self._feed(me, me["next"], data[6 + n:], t)
                return
        c = self.conns.get(key)
        if not c or c["dead"]:
            return
        if c["next"] is None:
            c["next"] = tcp.seq                        # the first server packet: the greeting
        self._feed(c, tcp.seq, data, t)

    def _feed(self, c, seq, data, t):
        M = 0xFFFFFFFF
        ahead = (seq - c["next"]) & M
        if ahead >= 0x80000000:                        # retransmit / overlap
            back = (c["next"] - seq) & M
            if back >= len(data):
                return
            data, seq = data[back:], c["next"]
        elif ahead:
            c["pending"][seq] = data
            c["gap_t"] = c["gap_t"] or t
            if t - c["gap_t"] > self.GAP_TIMEOUT or len(c["pending"]) > 200:
                self._lost(c, "a packet was missed")
            return
        c["buf"] += data
        c["next"] = (seq + len(data)) & M
        while c["next"] in c["pending"]:
            d = c["pending"].pop(c["next"])
            c["buf"] += d
            c["next"] = (c["next"] + len(d)) & M
        c["gap_t"] = None if not c["pending"] else c["gap_t"]
        self._frames(c, t)

    def _frames(self, c, t):
        buf = c["buf"]
        if c["skip"]:
            k = min(c["skip"], len(buf))
            del buf[:k]
            c["skip"] -= k
        while len(buf) >= 4:
            ln = struct.unpack_from("<I", buf)[0]
            if ln == 0:
                del buf[:4]
                continue
            size = 5 if ln == 1 else 4 + ln
            if ln > 50_000_000:
                return self._lost(c, "bad frame length")
            if len(buf) < size:
                return
            typ, payload = buf[4], bytes(buf[13:size]) if ln >= 9 else b""
            del buf[:size]
            if typ != 0 or not payload:
                continue
            if c["plain"]:                             # the game's setup frames, up to <hermes>
                c["plain"] = b"<hermes>" not in payload
                continue
            plain = c["rc4"].crypt(payload)
            # 01 + i32 marker: -1 push/request, -2 answer, other small negatives seen too (a
            # 35 B answer to "item use" at a cast) - a broken keystream gives random bytes here
            if len(plain) < 9 or plain[0] != 1 or plain[2:5] != b"\xff\xff\xff" or plain[1] == 0:
                return self._lost(c, "message didn't decrypt")
            self._message(c, plain, t)

    def _message(self, c, plain, t):
        marker, call_id = struct.unpack_from("<iI", plain, 1)
        calls, srv = c["shared"]["calls"], c["from_server"]
        main = sub = None
        if marker == -1 and len(plain) >= 11:
            main, sub = plain[9], plain[10]
            name = (PUSH_NAMES if srv else MSG_NAMES).get((main, sub)) or MSG_NAMES.get((main, sub), "?")
            if not srv:
                calls[call_id] = name
                if len(calls) > 500:                   # answers come in a second; drop the oldest
                    del calls[next(iter(calls))]
        else:                                          # -2: the answer to a request with this call id
            name = calls.pop(call_id, "?") if srv else "?"
            if marker != -2:                           # other answers (errors?): keep the marker visible
                name = f"{name} [marker {marker}]"
        self.emit("msg", t=t, from_server=srv, marker=marker, call_id=call_id, main=main, sub=sub,
                  name=name, plain=plain)
        if srv and (main, sub) == (14, 14):            # bite
            for f in fish_objects(plain):
                self.emit("fish", t=t, **f)

    def _lost(self, c, why):
        c["dead"] = True
        c["buf"].clear()
        c["pending"].clear()
        if not c["from_server"]:                       # only the message log needs the game's side
            self.emit("log", text=f"Game data: my side lost ({why}) - server messages still read")
            self.emit("my_side", on=False)
            return
        self.emit("log", text=f"Game data lost ({why}). Alarm app must be running before RF4 starts")
        self.emit("live", on=False)


# --------------------------------------------------------------------------
# Session logging: sessions/<date_time>/ capture.pcapng + frames.txt + events.csv
# --------------------------------------------------------------------------

ME_NOTES = {78: "routine status", 49: "rod ready / reset", 126: "CAST", 141: "line/bait update",
            121: "rod move / twitch", 108: "reel in / landed", 96: "HOOK", 163: "fight tick",
            66: "close catch screen", 37: "small msg (reply to event / rod action)",
            54: "rod stand?", 93: "FISH GONE (left / got off)", 75: "fight input? (drag/reel)",
            32: "request? (big reply)"}
SRV_NOTES = {77: "world tick", 67: "reply: rod ready", 423: "reply: cast accepted", 493: "reply: reel in",
             167: "reply: HOOK accepted", 114: "reply: HOOK accepted", 562: "fight tick",
             1272: "fight tick", 524: "world push", 45: "reply: rod action", 683: "reply: reel in (empty)"}


def frame_note(from_server, size):
    if not from_server:
        return ME_NOTES.get(size, "? unknown")
    if size in SRV_NOTES:
        return SRV_NOTES[size]
    if 85 <= size <= 110:
        return "server event"
    if 135 <= size <= 155:
        return "server event data"
    if 165 <= size <= 175:
        return "reply: catch screen closed?"
    if size >= BITE_MIN_SIZE:
        return "BIG (bite / catch result?)"
    return "? unknown"


class SessionLog:
    def __init__(self, base_dir):
        import csv, os
        self.dir = os.path.join(LOG_DIR, "sessions", time.strftime("%Y-%m-%d_%H-%M-%S"))
        os.makedirs(self.dir, exist_ok=True)
        self.t0 = time.time()
        self.frames = open(os.path.join(self.dir, "frames.txt"), "w", encoding="utf-8")
        self.frames.write("RF4 session log  started " + time.strftime("%Y-%m-%d %H:%M:%S") + "\n")
        self.frames.write(f"{'clock':<14}{'rel(s)':>9}  {'dir':<7}{'bytes':>6}  {'type':<5}{'seq':<6}"
                          f"{'note':<42}hex\n")
        self._events_file = open(os.path.join(self.dir, "events.csv"), "w", newline="")
        self.events = csv.writer(self._events_file)
        self.events.writerow(["clock", "rel_s", "event", "size", "s_since_bite"])
        self.pcap = None
        try:
            from scapy.utils import PcapNgWriter
            self.pcap = PcapNgWriter(os.path.join(self.dir, "capture.pcapng"))
        except Exception:
            pass
        self.lines = 0
        self._shield_file = None
        self._messages = None

    def shield(self, t, bite_t, info):
        """One shield reading during a bite -> shield.csv"""
        import csv, os
        if not self._shield_file:
            self._shield_file = open(os.path.join(self.dir, "shield.csv"), "w", newline="")
            self._shield = csv.writer(self._shield_file)
            self._shield.writerow(["clock", "s_since_bite", "look", "top_colour", "top_share",
                                   "avg_colour", "noted_colour", "broken_reads"])
        self._shield.writerow([self.clock(t), f"{t - bite_t:.2f}" if bite_t else "", info["look"],
                               info["top"], f"{info['top_share']:.2f}", info["avg"],
                               info["base"], info["broken_reads"]])
        self._shield_file.flush()

    @staticmethod
    def clock(t):
        return time.strftime("%H:%M:%S", time.localtime(t)) + f".{int(t % 1 * 1000):03d}"

    def packet(self, pkt):
        if self.pcap:
            self.pcap.write(pkt)

    def frame(self, from_server, kind, size, t, data):
        d = "<- SRV" if from_server else "ME ->"
        seq = data[5:7].hex() if kind != "ping" else ""
        note = frame_note(from_server, size) if kind == "msg" else ("receipt" if kind == "ack" else "keepalive")
        self.frames.write(f"{self.clock(t):<14}{t - self.t0:9.3f}  {d:<7}{size:>6}  {kind.upper():<5}{seq:<6}"
                          f"{note:<42}{data.hex()}\n")
        self.lines += 1
        if self.lines % 20 == 0:
            self.flush()

    def message(self, t, from_server, marker, call_id, main, sub, name, plain):
        """One decrypted game message -> messages.txt (readable text first, then the full hex)"""
        import os
        if not self._messages:
            self._messages = open(os.path.join(self.dir, "messages.txt"), "w", encoding="utf-8")
            self._messages.write(f"{'clock':<14}{'rel(s)':>9}  {'dir':<7}{'kind':<6}{'cmd':<7}{'name':<26}"
                                 f"{'call':>7}{'bytes':>8}  text | hex\n")
        d = "<- SRV" if from_server else "ME ->"
        kind = "ANSWER" if marker <= -2 else ("PUSH" if from_server else "ASK")
        cmd = f"{main}/{sub}" if main is not None else ""
        text = " ".join(repr(s) for s in msg_strings(plain))
        self._messages.write(f"{self.clock(t):<14}{t - self.t0:9.3f}  {d:<7}{kind:<6}{cmd:<7}{name:<26}"
                             f"{call_id:>7}{len(plain):>8}  {text} | {plain.hex()}\n")
        self._messages.flush()

    def event(self, name, t, size="", bite_t=None, text=""):
        self.events.writerow([self.clock(t), f"{t - self.t0:.3f}", name, size,
                              f"{t - bite_t:.2f}" if bite_t else ""])
        self.frames.write(f"{self.clock(t):<14}{t - self.t0:9.3f}  *** {text or name.upper()} ***\n")
        self.flush()

    def flush(self):
        self.frames.flush()
        self._events_file.flush()

    def close(self):
        self.flush()
        self.frames.close()
        self._events_file.close()
        if self._shield_file:
            self._shield_file.close()
        if self._messages:
            self._messages.close()
        if self.pcap:
            self.pcap.close()


# --------------------------------------------------------------------------
# Alarm (sound + taskbar flash)
# --------------------------------------------------------------------------

import os as _os
BELL_SOUND = _os.path.join(RES_DIR, "Fishing-bell-sound-effect.mp3")


def _mci(cmd):
    """Windows MCI player: plays mp3 with no extra packages."""
    return ctypes.windll.winmm.mciSendStringW(cmd, None, 0, None)


class Alarm:
    def __init__(self):
        self.muted = False
        self._bell_open = False

    def start(self):
        """Ring the bell once (each time a fish arrives)."""
        if self.muted:
            return
        if not self._bell_open:
            self._bell_open = _mci(f'open "{BELL_SOUND}" type mpegvideo alias rf4bell') == 0
        if not (self._bell_open and _mci("play rf4bell from 0") == 0):
            import winsound
            winsound.MessageBeep(winsound.MB_ICONASTERISK)   # fallback if the mp3 is missing

    def stop(self):
        pass                      # one-shot bell: nothing to stop

    def lost(self):
        if self.muted:
            return
        import winsound
        threading.Thread(target=lambda: [winsound.Beep(f, 220) for f in (523, 392, 262)], daemon=True).start()

    def strike(self):
        if self.muted:
            return
        import winsound
        threading.Thread(target=lambda: [winsound.Beep(f, 90) for f in (1568, 1568)], daemon=True).start()



def find_game_server():
    """(ip, port) of the game server rf4_x64.exe is connected to, or None if not running."""
    import socket
    import ctypes.wintypes as wt
    k32 = ctypes.windll.kernel32

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
                    ("th32DefaultHeapID", ctypes.c_void_p), ("th32ModuleID", wt.DWORD),
                    ("cntThreads", wt.DWORD), ("th32ParentProcessID", wt.DWORD),
                    ("pcPriClassBase", ctypes.c_long), ("dwFlags", wt.DWORD), ("szExeFile", ctypes.c_wchar * 260)]

    k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)            # TH32CS_SNAPPROCESS
    pids = set()
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(entry)
    ok = k32.Process32FirstW(ctypes.c_void_p(snap), ctypes.byref(entry))
    while ok:
        if entry.szExeFile.lower() == GAME_EXE:
            pids.add(entry.th32ProcessID)
        ok = k32.Process32NextW(ctypes.c_void_p(snap), ctypes.byref(entry))
    k32.CloseHandle(ctypes.c_void_p(snap))
    if not pids:
        return None

    iphlp = ctypes.windll.iphlpapi
    size = wt.DWORD(0)
    iphlp.GetExtendedTcpTable(None, ctypes.byref(size), False, 2, 5, 0)   # AF_INET, OWNER_PID_ALL
    for _ in range(3):
        buf = ctypes.create_string_buffer(size.value + 4096)
        size = wt.DWORD(len(buf))
        if iphlp.GetExtendedTcpTable(buf, ctypes.byref(size), False, 2, 5, 0) == 0:
            break
    else:
        return None
    for i in range(struct.unpack_from("<I", buf, 0)[0]):
        state, _, _, raddr, rport, pid = struct.unpack_from("<6I", buf, 4 + i * 24)
        port = socket.ntohs(rport & 0xFFFF)
        if pid in pids and state == 5 and port not in (80, 443):   # 5 = ESTABLISHED
            return socket.inet_ntoa(struct.pack("<I", raddr)), port
    return None


# --------------------------------------------------------------------------
# Species table: bite size ("code") -> fish names seen on the catch screen
# --------------------------------------------------------------------------
# One table for all maps that remembers every name caught per code: one name -> shown,
# two names on one code (e.g. the same number meaning another fish on another map) ->
# "A or B", so a clash is visible instead of a wrong name. Seeded with confirmed catches.
SPECIES_SEED = {"657": {"Chinese Sleeper": 3}, "802": {"Ruffe": 1}, "1041": {"Bleak": 1},
                "1278": {"Smallmouth bass": 1}, "1355": {"Bream": 3}, "1594": {"Common Roach": 8},
                "2304": {"Crucian Carp": 1}, "2384": {"Gibel Carp": 1}}


FISH_BADGES = {"valuable", "trophy", "unique", "rare", "new record", "keep", "release"}


def valid_fish_name(name):
    """A fish name is words only: no digits ("382 g 29 cm", "1.632 kg"), not a badge."""
    import re
    name = (name or "").strip()
    low = name.lower()
    # a badge cut short is a badge too ("Valuab": read off a card whose name sat above the crop)
    badge_part = any(b.startswith(low) for b in FISH_BADGES)
    return (len(name) >= 3 and not re.search(r"\d", name) and not badge_part
            and re.fullmatch(r"[A-Za-z][A-Za-z' \-]*", name) is not None)


class SpeciesTable:
    """The file is the truth: it's re-read whenever it changes on disk, so a hand fix
    takes effect at once and is never overwritten by what this app had in memory."""

    def __init__(self, path):
        self.path = path
        self.mtime = None
        self.codes = {}
        if not self._load():
            self.codes = {k: dict(v) for k, v in SPECIES_SEED.items()}
            self.save()

    def _load(self):
        import json
        try:
            mtime = os.path.getmtime(self.path)
            if mtime == self.mtime:
                return True
            with open(self.path, encoding="utf-8") as f:
                codes = json.load(f)
        except Exception:
            return False
        # drop anything that isn't a fish name (bad reads from older versions)
        self.codes = {c: {n: k for n, k in names.items() if valid_fish_name(n)}
                      for c, names in codes.items()}
        self.codes = {c: names for c, names in self.codes.items() if names}
        self.mtime = mtime
        if self.codes != codes:
            self.save()
        return True

    def save(self):
        import json
        try:
            with open(self.path, "w", encoding="utf-8") as f:
                json.dump(self.codes, f, indent=1, sort_keys=True)
            self.mtime = os.path.getmtime(self.path)
        except Exception:
            pass

    def known_names(self):
        return sorted({n for names in self.codes.values() for n in names})

    def name_for(self, code, here=None):
        """Name shown on a bite: exact code only (a code 1 byte off can be another fish).
        here = the current lake's fish: names from other lakes are dropped (kept if none fit)."""
        self._load()
        names = self.codes.get(str(code))
        if names and here:
            here = {n.lower() for n in here}
            names = {n: k for n, k in names.items() if n.lower() in here} or names
        if names:
            return " or ".join(sorted(names, key=names.get, reverse=True))
        return None

    def add(self, code, name):
        """Returns (name, new_code, clash), or None when the read isn't a fish name."""
        import difflib
        if not valid_fish_name(name):
            return None
        self._load()
        name = name.strip()
        match = difflib.get_close_matches(name, self.known_names(), n=1, cutoff=0.75)
        name = match[0] if match else name          # "Common Ro ch" (confetti) -> "Common Roach"
        names = self.codes.setdefault(str(code), {})
        new_code = not names
        clash = bool(names) and name not in names
        names[name] = names.get(name, 0) + 1
        self.save()
        return name, new_code, clash


def read_catch_screen(path):
    """Fish name and weight from a catch screenshot, via the OCR built into Windows."""
    import asyncio, io, re
    from PIL import Image
    from winsdk.windows.media.ocr import OcrEngine
    from winsdk.windows.graphics.imaging import BitmapDecoder
    from winsdk.windows.storage.streams import InMemoryRandomAccessStream, DataWriter

    im = Image.open(path)
    w, h = im.size
    # name + weight; from the very top: with the PREMIUM bonus box the card sits higher and
    # the name (y 25-70 at 1080) was cut off at 0.04
    crop = im.crop((int(w * 0.25), 0, int(w * 0.75), int(h * 0.17)))

    async def ocr(crop):
        buf = io.BytesIO()
        crop.save(buf, "PNG")
        stream = InMemoryRandomAccessStream()
        writer = DataWriter(stream)
        writer.write_bytes(buf.getvalue())
        await writer.store_async()
        stream.seek(0)
        bitmap = await (await BitmapDecoder.create_async(stream)).get_software_bitmap_async()
        result = await ocr_engine().recognize_async(bitmap)
        return [line.text for line in result.lines]

    # the name is the line without digits ("382 g 29 cm" is the stats row, "Valuable" a badge);
    # 2x zoom helps small text but loses short big names ("Pike"), so it's only the fallback
    for scale in (1, 2):
        lines = asyncio.run(ocr(crop.resize((crop.width * scale, crop.height * scale))))
        names = [l.strip() for l in lines if valid_fish_name(l)]
        if names:
            break
    name = names[0] if names else ""

    # weight: its badge moves sideways with the other badges (cm, "Valuable"...), and OCR
    # often skips it inside the big name crop, so read a full-width strip of the badge row
    # on its own and take whatever says g / kg. The row sits higher on some cards, so a few
    # strip heights are tried
    for y0, y1 in ((0.11, 0.17), (0.08, 0.18), (0.09, 0.15)):
        strip = im.convert("RGB").crop((0, int(h * y0), w, int(h * y1)))
        for scale in (3, 1, 2):
            for line in asyncio.run(ocr(strip.resize((strip.width * scale, strip.height * scale)))):
                m = re.search(r"(\d[\d.,]*)\s*(kg|g)\b", line)
                if m:
                    return name, f"{m.group(1)} {m.group(2)}"
    return name, ""


def game_in_front():
    """True if the foreground window belongs to rf4_x64.exe."""
    return is_game_window(ctypes.windll.user32.GetForegroundWindow())


def find_window(exe):
    """The topmost (most recently used) main window of exe, or None. EnumWindows goes
    front to back, so the first match is the latest one."""
    import ctypes.wintypes as wt
    user32 = ctypes.windll.user32
    found = []
    proto = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def each(hwnd, _):
        if user32.IsWindowVisible(hwnd) and user32.GetWindowTextLengthW(hwnd) and is_exe_window(hwnd, exe):
            found.append(hwnd)
            return False
        return True
    user32.EnumWindows(proto(each), 0)
    return found[0] if found else None


def find_game_window():
    """The RF4 main window handle, or None."""
    return find_window(GAME_EXE)


def capture_window(hwnd, box_1080=None):
    """Image of a window's client area, even if other windows cover it (PrintWindow).
    box_1080 = (x0, y0, x1, y1) at 1920x1080, scaled to the window: only that part is copied
    out, so a small icon costs next to nothing on the Python side.
    Returns None if Windows gives nothing back, e.g. an all-black frame."""
    import ctypes.wintypes as wt
    from PIL import Image
    user32, gdi32 = ctypes.windll.user32, ctypes.windll.gdi32
    rect = wt.RECT()
    user32.GetClientRect(hwnd, ctypes.byref(rect))
    w, h = rect.right, rect.bottom
    if w <= 0 or h <= 0:
        return None
    x, y, cw, ch = 0, 0, w, h
    if box_1080:
        x0, y0, x1, y1 = box_1080
        sx, sy = w / 1920, h / 1080
        x, y = int(x0 * sx), int(y0 * sy)
        cw, ch = max(1, int(x1 * sx) - x), max(1, int(y1 * sy) - y)
    hwnd_dc = user32.GetDC(hwnd)
    mem_dc = gdi32.CreateCompatibleDC(hwnd_dc)
    bmp = gdi32.CreateCompatibleBitmap(hwnd_dc, w, h)
    old = gdi32.SelectObject(mem_dc, bmp)
    part_dc = gdi32.CreateCompatibleDC(hwnd_dc)
    part = gdi32.CreateCompatibleBitmap(hwnd_dc, cw, ch)
    old_part = gdi32.SelectObject(part_dc, part)
    try:
        ok = user32.PrintWindow(hwnd, mem_dc, 3)              # PW_CLIENTONLY | PW_RENDERFULLCONTENT
        gdi32.BitBlt(part_dc, 0, 0, cw, ch, mem_dc, x, y, 0x00CC0020)   # SRCCOPY: just the box
        # BITMAPINFOHEADER: 32-bit, top-down (negative height)
        header = struct.pack("<IiiHHIIiiII", 40, cw, -ch, 1, 32, 0, 0, 0, 0, 0, 0)
        buf = ctypes.create_string_buffer(cw * ch * 4)
        lines = gdi32.GetDIBits(part_dc, part, 0, ch, buf, ctypes.create_string_buffer(header, 44), 0)
    finally:
        gdi32.SelectObject(part_dc, old_part)
        gdi32.DeleteObject(part)
        gdi32.DeleteDC(part_dc)
        gdi32.SelectObject(mem_dc, old)
        gdi32.DeleteObject(bmp)
        gdi32.DeleteDC(mem_dc)
        user32.ReleaseDC(hwnd, hwnd_dc)
    if not ok or lines != ch:
        return None
    im = Image.frombuffer("RGB", (cw, ch), buf.raw, "raw", "BGRX", 0, 1)
    return im if im.getbbox() else None                    # all black: the game didn't draw into it


MINIMAP_BOX = (1670, 830, 1910, 1075)      # at 1920x1080: the round minimap, bottom right

# The HUD (shield icon row, minimap) sits elsewhere and is smaller with another resolution or
# interface size (1536x864 at 73 %: the fixed spots saw the jacket). So the shield icon is
# found by its shape once per window size and the boxes are kept in hud.json. Boxes are in
# 1920x1080 units like the constants above (capture_window scales them to the window).
SHIELD_TPL = os.path.join(RES_DIR, "shield_tpl.png")   # the whole shield icon at 1920x1080
SHIELD_REF = (1185, 1007, 1218, 1040)      # where that picture was cut (33 px)
HUD_MIN_SCORE = 0.88                       # after the full-size search: real shields 0.94-1.00 (0.97 at
                                           # 1536x864); another HUD icon scored 0.75 (was saved once)
HUD_FILE = os.path.join(DATA_DIR, "hud.json")
try:
    with open(HUD_FILE) as _f:
        HUD = __import__("json").load(_f)  # "WxH" -> {"shield": box, "minimap": box, ...}
except (OSError, ValueError):
    HUD = {}
HUD_TRY = {"busy": False, "tried": set()}  # window sizes already searched by themselves: one
                                           # look each, then it's the user's Recalculate
HUD_NOTE = [None]                          # the UI sets this to show what was found
HUD_MISSING = [None]                       # ... and this to ask for Recalculate when it wasn't


def _ncc(img, t):
    """Normalized cross-correlation of template t (zero mean) at every spot of img -> map of
    scores (-1..1). FFT for the products, running sums for each window's spread: fast and
    small enough for a whole frame (a sliding-window copy of it would be ~1 GB)"""
    import numpy as np
    h, w = t.shape
    H, W = img.shape
    corr = np.fft.irfft2(np.fft.rfft2(img) * np.conj(np.fft.rfft2(t, s=(H, W))), s=(H, W))
    num = corr[:H - h + 1, :W - w + 1]

    def box_sum(a):
        c = np.zeros((H + 1, W + 1))
        c[1:, 1:] = a.cumsum(0).cumsum(1)
        return c[h:, w:] - c[:-h, w:] - c[h:, :-w] + c[:-h, :-w]
    n = h * w
    total = box_sum(img.astype(np.float64))
    var = box_sum(img.astype(np.float64) ** 2) - total * total / n
    return num / (np.sqrt(np.maximum(var, 1e-6)) * (np.sqrt((t * t).sum()) + 1e-6))


SHIELD_SIZES = [0.40 + 0.04 * i for i in range(36)]   # HUD size vs 1920x1080: 40-180 %


def find_shield_icon(im, whole=False):
    """Full game frame -> (score, (x0, y0, x1, y1) in its pixels, HUD size vs 1920x1080).
    The shield picture at sizes 40-180 %, on a half-size frame: the bottom centre where the
    game draws it, or (whole=True) the whole frame, for any HUD layout"""
    import numpy as np
    from PIL import Image

    def gray(i):
        return np.asarray(i.convert("L"), dtype=np.float32)
    W, H = im.size
    rx0, ry0, rx1, ry1 = (0, 0, W, H) if whole else (int(W * .40), int(H * .84), int(W * .85), H)
    k = 540 / H
    reg = gray(im.crop((rx0, ry0, rx1, ry1)).resize((max(1, int((rx1 - rx0) * k)), max(1, int((ry1 - ry0) * k)))))
    tpl_img = Image.open(SHIELD_TPL)
    best = (-1.0, None, None)
    for s in SHIELD_SIZES:
        size = int(round((SHIELD_REF[2] - SHIELD_REF[0]) * s / 2))
        if size < 8 or size >= min(reg.shape):
            continue
        t = gray(tpl_img.resize((size, size), Image.LANCZOS))
        m = _ncc(reg, t - t.mean())
        iy, ix = np.unravel_index(np.argmax(m), m.shape)
        if m[iy, ix] > best[0]:
            x0, y0 = rx0 + ix / k, ry0 + iy / k
            best = (float(m[iy, ix]), (x0, y0, x0 + size / k, y0 + size / k), s)
    if best[1] is None:
        return best
    # the half-size search can be 2-3 px off: on a small icon (17 px at 73 %) that puts the
    # middle square on the shield's edge. Same search at full size, around it, exact sizes
    score, (x0, y0, x1, y1), s = best
    pad = 8
    fx0, fy0 = max(0, int(x0) - pad), max(0, int(y0) - pad)
    fx1, fy1 = min(W, int(x1) + pad), min(H, int(y1) + pad)
    full = gray(im.crop((fx0, fy0, fx1, fy1)))
    side = x1 - x0
    for size in range(max(8, int(side) - 3), int(side) + 4):
        if size >= min(full.shape):
            continue
        t = gray(tpl_img.resize((size, size), Image.LANCZOS))
        m = _ncc(full, t - t.mean())
        iy, ix = np.unravel_index(np.argmax(m), m.shape)
        if m[iy, ix] > score:
            score = float(m[iy, ix])
            best = (score, (fx0 + ix, fy0 + iy, fx0 + ix + size, fy0 + iy + size),
                    size / (SHIELD_REF[2] - SHIELD_REF[0]) * 1080 / H)
    return best


def locate_hud(im):
    """Full game frame -> {"shield", "minimap" (1920x1080 units), "score", "hud"} or None.
    The usual spot first; not there -> the whole frame"""
    score, box, f = find_shield_icon(im)
    if box is None or score < HUD_MIN_SCORE:
        score, box, f = find_shield_icon(im, whole=True)
    if box is None or score < HUD_MIN_SCORE:
        return None
    W, H = im.size
    inset = (box[2] - box[0]) * 2 / 33            # cut picture -> the box the watcher is tuned on
    sb = (box[0] + inset, box[1] + inset, box[2] - inset, box[3] - inset)
    k = H / 1080
    x0, y0, x1, y1 = MINIMAP_BOX                  # bottom-right anchored, sized with the HUD
    mb = (W - (1920 - x0) * f * k, H - (1080 - y0) * f * k, W - (1920 - x1) * f * k, H - (1080 - y1) * f * k)
    to1080 = lambda b: [round(b[0] * 1920 / W, 1), round(b[1] * 1080 / H, 1),
                        round(b[2] * 1920 / W, 1), round(b[3] * 1080 / H, 1)]
    return {"shield": to1080(sb), "minimap": to1080(mb), "score": round(score, 2), "hud": round(f, 2)}


def _client_size(hwnd):
    import ctypes.wintypes as wt
    rect = wt.RECT()
    ctypes.windll.user32.GetClientRect(hwnd, ctypes.byref(rect))
    return rect.right, rect.bottom


def hud_box(name, hwnd):
    """Box for capture_window: the one found for this window size, else the 1920x1080 default
    while one search runs in the background. Not found -> no retrying: the user is asked to put
    the line clip on and press Recalculate"""
    default = {"shield": ShieldWatcher.BOX, "minimap": MINIMAP_BOX}[name]
    if not hwnd:
        return default
    w, h = _client_size(hwnd)
    found = HUD.get(f"{w}x{h}")
    if found:
        return tuple(found[name])
    if not HUD_TRY["busy"] and (w, h) not in HUD_TRY["tried"] and w > 0 and h > 0:
        HUD_TRY["busy"] = True
        threading.Thread(target=_search_hud, args=(hwnd, w, h), daemon=True).start()
    return default


def search_hud(hwnd):
    """Look for the shield in the game window now and keep it for this window size.
    -> the found boxes, or None (minimized, HUD hidden, no shield on screen)"""
    if not hwnd or ctypes.windll.user32.IsIconic(hwnd):
        return None
    w, h = _client_size(hwnd)
    frame = capture_window(hwnd)
    found = locate_hud(frame) if frame is not None else None
    if not found or frame.size != (w, h):
        return None
    HUD[f"{w}x{h}"] = found
    with open(HUD_FILE, "w") as f:
        __import__("json").dump(HUD, f, indent=1)
    return found


def _search_hud(hwnd, w, h):
    try:
        if ctypes.windll.user32.IsIconic(hwnd):
            return                                 # minimized: nothing to see, look again later
        found = search_hud(hwnd)
        HUD_TRY["tried"].add((w, h))
        if found and HUD_NOTE[0]:
            HUD_NOTE[0](f"HUD found for {w}x{h}: interface {found['hud']:.0%}, shield match {found['score']:.2f}")
        elif not found and HUD_MISSING[0]:
            HUD_MISSING[0]()
    except Exception:
        pass
    finally:
        HUD_TRY["busy"] = False


def focus_game():
    """Brings the RF4 window to the front (restored if minimized)."""
    return focus_window(find_game_window())


def focus_window(hwnd):
    """Brings a window to the front (restored if minimized). Windows only lets the
    foreground app hand over focus, so this borrows its input queue for the switch."""
    user32, k32 = ctypes.windll.user32, ctypes.windll.kernel32
    if not hwnd:
        return False
    if user32.IsIconic(hwnd):
        user32.ShowWindow(hwnd, 9)                            # SW_RESTORE
    fg_tid = user32.GetWindowThreadProcessId(user32.GetForegroundWindow(), None)
    my_tid = k32.GetCurrentThreadId()
    user32.AttachThreadInput(my_tid, fg_tid, True)
    try:
        user32.BringWindowToTop(hwnd)
        user32.SetForegroundWindow(hwnd)
    finally:
        user32.AttachThreadInput(my_tid, fg_tid, False)
    return True


def is_game_window(hwnd):
    return is_exe_window(hwnd, GAME_EXE)


def is_exe_window(hwnd, exe):
    import ctypes.wintypes as wt
    user32, k32 = ctypes.windll.user32, ctypes.windll.kernel32
    pid = wt.DWORD()
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    k32.OpenProcess.restype = ctypes.c_void_p
    handle = k32.OpenProcess(0x1000, False, pid.value)      # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return False
    try:
        buf = ctypes.create_unicode_buffer(260)
        size = wt.DWORD(260)
        if not k32.QueryFullProcessImageNameW(ctypes.c_void_p(handle), 0, buf, ctypes.byref(size)):
            return False
        return buf.value.lower().endswith("\\" + exe)
    finally:
        k32.CloseHandle(ctypes.c_void_p(handle))


def global_hotkey(vk, callback):
    """Calls callback() when vk is pressed, even while the game has focus."""
    def loop():
        user32 = ctypes.windll.user32
        if not user32.RegisterHotKey(None, 1, 0x4000, vk):   # MOD_NOREPEAT
            callback(failed=True)
            return
        msg = ctypes.wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) != 0:
            if msg.message == 0x0312:                          # WM_HOTKEY
                callback()
    import ctypes.wintypes
    threading.Thread(target=loop, daemon=True).start()


class KeyBlocker:
    """Swallows key presses (Space / Ctrl) while hold() is active, so the catch card
    can't be closed before its screenshot. Only key-downs are blocked: a key held
    before the block still gets its key-up, so nothing sticks."""
    KEYS = {0x20, 0x11, 0xA2, 0xA3}            # Space, Ctrl, LCtrl, RCtrl

    def __init__(self):
        self.until = 0.0
        threading.Thread(target=self._loop, daemon=True).start()

    def hold(self, seconds):
        self.until = time.time() + seconds

    def release(self):
        self.until = 0.0

    def _loop(self):
        import ctypes.wintypes as wt
        user32 = ctypes.windll.user32
        LRESULT = ctypes.c_ssize_t
        proto = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int, wt.WPARAM, wt.LPARAM)
        user32.CallNextHookEx.argtypes = (ctypes.c_void_p, ctypes.c_int, wt.WPARAM, wt.LPARAM)
        user32.CallNextHookEx.restype = LRESULT
        user32.SetWindowsHookExW.argtypes = (ctypes.c_int, proto, ctypes.c_void_p, wt.DWORD)
        user32.SetWindowsHookExW.restype = ctypes.c_void_p

        def proc(code, wparam, lparam):
            if code == 0 and wparam in (0x100, 0x104) and time.time() < self.until:  # WM_(SYS)KEYDOWN
                vk = ctypes.cast(lparam, ctypes.POINTER(wt.DWORD))[0]
                if vk in self.KEYS:
                    return 1
            return user32.CallNextHookEx(None, code, wparam, lparam)

        self._proc = proto(proc)                  # keep a reference or it gets collected
        if not user32.SetWindowsHookExW(13, self._proc, None, 0):    # WH_KEYBOARD_LL
            return
        msg = wt.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) != 0:
            pass


class ShieldWatcher:
    """During a bite, watches the line-clip shield in the HUD (bottom right). Grabs only that
    30x30 icon from the RF4 window itself, 5x a second, even with other windows over it.
    present: None after arm, else how many checks in a row the shield has been broken."""
    BOX = (1187, 1009, 1216, 1038)          # at 1920x1080; scaled for other resolutions
    # the middle of the whole shield is one flat opaque colour (b3b3b3 grey at night, ffffff /
    # eaeaea white by day). Its colour when the fish comes is noted; once it's no longer that
    # colour (broken: see-through, 696767 at night) -> time to hook
    CORE = (0.35, 0.60)                     # middle square of the box, as a share of its size
    SAME_TOL = 30                           # a pixel is "the noted colour" if every channel is this close
                                            # (HUD fade ffffff->eaeaea = 21; broken b3->69 = 74)
    SAME_RATIO = 0.8                        # share of the middle that must still be the noted colour
    BASE_MIN = 150                          # the noted colour must be light (every channel at least this) ...
    BASE_SPREAD = 8                         # ... grey/white (max - min channel at most this)
    GONE_READS = 2                          # changed this many checks in a row -> gone
    INTERVAL = 0.2                          # s between checks (capture time included): 5x a second
    # while a fish is on: 20x a second (~17 ms a check). A strike reaching the game within 0.45 s
    # of the shield going hooked 73%, later 54-59% (2700 strikes); at 0.2 s the app itself
    # saw the shield go 0.2-0.4 s late. A change that went back never lasted 1 read in 1850 bites
    ARMED_INTERVAL = 0.05

    NOTE_DELAY = 1.0                        # s after the bait lands before the clean shield is noted
    NOTE_FOR = 10.0                         # s to keep trying (game in front, shield drawn)

    def __init__(self, on_gone, on_read=None, on_base=None):
        self.on_gone = on_gone              # on_gone(t)
        self.on_read = on_read              # on_read(t, info): every check while armed, for the log
        self.on_base = on_base              # on_base(t, colour): clean shield noted at the cast
        self.armed = False
        self.present = None
        self.base = None                    # clean middle colour, noted when the bait went in
        self.note = None                    # (from, until) while waiting to note it
        self.fresh = False
        threading.Thread(target=self._loop, daemon=True).start()

    def note_base(self):
        """Bait just went in: the shield is surely whole now, note its colour for the bite"""
        now = time.time()
        self.base, self.note = None, (now + self.NOTE_DELAY, now + self.NOTE_FOR)

    def arm(self):
        self.present, self.note, self.armed = None, None, True
        self.fresh = True                   # first read decides if the cast colour still fits

    def disarm(self):
        self.armed = False

    def _loop(self):
        user32 = ctypes.windll.user32
        next_t = time.time()
        while True:
            next_t = max(next_t + (self.ARMED_INTERVAL if self.armed else self.INTERVAL), time.time())
            time.sleep(max(0.0, next_t - time.time()))
            noting = self.note and self.note[0] <= time.time()
            if self.note and time.time() > self.note[1]:
                self.note = noting = None   # never got a clean look: the bite notes it then
            if not (self.armed or noting):
                continue
            try:
                # always from the RF4 window itself: the screen may show a click-through overlay
                # (on.py) on top. Only the 30x30 icon is copied out, not the whole frame
                hwnd = find_game_window()
                if not hwnd or user32.IsIconic(hwnd):        # minimized: nothing drawn
                    continue
                icon = capture_window(hwnd, hud_box("shield", hwnd))
                if icon is None:
                    continue
                w, h = icon.size
                a, b = self.CORE
                # round, not int: on a small icon (17 px) int takes in the shield's edge column;
                # on the 29 px one both give pixels 10-16
                px = list(icon.crop((round(w * a), round(h * a), round(w * b), round(h * b))).getdata())
            except Exception:
                continue
            top, n = collections.Counter(px).most_common(1)[0]
            # flat light grey / white = a whole shield (not a flat background seen through a
            # broken one)
            whole = (n / len(px) >= self.SAME_RATIO
                     and min(top) >= self.BASE_MIN and max(top) - min(top) <= self.BASE_SPREAD)
            if noting and not self.armed:
                if whole:
                    self.base, self.note = top, None
                    if self.on_base:
                        self.on_base(time.time(), "%02x%02x%02x" % top)
                continue
            if self.fresh:
                self.fresh = False
                # whole but another colour than at the cast: day / night changed since -> take
                # this one. Not whole: the cast colour stays, so a shield already breaking counts
                if whole and self.base and any(abs(c - d) > self.SAME_TOL for c, d in zip(top, self.base)):
                    self.base = None
            if self.base is None and whole:
                self.base = top
            if self.base is None:
                look = "broken"                 # never flat: already broken when the fish came
            else:
                same = sum(1 for p in px if all(abs(c - d) <= self.SAME_TOL for c, d in zip(p, self.base)))
                look = "same" if same / len(px) >= self.SAME_RATIO else "changed"
            self.present = 0 if look == "same" else (self.present or 0) + 1
            if self.on_read:
                avg = tuple(sum(c) // len(px) for c in zip(*px))
                self.on_read(time.time(), {
                    "look": look, "top": "%02x%02x%02x" % top, "top_share": n / len(px),
                    "avg": "%02x%02x%02x" % avg,
                    "base": "%02x%02x%02x" % self.base if self.base else "",
                    "broken_reads": self.present})
            if self.present >= self.GONE_READS and self.armed:
                self.armed = False
                self.on_gone(time.time())


def flash_taskbar(hwnd):
    class FLASHWINFO(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.c_uint), ("hwnd", ctypes.c_void_p), ("dwFlags", ctypes.c_uint),
                    ("uCount", ctypes.c_uint), ("dwTimeout", ctypes.c_uint)]
    try:
        info = FLASHWINFO(ctypes.sizeof(FLASHWINFO), hwnd, 0x3 | 0xC, 0, 0)  # ALL | TIMERNOFG
        ctypes.windll.user32.FlashWindowEx(ctypes.byref(info))
    except Exception:
        pass


# --------------------------------------------------------------------------
# UI
# --------------------------------------------------------------------------

def run_ui():
    import tkinter as tk
    from tkinter import filedialog, ttk

    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass

    BG, PANEL, BORDER = "#0f1419", "#182028", "#253140"
    TEXT, MUTED = "#e6edf3", "#8b98a5"
    STATE_STYLE = {
        IDLE:     ("WAITING",       "Cast to arm the alarm",  "#1d2630", "#8b98a5"),
        IN_WATER: ("BAIT IN WATER", "",                       "#12304a", "#58a6ff"),
        BITE:     ("FISH!",         "",                       "#5c1a1a", "#ff6b6b"),
        FIGHT:    ("FIGHTING",      "",                       "#163a26", "#3fb950"),
    }
    ACCENT = "#58a6ff"

    # one copy only: two would both react to every bite / rod ready and send everything twice.
    # Restart starts the new copy ~1 s before the old one is gone, so wait a few s for it.
    kernel32 = ctypes.windll.kernel32
    for _ in range(16):
        global _INSTANCE_MUTEX
        _INSTANCE_MUTEX = kernel32.CreateMutexW(None, False, "bill.rf4bitealarm.single")
        if kernel32.GetLastError() != 183:        # 183 = ERROR_ALREADY_EXISTS
            break
        kernel32.CloseHandle(_INSTANCE_MUTEX)
        time.sleep(0.5)
    else:
        ctypes.windll.user32.MessageBoxW(None, "RF4 Bite Alarm is already running.",
                                         "RF4 Bite Alarm", 0x40)
        return
    try:                                          # own taskbar entry, so it shows our icon, not Python's
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("bill.rf4bitealarm")
    except Exception:
        pass
    root = tk.Tk()
    root.title(f"RF4 Bite Alarm v{APP_VERSION}" if APP_VERSION else "RF4 Bite Alarm (dev)")
    app_ico = _os.path.join(RES_DIR, "app.ico")
    try:                                          # blue "i" icon for every window (overlay too)
        root.iconbitmap(default=app_ico)
    except tk.TclError:
        pass
    try:
        # Store Python ignores the process taskbar ID above (it groups under Python's own
        # package), so set the ID + icon on the window itself as well
        import pythoncom
        from win32com.propsys import propsys, pscon
        root.update_idletasks()
        store = propsys.SHGetPropertyStoreForWindow(int(root.wm_frame(), 16), propsys.IID_IPropertyStore)
        store.SetValue(pscon.PKEY_AppUserModel_ID,
                       propsys.PROPVARIANTType("bill.rf4bitealarm", pythoncom.VT_LPWSTR))
        store.SetValue(pscon.PKEY_AppUserModel_RelaunchIconResource,
                       propsys.PROPVARIANTType(app_ico + ",0", pythoncom.VT_LPWSTR))
        store.Commit()
    except Exception:
        pass
    root.configure(bg=BG)
    # Windows zoom (125 % etc.): the text grows with it but pixel sizes don't, so every window
    # size here is times UI - at 100 % (UI = 1) everything stays exactly as it was. The main
    # window never gets taller than the screen
    UI = max(1.0, root.winfo_fpixels("1i") / 96)
    px = lambda n: int(round(n * UI))
    main_h = min(px(820), root.winfo_screenheight() - px(70))
    root.geometry(f"{px(560)}x{main_h}")
    root.minsize(px(460), min(px(680), main_h))

    events = queue.Queue()
    engine = Engine(lambda kind, **d: events.put((kind, d, False)), rods_file=RODS_FILE)
    keys = KeyBlocker()
    shield = ShieldWatcher(lambda t: events.put(("shield_gone", {"t": t}, True)),
                           lambda t, info: events.put(("shield_read", dict(info, t=t), True)),
                           lambda t, c: events.put(("log", {"text": f"Clean shield noted ({c})", "t": t}, True)))
    alarm = Alarm()
    sniffer = {"obj": None}
    ui = {"state": IDLE, "since": time.time(), "casts": 0, "bites": 0, "flash": False,
          "bite_t": None, "lost_until": 0.0, "marked_until": 0.0,
          "unfocused_ticks": 0, "shown_at": 0.0,
          "bite_size": None, "hook_t": None, "capturing": False, "bite_name": None,
          "caught": None,                         # {"weight", "name"} of the last catch, until the next one
          "strike_t": None,
          "shield_look": None,                    # last shield look logged this bite
          "srv_msg_t": 0.0, "my_side": False,    # game data: last server msg (wall clock), my side decoding
          "fish_left_t": 0.0}

    import os, json
    base_dir = DATA_DIR                           # everything the app writes (see RES_DIR)
    log_state = {"session": None}
    species = SpeciesTable(os.path.join(base_dir, "species_table.json"))

    def record(event, t, size="", text=""):
        s = log_state["session"]
        if s:
            s.event(event, t, size, ui["bite_t"], text)

    def log_frame(from_server, kind, size, t, data):
        if log_state["session"]:
            log_state["session"].frame(from_server, kind, size, t, data)

    def log_packet(pkt):
        if log_state["session"]:
            log_state["session"].packet(pkt)

    engine.frame_log = log_frame
    engine.packet_log = log_packet

    font = "Segoe UI"

    # header
    header = tk.Frame(root, bg=BG)
    header.pack(fill="x", padx=18, pady=(16, 8))
    tk.Label(header, text="RF4 Bite Alarm", bg=BG, fg=TEXT, font=(font, 16, "bold")).pack(side="left")
    conn = tk.Label(header, text="● Stopped", bg=BG, fg=MUTED, font=(font, 10))
    conn.pack(side="right")

    # every option is saved to settings.json the moment it changes, and read back at start
    settings_file = os.path.join(base_dir, "settings.json")
    settings = {}
    for path in (os.path.join(base_dir, "mode.json"), settings_file):   # mode.json = older file
        try:
            with open(path) as f:
                settings.update(json.load(f))
        except (OSError, ValueError):
            pass

    def save_settings():
        try:
            with open(settings_file, "w") as f:
                json.dump(settings, f, indent=1)
        except OSError:
            pass

    def persist(var, key):
        """Tk variable <-> settings[key]: restored now, saved on every change"""
        if key in settings:
            try:
                var.set(settings[key])
            except tk.TclError:
                pass
        var.trace_add("write", lambda *_: (settings.__setitem__(key, var.get()), save_settings()))

    if settings.get("geometry"):
        root.geometry(settings["geometry"])       # window size + place from last time

    # status card
    card = tk.Frame(root, bg=STATE_STYLE[IDLE][2], highlightthickness=1, highlightbackground=ACCENT)
    card.pack(fill="x", padx=18, pady=8)
    state_lbl = tk.Label(card, text="WAITING", bg=card["bg"], fg=STATE_STYLE[IDLE][3], font=(font, 34, "bold"))
    state_lbl.pack(pady=(26, 0))
    sub_lbl = tk.Label(card, text=STATE_STYLE[IDLE][1], bg=card["bg"], fg=TEXT, font=(font, 13))
    sub_lbl.pack(pady=(2, 26))

    # stats
    stats = tk.Frame(root, bg=BG)
    stats.pack(fill="x", padx=18, pady=4)
    stat_vals = {}
    for i, (key, label) in enumerate((("casts", "Casts"), ("bites", "Bites"),
                                      ("size", "Last bite frame"), ("react", "Bite → hook"))):
        box = tk.Frame(stats, bg=PANEL, highlightthickness=1, highlightbackground=BORDER)
        box.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 6, 0))
        stats.columnconfigure(i, weight=1)
        v = tk.Label(box, text="–", bg=PANEL, fg=TEXT, font=(font, 15, "bold"))
        v.pack(pady=(8, 0))
        tk.Label(box, text=label, bg=PANEL, fg=MUTED, font=(font, 9)).pack(pady=(0, 8))
        stat_vals[key] = v

    # controls
    style = ttk.Style()
    style.theme_use("clam")
    style.configure("TCombobox", fieldbackground=PANEL, background=PANEL, foreground=TEXT,
                    arrowcolor=TEXT, bordercolor=BORDER)
    root.option_add("*TCombobox*Listbox.background", PANEL)
    root.option_add("*TCombobox*Listbox.foreground", TEXT)

    def button(parent, text, cmd, accent=False):
        b = tk.Button(parent, text=text, command=cmd, relief="flat", bd=0, cursor="hand2",
                      bg="#238636" if accent else PANEL, fg=TEXT,
                      activebackground="#2ea043" if accent else BORDER, activeforeground=TEXT,
                      font=(font, 10, "bold" if accent else "normal"), padx=12, pady=7)
        return b

    ctrl = tk.Frame(root, bg=BG)
    ctrl.pack(fill="x", padx=18, pady=(10, 4))
    iface_var = tk.StringVar(value="Auto (default adapter)")
    persist(iface_var, "adapter")
    iface_box = ttk.Combobox(ctrl, textvariable=iface_var, state="readonly", width=30)
    iface_box.pack(side="left", fill="x", expand=True)
    start_btn = button(ctrl, "Stop", lambda: toggle_pause())
    start_btn.configure(bg="#da3633", activebackground="#f85149", font=(font, 10, "bold"))
    start_btn.pack(side="left", padx=(8, 0))

    def check(parent, text, var, bg=BG, command=None):
        return tk.Checkbutton(parent, text=text, variable=var, bg=bg, fg=TEXT, selectcolor=PANEL,
                              activebackground=bg, activeforeground=TEXT, font=(font, 10),
                              cursor="hand2", command=command)

    # (overlay is F10 only; strike / test / replay / logs buttons and the pop-up box were removed)
    ctrl2 = tk.Frame(root, bg=BG)
    ctrl2.pack(fill="x", padx=18, pady=4)
    restart_btn = button(ctrl2, "Restart", lambda: restart_app())
    restart_btn.configure(bg="#da3633", activebackground="#f85149", font=(font, 10, "bold"))   # red, like Stop
    restart_btn.pack(side="left")
    recalc_btn = button(ctrl2, "Recalculate shield", lambda: recalc_shield())
    recalc_btn.pack(side="left", padx=(6, 0))

    def recalc_shield():
        """Game to the front, then look for the shield again (whole screen if needed). The
        overlay says RECALCULATING until it's done"""
        if ui.get("recalc"):
            return
        if not find_game_window():
            write("Recalculate: RF4 isn't running", "err")
            return
        ui["recalc"] = True
        recalc_btn.configure(text="Recalculating…")
        write("Recalculating the shield position…", "cast")
        focus_game()

        def work():
            time.sleep(1.5)                       # game restored and drawn
            try:
                found = search_hud(find_game_window())
            except Exception:
                found = None
            events.put(("recalc_done", {"found": found}, True))
        threading.Thread(target=work, daemon=True).start()

    def shield_prompt():
        """The shield wasn't found: say how to fix it, with a Recalculate button (no retrying)"""
        if ui.get("shield_win") and ui["shield_win"].winfo_exists():
            ui["shield_win"].lift()
            return
        win = tk.Toplevel(root)
        ui["shield_win"] = win
        win.title("Shield not found")
        win.configure(bg=BG)
        win.resizable(False, False)
        win.attributes("-topmost", True)          # in front once, then like any window
        win.after(1500, lambda: win.winfo_exists() and win.attributes("-topmost", False))
        tk.Label(win, text="Line clip shield not found", bg=BG, fg="#e3b341", font=(font, 14, "bold")).pack(
            anchor="w", padx=px(24), pady=(px(20), px(6)))
        tk.Label(win, text="BITE NOW needs it to see the moment to strike.", bg=BG, fg=TEXT,
                 font=(font, 10)).pack(anchor="w", padx=px(24))
        tk.Label(win, text="1.  In the game, turn the line clip on (Ctrl + / Ctrl −)\n"
                           "2.  Click Recalculate",
                 bg=BG, fg=TEXT, font=(font, 10), justify="left").pack(anchor="w", padx=px(24), pady=(px(12), 0))

        def go():
            win.destroy()
            recalc_shield()
        b = button(win, "Recalculate", go, accent=True)
        b.configure(padx=px(40), pady=px(10), font=(font, 12, "bold"))
        b.pack(pady=(px(16), px(22)))
        win.update_idletasks()
        win.geometry(f"+{root.winfo_screenwidth() // 2 - win.winfo_width() // 2}"
                     f"+{root.winfo_screenheight() // 2 - win.winfo_height() // 2}")

    mute_var = tk.BooleanVar(value=True)          # muted unless it was unmuted last time
    persist(mute_var, "mute")
    alarm.muted = mute_var.get()
    check(ctrl2, "Mute (F11)", mute_var,
          command=lambda: setattr(alarm, "muted", mute_var.get()) or alarm.stop()).pack(side="right")

    # what the user must know: when the shield (BITE NOW) works and when the fish names do
    info = tk.Frame(root, bg=PANEL, highlightthickness=1, highlightbackground=BORDER)
    info.pack(fill="x", padx=18, pady=(6, 4))
    tk.Frame(info, width=4, bg="#e3b341").pack(side="left", fill="y")
    info_body = tk.Frame(info, bg=PANEL)
    info_body.pack(side="left", fill="both", expand=True, padx=12, pady=8)
    tk.Label(info_body, text="PLEASE READ", bg=PANEL, fg="#e3b341", font=(font, 9, "bold")).pack(anchor="w")
    for line in ("Fish name & weight: works with every kind of fishing.",
                 "BITE NOW (the moment to strike): float and bottom fishing only, and only with the "
                 "line clip on (Ctrl + / Ctrl −)."):
        tk.Label(info_body, text="•  " + line, bg=PANEL, fg=TEXT, font=(font, 9), justify="left",
                 anchor="w", wraplength=px(470)).pack(anchor="w", fill="x")

    # lakes.json = each water's fish (russianfishing4.wiki.gg), to name the game's fish
    try:
        with open(os.path.join(RES_DIR, "lakes.json"), encoding="utf-8") as f:
            lakes = json.load(f)
    except (OSError, ValueError):
        lakes = {}
    lake_now = {"name": settings.get("lake", "") if settings.get("lake", "") in lakes else ""}

    # which map you're on: the game keeps that map's rf4_x64_Data\sharedassetsN.resource open
    # (N = scene number, see maps.txt). Houses count as their lake. Copper Lake (26) has no
    # such file, so it can't be seen
    MAP_FILES = {5: "Mosquito Lake", 18: "Mosquito Lake", 6: "Winding Rivulet", 7: "Kuori Lake",
                 21: "Kuori Lake", 8: "Old Burg Lake", 9: "Volkhov River", 10: "Ladoga Lake",
                 11: "Bear Lake", 12: "Sura River", 13: "Akhtuba River", 14: "Belaya River",
                 15: "Seversky Donets River", 16: "The Amber Lake", 17: "Lower Tunguska River",
                 19: "Yama River", 22: "Ladoga Archipelago", 24: "Norwegian Sea",
                 25: "Norwegian Sea", 27: "Elk Lake", 28: "Elk Lake"}

    def map_loop():
        import psutil, re
        last = None
        while True:
            time.sleep(10)
            try:
                game = next((p for p in psutil.process_iter(["name"])
                             if (p.info["name"] or "").lower() == "rf4_x64.exe"), None)
                if not game:
                    continue
                nums = {int(m.group(1)) for f in game.open_files()
                        if (m := re.search(r"sharedassets(\d+)\.resource$", f.path, re.I))}
            except Exception:
                continue
            here = sorted({MAP_FILES[n] for n in nums if n in MAP_FILES})
            if len(here) == 1 and here[0] != last:   # only on a change: a lake you pick by hand stays
                last = here[0]
                events.put(("map", {"lake": last}, True))

    threading.Thread(target=map_loop, daemon=True).start()

    # The game's own names for fish (c.roach, a.sleeper ...), from the decrypted bite message ->
    # names as on the catch card / in lakes.json. Learned from catch cards; until then matched to
    # the lake lists (c.roach -> Common Roach, perch -> Perch) when only one name fits
    fish_keys_file = os.path.join(base_dir, "fish_keys.json")
    try:
        with open(fish_keys_file, encoding="utf-8") as f:
            fish_keys = json.load(f)
    except (OSError, ValueError):
        fish_keys = {"a.sleeper": "Chinese Sleeper"}       # seen with the catch card 2026-12-02
    all_lake_fish = sorted({n for names in lakes.values() for n in names})

    def fish_name(key, guess=True):
        """guess=False: only names a catch card confirmed (decisions); True: also a lake list
        match (shown in the log - c.carp could be Common or Crucian Carp)"""
        if key in fish_keys or not guess:
            return fish_keys.get(key)
        if en := FISH_NAMES_EN.get(key):          # translation, in the lake list's spelling if it has it
            return {n.lower(): n for n in all_lake_fish}.get(en.lower(), en)
        parts =[p for p in re.split(r"[._\- ]+", key.lower()) if p]

        def fits(name):
            words = name.lower().split()
            if len(parts) == 1:
                return "".join(words) == parts[0]
            return len(words) >= 2 and words[-1] == parts[-1] and words[0].startswith(parts[0])
        found = [n for n in all_lake_fish if parts and fits(n)]
        found = [n for n in found if n in lakes.get(lake_now["name"], [])] or found
        return found[0] if len(found) == 1 else None

    def learn_fish_key(key, name):
        """A caught fish: its catch card name is the English name of the game's key"""
        real = {n.lower(): n for n in all_lake_fish}.get((name or "").lower())
        if not key or not real or fish_keys.get(key) == real:
            return
        if key in fish_keys:                      # a misread card must not rename a known fish
            write(f"Card says {real}, but \"{key}\" is {fish_keys[key]} - kept {fish_keys[key]}", "muted")
            return
        fish_keys[key] = real
        try:
            with open(fish_keys_file, "w", encoding="utf-8") as f:
                json.dump(fish_keys, f, indent=1, sort_keys=True)
        except OSError:
            pass
        write(f"Learned: the game calls {real} \"{key}\"", "muted")

    def fish_label(f):
        """'Chinese Sleeper 123 g size 1' / 'Pike 3250 g size 4' from the game's bite data"""
        name = fish_name(f["key"], guess=False) or fish_name(f["key"]) or f["key"]
        return f"{name} {f['weight']} g size {f['grade']}"

    # compact always-on-top overlay that mirrors the status card
    overlay_pos_file = os.path.join(base_dir, "overlay_pos.json")
    overlay = tk.Toplevel(root)
    overlay.withdraw()
    overlay.protocol("WM_DELETE_WINDOW", lambda: on_close())   # Alt+F4 on it = close the app, never
    overlay.overrideredirect(True)                             # a destroyed overlay in a live app
    overlay.attributes("-topmost", True)
    overlay.attributes("-alpha", 0.9)
    ov_frame = tk.Frame(overlay, bg=STATE_STYLE[IDLE][2], highlightthickness=1, highlightbackground=BORDER)
    ov_frame.pack(fill="both", expand=True)
    ov_state = tk.Label(ov_frame, text="WAITING", bg=ov_frame["bg"], fg=STATE_STYLE[IDLE][3],
                        font=(font, 18, "bold"))
    ov_state.pack(padx=16, pady=(8, 0))
    ov_sub = tk.Label(ov_frame, text="", bg=ov_frame["bg"], fg=TEXT, font=(font, 10))
    ov_sub.pack(padx=16)
    # data health: is the game data flowing (see mirror_overlay)
    ov_health = tk.Label(ov_frame, text="", bg=ov_frame["bg"], fg=MUTED, font=(font, 8))
    ov_health.pack(padx=16, pady=(0, 6))
    ov_drag = {}

    def ov_press(e):
        ov_drag["x"], ov_drag["y"] = e.x_root - overlay.winfo_x(), e.y_root - overlay.winfo_y()

    def ov_move(e):
        overlay.geometry(f"+{e.x_root - ov_drag['x']}+{e.y_root - ov_drag['y']}")

    def ov_release(e):
        try:
            import json
            with open(overlay_pos_file, "w") as f:
                json.dump({"x": overlay.winfo_x(), "y": overlay.winfo_y()}, f)
        except Exception:
            pass

    for w in (ov_frame, ov_state, ov_sub, ov_health):
        w.bind("<ButtonPress-1>", ov_press)
        w.bind("<B1-Motion>", ov_move)
        w.bind("<ButtonRelease-1>", ov_release)
        w.bind("<Double-Button-1>", lambda e: toggle_overlay())
        w.configure(cursor="fleur")

    # overlay mode == main window minimized: minimize -> overlay, restore -> full window
    def toggle_overlay():
        if root.state() == "iconic":
            ui["shown_at"] = time.time()
            root.deiconify()
            root.lift()
            root.focus_force()
        else:
            root.iconify()
        sync_overlay()

    def app_has_focus():
        """True if the foreground window belongs to this process (main window, dialogs...)."""
        user32 = ctypes.windll.user32
        pid = ctypes.c_ulong()
        user32.GetWindowThreadProcessId(user32.GetForegroundWindow(), ctypes.byref(pid))
        return pid.value == os.getpid()

    def take_catch_shot(info, attempt=1):
        """Screenshot of the catch screen, overlay hidden so it doesn't cover the fish name.
        The card fades in after a darkened frame, so a shot with no name is retried."""
        s = log_state["session"]
        if not s:
            return
        if not game_in_front():          # never capture anything but the game
            write("Catch screenshot skipped - RF4 was not the window in front")
            keys.release()
            return
        ui["capturing"] = True
        if overlay.winfo_viewable():
            overlay.withdraw()

        def grab():
            try:
                from PIL import ImageGrab
                folder = os.path.join(s.dir, "catches")
                os.makedirs(folder, exist_ok=True)
                name = (time.strftime("%H%M%S", time.localtime(info["t"]))
                        + f"_bite{info['bite']}_catch{info['catch']}"
                        + (f"_fight{info['fight']:.1f}s" if info["fight"] else "") + ".png")
                path = os.path.join(folder, name)
                hwnd = find_game_window()
                shot = capture_window(hwnd) if hwnd else None
                (shot or ImageGrab.grab()).save(path)          # whole screen if the window capture fails
                if attempt == 1:
                    write(f"Catch screenshot: {name}")
                    record("catch_screenshot", time.time(), text=name)

                def read(code=info["bite"], path=path):       # OCR off the UI thread
                    try:
                        fish, weight = read_catch_screen(path)
                        if not fish and attempt < CATCH_SHOT_TRIES:
                            os.remove(path)                    # card not up yet: try again
                            events.put(("catch_retry", {"info": info, "attempt": attempt + 1}, True))
                            return
                        events.put(("species", {"code": code, "name": fish, "weight": weight,
                                                "fish": info.get("fish")}, True))
                    except Exception as e:
                        events.put(("log", {"text": f"Could not read the fish name: {e}"}, True))

                if info["bite"]:
                    threading.Thread(target=read, daemon=True).start()

            except Exception as e:
                write(f"Catch screenshot failed: {e}", "err")

            ui["capturing"] = False
            sync_overlay()

        root.after(200, grab)

    def sync_overlay():
        if ui["capturing"]:
            return
        # Alt-Tab / clicking the game while the full window is open -> back to overlay. Only
        # once the window has had focus: opening the app never drops it straight to overlay
        focused = app_has_focus()
        if focused:
            ui["auto_overlay"] = True
        if root.state() == "normal" and not focused and ui.get("auto_overlay"):
            ui["unfocused_ticks"] += 1
            if ui["unfocused_ticks"] >= 2 and time.time() - ui["shown_at"] > 1.0:
                root.iconify()
        else:
            ui["unfocused_ticks"] = 0
        minimized = root.state() == "iconic"
        if minimized and not overlay.winfo_viewable():
            show_overlay()
        elif not minimized and overlay.winfo_viewable():
            overlay.withdraw()

    def show_overlay():
        x, y = root.winfo_screenwidth() // 2 - px(150), px(40)
        try:
            import json
            with open(overlay_pos_file) as f:
                pos = json.load(f)
            x, y = pos["x"], pos["y"]
        except Exception:
            pass
        overlay.geometry(f"{px(320)}x{px(104)}+{x}+{y}")
        overlay.deiconify()
        overlay.attributes("-topmost", True)

    def mirror_overlay():
        if not overlay.winfo_viewable():
            return
        bg = card.cget("bg")
        for w in (ov_frame, ov_state, ov_sub, ov_health):
            w.configure(bg=bg)
        # the colour already says the state: the big text is just the fish
        now = time.time()
        st, elapsed = ui["state"], now - ui["since"]
        timer = f"{elapsed:.1f} s" if st == BITE else f"{elapsed:.0f} s" if st in (IN_WATER, FIGHT) else ""
        gf = ui.get("bite_fish") if st in (BITE, FIGHT) else None    # the game's data for this bite
        fish, colour = {IDLE: "WAITING", IN_WATER: "IN THE WATER", BITE: "FISH!", FIGHT: "FISH ON"}[st], state_lbl.cget("fg")
        sub = f"cast {timer} ago" if st == IN_WATER else "cast to arm the alarm" if st == IDLE else timer
        if gf:                                      # exact: name in its grade's colour, grams + size below
            fish = fish_name(gf["key"], guess=False) or fish_name(gf["key"]) or gf["key"]
            colour = GRADE_COLOUR.get(gf["grade"], TEXT)
            sub = f"{gf['weight']} g  ·  size {gf['grade']}"
        if st == BITE and ui["strike_t"]:
            if gf:
                sub = f"{fish}  ·  {sub}"
            fish, colour = "BITE NOW!", state_lbl.cget("fg")
        if st in (IDLE, IN_WATER) and now < ui["lost_until"]:
            fish, colour = "FISH LOST", "#d2a8ff"
        if now - ui["fish_left_t"] < 3.0:           # the server said the fish left (14/15)
            fish, colour = "GOT AWAY", "#d2a8ff"
        note = ui.get("recalc_note")
        if ui.get("recalc"):
            fish, colour, sub = "RECALCULATING…", ACCENT, "finding the shield - wait"
        elif note and now < note[2]:                # the result, for a few s
            fish, colour, sub = note[0], note[1], ""
        no_data = no_game_data()
        if no_data:                                 # no fish data: only this, never a guess
            fish, colour, sub = "NO GAME DATA", "#ff6b6b", no_data
        ov_state.configure(text=fish, fg=colour, font=(font, 18 if len(fish) <= 16 else 13, "bold"))
        ov_sub.configure(text=sub)
        # bottom line: a data warning if something's wrong (quiet / my side lost), else the last catch
        text, fg = "", MUTED
        quiet = now - ui["srv_msg_t"]
        if ui.get("game_live") and (quiet >= 10 or not ui["my_side"]):
            text, fg = f"● game data  ·  last {quiet:.0f} s" + ("" if ui["my_side"] else "  ·  my side lost"), "#d29922"
        elif ui["caught"] and not no_data:
            text = f"Last caught:  {ui['caught']['name'] or '?'}  ·  {ui['caught']['weight']}"
        ov_health.configure(text=text, fg=fg)
        overlay.attributes("-topmost", True)       # stay above the game window

    # log
    tk.Label(root, text="Events", bg=BG, fg=MUTED, font=(font, 9)).pack(anchor="w", padx=18, pady=(10, 2))
    log = tk.Text(root, bg=PANEL, fg=TEXT, relief="flat", font=("Consolas", 10), height=10,
                  highlightthickness=1, highlightbackground=BORDER, padx=8, pady=6, wrap="word")
    log.pack(fill="both", expand=True, padx=18, pady=(0, 16))
    for tag, color in (("bite", "#ff6b6b"), ("cast", "#58a6ff"), ("hook", "#3fb950"),
                       ("muted", MUTED), ("err", "#f0883e")):
        log.tag_configure(tag, foreground=color)
    log.configure(state="disabled")

    def write(text, tag="muted", t=None):
        stamp = time.strftime("%H:%M:%S", time.localtime(t or time.time()))
        app_log(f"{stamp}  {text}")
        log.configure(state="normal")
        log.insert("end", f"{stamp}  {text}\n", tag)
        log.see("end")
        log.configure(state="disabled")

    HUD_NOTE[0] = lambda text: events.put(("log", {"text": text}, True))   # from the HUD search thread
    HUD_MISSING[0] = lambda: events.put(("shield_missing", {}, True))

    def apply_state(state, t):
        ui["state"], ui["since"] = state, t
        title, sub, bg, fg = STATE_STYLE[state]
        for w in (card, state_lbl, sub_lbl):
            w.configure(bg=bg)
        state_lbl.configure(text=title, fg=fg)
        sub_lbl.configure(text=sub)
        if state != BITE:
            alarm.stop()
            shield.disarm()
            ui["strike_t"] = None
        if state in (IDLE, IN_WATER):
            ui["bite_t"] = None
            ui["bite_name"] = ui["bite_size"] = None   # no stale name on the next fight
        if state == IN_WATER:
            shield.note_base()                    # bait just went in: the shield is whole now

    def hotkey_handler(name, key):
        def handler(failed=False):
            if failed:
                events.put(("log", {"text": f"{key} hotkey unavailable (used by another app)"}, True))
            else:
                events.put(("mark", {"t": time.time(), "name": name}, True))
        return handler

    def on_lost(d):
        ui["lost_until"] = time.time() + 5.0
        write(f"FISH LOST - {d['why']}", "err", d["t"])
        record("fish_lost", d["t"], text=f"FISH LOST - {d['why']}")
        alarm.lost()

    # interfaces
    def load_ifaces():
        try:
            from scapy.all import conf
            names = ["Auto (default adapter)"]
            for iface in conf.ifaces.values():
                if getattr(iface, "ips", None) and any(iface.ips.get(4, [])):
                    names.append(iface.description or iface.name)
            iface_box["values"] = names
        except Exception as e:
            write(f"Could not list adapters: {e}", "err")

    listen = {"want": False, "endpoint": None, "last_check": 0.0}

    def stop_sniffer():
        if sniffer["obj"]:
            try:
                sniffer["obj"].stop()
            except Exception:
                pass
            sniffer["obj"] = None

    # second capture, on from the start: all TCP but web, so it sees the game's login
    # (the first packet of a new connection, before the capture above can find the server)
    game_data = {"sniffer": None}
    decoder = GameDecoder(lambda kind, **d: events.put((kind, d, True)))

    def decode(pkt):
        try:
            decoder.packet(pkt)
        except Exception as e:                    # never let a bad packet end the capture
            events.put(("log", {"text": f"Game data: {e.__class__.__name__}: {e}"}, True))

    def start_game_data():
        if game_data["sniffer"]:
            return
        try:
            from scapy.all import AsyncSniffer, conf
            iface = None
            if not iface_var.get().startswith("Auto"):
                for i in conf.ifaces.values():
                    if (i.description or i.name) == iface_var.get():
                        iface = i
            # the network card + loopback: a local test server (127.0.0.1) only shows up on the latter
            ifaces = [iface or conf.iface] + ([conf.loopback_name] if getattr(conf, "loopback_name", None) else [])
            s = AsyncSniffer(filter="tcp and not port 443 and not port 80", store=False, iface=ifaces, prn=decode)
            s.start()
            game_data["sniffer"] = s
        except Exception as e:
            write(f"Game data capture failed: {e}", "err")

    GAME_DATA_GRACE = 4.0                         # s after the game connects for its login to be seen

    def no_game_data():
        """Why there's no fish data ("" = fine, or the game isn't connected yet). The app never
        guesses without it: the overlay says this, and bites get no alarm"""
        if not listen["endpoint"] or ui.get("game_live"):
            return ""
        if ui.get("data_lost"):
            return "lost mid-game · Alarm app must be running before RF4 starts"
        if not listen.get("was_running") and time.time() - listen.get("found_t", 0) < GAME_DATA_GRACE:
            return ""                             # game just connected: its login is on the way
        return "Alarm app must be running before RF4 starts"

    def game_data_hint():
        """No fish data (the game was already running when the app started, or the data was
        lost mid-game): a pop-up that says why and what to do, with a Restart button (once per run)"""
        if not no_game_data() or ui.get("hint_shown"):
            return
        ui["hint_shown"] = True
        win = tk.Toplevel(root)
        ui["hint_win"] = win
        win.title("Restart needed")
        win.configure(bg=BG)
        win.resizable(False, False)
        win.attributes("-topmost", True)          # comes up in front once, then behaves like any
        win.after(1500, lambda: win.winfo_exists() and win.attributes("-topmost", False))   # window
        why = ("The connection to the game was lost, so the app can't read the fish any more."
               if ui.get("data_lost") else
               "The game was already running when the app started, so the app can't read the fish.")
        tk.Label(win, text="No fish data", bg=BG, fg="#ff6b6b", font=(font, 14, "bold")).pack(
            anchor="w", padx=px(24), pady=(px(20), px(6)))
        tk.Label(win, text=why, bg=BG, fg=TEXT, font=(font, 10), wraplength=px(360), justify="left").pack(
            anchor="w", padx=px(24))
        tk.Label(win, text="Alarm app must be running before RF4 starts:\n\n"
                           "1.  Close Russian Fishing 4\n"
                           "2.  Click Restart below\n"
                           "3.  Start the game again",
                 bg=BG, fg=TEXT, font=(font, 10), justify="left").pack(anchor="w", padx=px(24), pady=(px(12), 0))
        tk.Label(win, text="Until then you get no alarm.", bg=BG, fg=MUTED, font=(font, 9)).pack(
            anchor="w", padx=px(24), pady=(px(10), 0))
        b = button(win, "Restart", restart_app, accent=True)
        b.configure(padx=px(40), pady=px(10), font=(font, 12, "bold"))
        b.pack(pady=(px(16), px(22)))
        win.update_idletasks()
        win.geometry(f"+{root.winfo_screenwidth() // 2 - win.winfo_width() // 2}"
                     f"+{root.winfo_screenheight() // 2 - win.winfo_height() // 2}")
        win.focus_force()

    def follow_game_server():
        """Find the server RF4 is connected to and (re)start the capture on it."""
        if not listen["want"]:
            return
        listen["last_check"] = time.time()
        try:
            ep = find_game_server()
        except Exception as e:
            ep = None
            write(f"Could not look up RF4's connection: {e}", "err")
        if not listen.get("looked"):              # first look: RF4 already connected = its login
            listen["looked"] = True               # is gone, no fish data this game (no waiting)
            listen["was_running"] = bool(ep)
        elif ep != listen["endpoint"]:            # RF4 closed / restarted with the app open: this
            listen["was_running"] = False         # login is seen, so wait for it as normal
        if ep == listen["endpoint"] and (sniffer["obj"] or not ep):
            return
        stop_sniffer()
        listen["endpoint"], listen["found_t"] = ep, time.time()
        if not ep:
            conn.configure(text="● Waiting for RF4…", fg="#d29922")
            write("RF4 not connected - waiting for the game")
            return
        ip, port = ep
        try:
            from scapy.all import AsyncSniffer, conf
            iface = None
            if not iface_var.get().startswith("Auto"):
                for i in conf.ifaces.values():
                    if (i.description or i.name) == iface_var.get():
                        iface = i
            engine.reset()
            engine.game_port = port
            if ip.startswith("127.") and getattr(conf, "loopback_name", None):
                iface = conf.loopback_name        # local test server: traffic never reaches the card
            s = AsyncSniffer(filter=f"tcp and host {ip} and port {port}", store=False, iface=iface,
                            prn=lambda p: events.put(("packet", {"pkt": p}, True)))
            s.start()
            time.sleep(0.3)
            if getattr(s, "exception", None):
                raise s.exception
            sniffer["obj"] = s
        except Exception as e:
            listen["endpoint"] = None
            write(f"Could not start capture: {e}", "err")
            write("Make sure Npcap is installed; try running as administrator.", "err")
            return
        conn.configure(text=f"● Listening {ip}:{port}", fg="#3fb950")
        write(f"Found RF4 server {ip}:{port} - listening")

    def toggle_pause():
        """Stop: no alarm, no pop-up, no shield watch until Start. Listening goes on underneath:
        the fish data can only be read from the game's login, so it must never be dropped"""
        ui["paused"] = not ui.get("paused")
        if ui["paused"]:
            alarm.stop()
            shield.disarm()
            start_btn.configure(text="Start", bg="#238636", activebackground="#2ea043")
            write("Stopped - no alarm or pop-up until Start", "err")
        else:
            start_btn.configure(text="Stop", bg="#da3633", activebackground="#f85149")
            write("Started", "cast")

    def start_listening():
        listen["want"] = True
        try:
            log_state["session"] = SessionLog(base_dir)
            write("Logging to logs\\sessions\\" + os.path.basename(log_state["session"].dir))
        except Exception as e:
            write(f"Could not create session log: {e}", "err")
        start_game_data()
        conn.configure(text="● Waiting for RF4…", fg="#d29922")   # until the game's server is found
        follow_game_server()

    def replay_dialog():
        paths = filedialog.askopenfilenames(title="Pick capture(s)", filetypes=[("Captures", "*.pcapng *.pcap")])
        if not paths:
            return

        def work():
            from scapy.utils import PcapNgReader, PcapReader
            for path in paths:
                events.put(("log", {"text": f"Replay: {path.split('/')[-1]}"}, True))
                rep = Engine(lambda kind, **d: events.put(("replay", {"kind": kind, **d}, True)))
                reader = PcapNgReader if path.lower().endswith("ng") else PcapReader
                with reader(path) as r:
                    for pkt in r:
                        rep.packet(pkt)
            events.put(("log", {"text": "Replay finished"}, True))
        threading.Thread(target=work, daemon=True).start()

    def on_bite(d):
        ui["bites"] += 1
        ui["bite_t"], ui["bite_size"], ui["hook_t"] = d["t"], d["size"], None
        ui["since"] = d["t"]                                   # restart timer if a new fish replaces one
        record("bite", d["t"], d["size"])
        stat_vals["bites"].configure(text=str(ui["bites"]))
        stat_vals["size"].configure(text=f"{d['size']}B")
        # the game's data for this bite is the same message, read by the other capture: it may
        # come just before this (used now) or just after (on_game_fish names it then)
        g = ui.get("game_fish")
        ui["bite_fish"] = g if g and abs(g["t"] - d["t"]) < 1.5 else None
        ui["bite_name"] = fish_label(ui["bite_fish"]) if ui["bite_fish"] else None
        ui["strike_t"] = None
        if no_game_data():                            # no fish data: never a guess, never an alarm
            write(f"Bite, but no game data - {no_game_data()}", "err", d["t"])
            return
        what = ui["bite_name"] or "name coming"
        write(f"FISH! {what} ({d['wait']:.1f} s after cast)", "bite", d["t"])
        if ui.get("paused"):                          # Stop pressed: logged, nothing else
            return
        alarm.start()
        flash_taskbar(root.winfo_id())
        focus_game()                                  # the game up, so you can hook it yourself
        ui["shield_look"] = None
        shield.arm()

    def on_game_fish(d):
        """The game's data for a bite (decrypted 14/14): exact fish, weight, grade"""
        ui["game_fish"] = d
        late = ui["state"] == FIGHT                   # already hooked: it's this fish, however late
        if not late and (ui["state"] != BITE or not ui["bite_t"] or abs(d["t"] - ui["bite_t"]) >= 1.5):
            return                                    # before the bite: on_bite picks it up
        if ui.get("bite_fish"):
            return                                    # on_bite had it already
        ui["bite_fish"] = d                           # came just after the bite: decide now
        ui["bite_name"] = fish_label(d)
        write(f"  = {ui['bite_name']} (game data)", "bite", d["t"])

    def pump():
        try:
            for _ in range(500):
                kind, d, internal = events.get_nowait()
                if kind == "packet":
                    engine.packet(d["pkt"])
                elif kind == "overlay":
                    toggle_overlay()
                elif kind == "quit":                  # app updated: the new one is starting
                    on_close()
                elif kind == "restart_app":
                    restart_app()
                elif kind == "fish":
                    on_game_fish(d)
                elif kind == "msg":
                    if log_state["session"]:
                        log_state["session"].message(**d)
                    if d["from_server"]:
                        ui["srv_msg_t"] = time.time()     # data health on the overlay
                        if (d["main"], d["sub"]) == (14, 15):
                            ui["fish_left_t"] = time.time()
                            write("Fish left (game data)", "err", d["t"])
                elif kind == "live":
                    ui["game_live"] = ui["my_side"] = d["on"]
                    ui["srv_msg_t"] = time.time()
                    ui["data_lost"] = not d["on"]
                    if not d["on"]:                   # lost mid-game: no fish, only the restart info
                        alarm.stop()
                        shield.disarm()
                        game_data_hint()
                elif kind == "my_side":
                    ui["my_side"] = d["on"]
                elif kind == "map":
                    if d["lake"] in lakes and d["lake"] != lake_now["name"]:
                        lake_now["name"] = settings["lake"] = d["lake"]
                        save_settings()
                        write(f"Map: {d['lake']}", "cast")
                elif kind == "mute":
                    mute_var.set(not mute_var.get())
                    alarm.muted = mute_var.get()
                    alarm.stop()
                    write("Muted" if alarm.muted else "Sound on")
                elif kind == "replay":
                    k = d.pop("kind")
                    t = d.get("t")
                    if k == "bite":
                        write(f"  FISH {d['size']}B, {d['wait']:.1f} s after cast", "bite", t)
                    elif k == "landed":
                        write(f"  landed (catch data {d['size']}B)", "hook", t)
                    elif k == "lost":
                        write(f"  FISH LOST - {d['why']}", "err", t)
                    elif k == "left":
                        write(f"  fish left ({d['since']:.1f} s after bite)", "muted", t)
                    elif k == "cast":
                        write("  cast", "cast", t)
                    elif k == "hook":
                        extra = f" ({d['delay']:.1f} s after bite)" if d.get("delay") else ""
                        write(f"  hook{extra}", "hook", t)
                    elif k == "log":
                        write(f"  {d['text']}", "muted", t)
                elif kind == "state":
                    apply_state(d["state"], d["t"])
                elif kind == "cast":
                    ui["last_cast_t"] = time.time()
                    ui["casts"] += 1
                    stat_vals["casts"].configure(text=str(ui["casts"]))
                    write("Cast - alarm armed", "cast", d["t"])
                    record("cast", d["t"])
                elif kind == "bite":
                    on_bite(d)
                elif kind == "mark":
                    t = d["t"]
                    parts = []
                    if ui["bite_t"]:
                        parts.append(f"{t - ui['bite_t']:.1f} s after bite")
                    label = {"mark_dip": "F8 mark: float dipped", "mark_fish_left": "F7 mark: fish left",
                             "mark_strike_now": "F5 mark: STRIKE NOW"}[d["name"]]
                    if d["name"] == "mark_strike_now":
                        ui["marked_until"] = time.time() + 1.0
                    write(label + (f" ({', '.join(parts)})" if parts else ""), "cast", t)
                    record(d["name"], t, text=label)
                    if d["name"] == "mark_fish_left":
                        engine.detector.fish_left(t)
                elif kind == "shield_read":
                    if log_state["session"]:
                        log_state["session"].shield(d["t"], ui["bite_t"], d)
                    if d["look"] != ui["shield_look"]:    # only changes go to the on-screen log
                        ui["shield_look"] = d["look"]
                        since = d["t"] - ui["bite_t"] if ui["bite_t"] else 0
                        write(f"Shield {d['look']} ({d['top']} {d['top_share']:.0%}, avg {d['avg']}) "
                              f"{since:.1f} s after the fish came", "muted", d["t"])
                elif kind == "shield_gone":
                    if ui["state"] == BITE and not ui["strike_t"] and not ui.get("paused"):
                        ui["strike_t"] = d["t"]
                        alarm.strike()
                        since = d["t"] - ui["bite_t"] if ui["bite_t"] else 0
                        write(f"BITE NOW - shield gone {since:.1f} s after the fish came", "bite", d["t"])
                        record("shield_gone", d["t"])
                elif kind == "recalc_done":
                    ui["recalc"] = False
                    recalc_btn.configure(text="Recalculate shield")
                    f = d["found"]
                    if f:
                        write(f"Shield found: interface {f['hud']:.0%}, match {f['score']:.2f}", "hook")
                        ui["recalc_note"] = ("SHIELD FOUND", "#3fb950", time.time() + 3)
                    else:
                        write("Shield not found - line clip on (Ctrl + / Ctrl −), then Recalculate", "err")
                        ui["recalc_note"] = ("SHIELD NOT FOUND", "#ff6b6b", time.time() + 3)
                        shield_prompt()
                    if f and ui.get("shield_win") and ui["shield_win"].winfo_exists():
                        ui["shield_win"].destroy()
                elif kind == "shield_missing":
                    write("Shield not found on the game screen - line clip on (Ctrl + / Ctrl −), "
                          "then Recalculate", "err")
                    shield_prompt()
                elif kind == "catch_retry":
                    root.after(150, lambda d=d: take_catch_shot(d["info"], d["attempt"]))
                elif kind == "species":
                    keys.release()                    # name read (or gave up): keys work again
                    if gf := d.get("fish"):           # the game's data: exact name and weight
                        if d["name"] and valid_fish_name(d["name"]):
                            learn_fish_key(gf["key"], d["name"])
                        d["name"] = fish_name(gf["key"], guess=False) or d["name"]
                        d["weight"] = f"{gf['weight']} g" if gf["weight"] < 1000 else f"{gf['weight'] / 1000:.3f} kg"
                    if d["weight"]:                   # shown on the overlay until the next fish
                        ui["caught"] = {"weight": d["weight"], "name": d["name"] or ""}
                    if not d["name"]:
                        write(f"Could not read the fish name for code {d['code']}B", "err")
                    elif not (added := species.add(d["code"], d["name"])):
                        write(f"Read \"{d['name']}\" for code {d['code']}B - not a fish name, not saved", "err")
                    else:
                        fish, new_code, clash = added
                        note = (" - new code learned" if new_code else
                                " - CLASH: this code had another fish before" if clash else "")
                        write(f"Caught: {fish} {d['weight']} (code {d['code']}B){note}", "hook")
                        record("species", time.time(), d["code"], text=f"{fish} {d['weight']}")
                elif kind == "landed":
                    write(f"Landed (catch data {d['size']}B)", "hook", d["t"])
                    record("landed", d["t"], d["size"])
                    info = {"t": d["t"], "bite": ui["bite_size"], "catch": d["size"],
                            "fight": d["t"] - ui["hook_t"] if ui["hook_t"] else None,
                            "fish": ui.get("bite_fish")}
                    if info["bite"] and game_in_front():
                        keys.hold(CATCH_HOLD)
                    root.after(int(CATCH_SHOT_DELAY * 1000), lambda i=info: take_catch_shot(i))
                elif kind == "lost":
                    on_lost(d)
                elif kind == "left":
                    write(f"Fish left the bait ({d['since']:.1f} s after bite) - still armed", "muted", d["t"])
                    record("fish_left", d["t"])
                    ui["lost_until"] = time.time() + 5.0   # same purple screen as a lost fish
                elif kind == "hook":
                    if d["delay"] is not None:
                        stat_vals["react"].configure(text=f"{d['delay']:.1f}s")
                    write("Hooked" + (f" ({d['delay']:.1f} s after bite)" if d["delay"] else ""), "hook", d["t"])
                    record("hook", d["t"])
                    ui["hook_t"] = d["t"]
                elif kind == "log":
                    write(d["text"], "muted", d.get("t"))
                    if d.get("t"):
                        record(d["text"].split(" (")[0].lower().replace(" ", "_"), d["t"], text=d["text"])
        except queue.Empty:
            pass
        root.after(50, pump)

    def tick():
        if listen["want"] and time.time() - listen["last_check"] > 2.0:
            follow_game_server()                  # new login = new port: follow it
        # no packets when stopped: don't call fish lost. Nor while game messages still wait to be
        # read: the fight ticks may be sitting in the queue
        # Packets can reach the app seconds late (5 s seen): judge the silence on the packet
        # clock, else a fight on its first seconds is called lost while its ticks are on the way
        if sniffer["obj"] and events.empty() and engine.last_t is not None:
            engine.detector.check_timeout(engine.last_t + time.time() - engine.last_wall)
        elapsed = time.time() - ui["since"]
        st = ui["state"]
        if st in (IDLE, IN_WATER) and time.time() < ui["lost_until"]:
            for w in (card, state_lbl, sub_lbl):
                w.configure(bg="#3a2350")
            state_lbl.configure(text="FISH LOST", fg="#d2a8ff")
            sub_lbl.configure(text="It got away")
        elif st in (IDLE, IN_WATER) and state_lbl.cget("text") == "FISH LOST":
            apply_state(st, ui["since"])
        elif st == IN_WATER:
            sub_lbl.configure(text=f"Waiting for a fish · {elapsed:.0f} s")
        elif st == BITE:
            what = ui["bite_name"] or "Fish on the bait"
            sub_lbl.configure(text=f"{what} · {elapsed:.1f} s")
            ui["flash"] = not ui["flash"]
            bg = "#7a1f1f" if ui["flash"] else STATE_STYLE[BITE][2]
            if ui["strike_t"]:                        # shield gone: hook now
                bg = "#e3b341"
                state_lbl.configure(text="BITE NOW!", fg="#111111")
            for w in (card, state_lbl, sub_lbl):
                w.configure(bg=bg)
        elif st == FIGHT:
            sub_lbl.configure(text=f"Fish on · {elapsed:.0f} s")
        if ui.get("paused"):
            sub_lbl.configure(text="STOPPED - no alarm or pop-up · press Start")
        if ui.get("recalc"):
            sub_lbl.configure(text="Recalculating the shield position - wait")
        no_data = no_game_data()
        if no_data:                                   # the card says it too, not just the overlay
            for w in (card, state_lbl, sub_lbl):
                w.configure(bg="#5c1a1a")
            state_lbl.configure(text="NO GAME DATA", fg="#ff6b6b")
            sub_lbl.configure(text=no_data[0].upper() + no_data[1:])
            ui["card_no_data"] = True
            game_data_hint()                          # the pop-up too (once per run)
        elif ui.pop("card_no_data", False):           # data back: the normal card again
            apply_state(st, ui["since"])
            if ui.get("hint_win") and ui["hint_win"].winfo_exists():
                ui["hint_win"].destroy()              # nothing to restart any more
        sync_overlay()
        mirror_overlay()
        if time.time() < ui["marked_until"]:          # visible confirmation of an F5 press
            ov_sub.configure(text="✓ strike moment marked")
            sub_lbl.configure(text="✓ strike moment marked")
        root.after(250, tick)

    def on_close():
        if root.state() == "normal":
            settings["geometry"] = root.geometry()
            save_settings()
        alarm.stop()
        if log_state["session"]:
            log_state["session"].close()
        if sniffer["obj"]:
            try:
                sniffer["obj"].stop()
            except Exception:
                pass
        root.destroy()

    def restart_app():
        """Close cleanly and start a fresh copy. The new one waits until this one is gone
        (hotkeys and the capture can only belong to one app at a time)."""
        start_self(*sys.argv[1:])
        on_close()

    root.protocol("WM_DELETE_WINDOW", on_close)
    write("Ready. Alarm app must be running before RF4 starts. Cast to arm the alarm.")
    write("Hotkeys (work in-game): F5 STRIKE NOW mark · F7 fish left · F8 float dipped · F10 overlay · F11 mute")
    global_hotkey(MARK_HOTKEY, hotkey_handler("mark_dip", "F8"))
    global_hotkey(LEFT_HOTKEY, hotkey_handler("mark_fish_left", "F7"))
    global_hotkey(STRIKE_HOTKEY, hotkey_handler("mark_strike_now", "F5"))

    def action_hotkey(name, key):
        def handler(failed=False):
            if failed:
                events.put(("log", {"text": f"{key} hotkey unavailable (used by another app)"}, True))
            else:
                events.put((name, {}, True))
        return handler
    global_hotkey(OVERLAY_HOTKEY, action_hotkey("overlay", "F10"))
    global_hotkey(MUTE_HOTKEY, action_hotkey("mute", "F11"))
    root.after(100, load_ifaces)

    def update_check():
        """On start: Npcap there? newer app (exe only)? Runs in the background"""
        log = lambda text: events.put(("log", {"text": text}, True))
        try:
            for left in (".old", ".new"):                    # left by the last (or a failed) update
                if FROZEN and os.path.exists(sys.executable + left):
                    try:
                        os.remove(sys.executable + left)
                    except OSError:
                        pass
            try:
                if not english_ocr_installed():
                    log("English text recognition missing - fish names / weights can't be read. "
                        "Windows Settings > Time & Language > Language > Add a language > English (US)")
            except Exception:
                pass
            game = find_game_window()
            if game:
                hud_box("shield", game)                      # first look for the HUD (this size)
            if not npcap_installed():
                if install_npcap(log):
                    events.put(("restart_app", {}, True))    # listening needs it from the start
                return
            rel = latest_release()
            if not rel:
                log("No release yet - nothing to update")
                return
            n, assets = rel
            if FROZEN and n > APP_VERSION and "RF4BiteAlarm.exe" in assets:
                log(f"New app version {n} (this is {APP_VERSION}) - downloading...")
                update_exe(assets["RF4BiteAlarm.exe"], log)
                events.put(("quit", {}, True))
                return
            log(f"Up to date: app {APP_VERSION or 'dev'}")
        except Exception as e:
            log(f"Update check failed: {e}")

    def startup():
        threading.Thread(target=update_check, daemon=True).start()
        start_listening()        # listening runs the whole time (Stop only pauses the alarm)
        # on top when opened: Windows may start it behind the game (Restart, slow start)
        focus_window(ctypes.windll.user32.GetParent(root.winfo_id()))
    root.after(400, startup)
    pump()
    tick()
    root.mainloop()


# --------------------------------------------------------------------------
# CLI replay (testing)
# --------------------------------------------------------------------------

def run_replay(paths):
    from scapy.utils import PcapNgReader, PcapReader
    for path in paths:
        print(f"== {path}")
        start = {}

        def emit(kind, **d):
            t = d.get("t", 0)
            start.setdefault("t", t)
            rel = t - start["t"]
            if kind == "bite":
                print(f"  {rel:8.2f}  *** BITE  {d['size']}B  ({d['wait']:.1f} s after cast)")
            elif kind == "landed":
                print(f"  {rel:8.2f}  LANDED (catch data {d['size']}B)")
            elif kind == "left":
                print(f"  {rel:8.2f}  fish left ({d['since']:.1f} s after bite)")
            elif kind == "lost":
                print(f"  {rel:8.2f}  !!! FISH LOST - {d['why']}")
            elif kind == "hook":
                extra = f"  ({d['delay']:.1f} s after bite)" if d.get("delay") else ""
                print(f"  {rel:8.2f}  hook{extra}")
            elif kind == "cast":
                print(f"  {rel:8.2f}  cast")
            elif kind == "log":
                print(f"  {rel:8.2f}  {d['text']}")

        eng = Engine(emit)
        reader = PcapNgReader if path.lower().endswith("ng") else PcapReader
        with reader(path) as r:
            for pkt in r:
                start.setdefault("t", float(pkt.time))
                eng.packet(pkt)


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--replay":
        run_replay(sys.argv[2:])
    elif sys.argv[1:2] == ["--selftest"]:                         # exe check: every part loads
        out = []
        for name, test in (("scapy", lambda: __import__("scapy.all").all.AsyncSniffer),
                           ("ocr", lambda: __import__("winsdk.windows.media.ocr").windows.media.ocr.OcrEngine),
                           ("imaging", lambda: __import__("winsdk.windows.graphics.imaging")),
                           ("streams", lambda: __import__("winsdk.windows.storage.streams")),
                           ("win32", lambda: __import__("win32gui")),
                           ("propsys", lambda: __import__("win32com.propsys.propsys")),
                           ("requests", lambda: __import__("requests")),
                           ("PIL", lambda: __import__("PIL.Image")), ("psutil", lambda: __import__("psutil")),
                           ("tkinter", lambda: __import__("tkinter")),
                           ("files", lambda: [open(os.path.join(RES_DIR, f), "rb").close() for f in
                                              ("app.ico", "lakes.json", "Fishing-bell-sound-effect.mp3")]),
                           ("ocr-read", selftest_ocr), ("adapters", selftest_adapters),
                           ("capture", selftest_capture), ("hud-finder", selftest_hud)):
            try:
                test()
                out.append(f"ok   {name}")
            except Exception as e:
                out.append(f"FAIL {name}: {e!r}")
        out.append(f"version {APP_VERSION}, data {DATA_DIR}")
        with open(os.path.join(LOG_DIR, "selftest.txt"), "w") as f:
            f.write("\n".join(out))
    else:
        if FROZEN:
            seed_data()
        run_ui()
