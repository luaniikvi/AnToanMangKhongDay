#!/usr/bin/env python3
"""802.11 data-frame injector shaped for the AWID2 LightGBM classifier.

The classifier reads four fields to reach `injection` for this shape, and the
card has to produce all of them:

    wlan.fc.type_subtype    0x0020   data, no QoS
    wlan.fc.ds              0x01     to-DS
    radiotap.datarate       1.0      Mbps
    radiotap.channel.cck    1        legacy CCK, implied by the 1 Mbps rate
    frame.len               87..99 at the receiving monitor VIF

Hardware requirement, and the reason this tool exists at all: the card must let
the driver pick a 1 Mbps rate for a data frame. The AR9271 (`ath9k_htc`) does.
The RTL8188EUS (`rtl8xxxu`) does not — it pins every data frame at 26 Mbps no
matter what radiotap declares, and `iw dev set bitrates` answers "Operation not
supported". On such a card this tool refuses to start instead of running a
flood that scores `normal`.

Measured on air with AR9271 transmitting and MT7921 receiving on channel 8:

    injected  40..52 B  ->  frame.len 87..99  ->  injection  100%  (3997/3997)
    injected  <=38 B    ->  rejected as malformed, never reaches the classifier
    injected  >=56 B    ->  frame.len >=103   ->  normal

To-DS is not optional. Holding everything else constant, a data frame with
wlan.fc.ds 0x00 or 0x02 scores `normal` 600/600 times, and 0x01 scores
`injection` 600/600 times.

Signal strength is not a gate for this class: the score stayed above the
threshold from -100 dBm through -10 dBm with no holes, unlike `impersonation`.

Address layout is the one that stays clean:
    addr1  broadcast          unicast addr1 makes the card retransmit, and the
                              retries arrive with DS=0 and score `normal`
    addr2  fresh random MAC   per frame, so the run looks like MAC churn
    addr3  broadcast

radio layout:
    injector  an AR9271 (ath9k_htc) in monitor mode
    sensor    monitor VIF on the connected card; it keeps the uplink alive

The run has no file output. A tshark reader on the sensor VIF counts the frames
that actually reach the air, and one status line per interval goes to the
terminal.

Interfaces are configured on start and returned to managed mode on exit,
Ctrl-C or SIGTERM.
"""
import argparse
import os
import random
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections import Counter

from scapy.all import Dot11, RadioTap, Raw, conf

conf.verb = 0

SENSOR_NAME = "injmon"
DEFAULT_SIZE = 46
DEFAULT_RATE = 2
DEFAULT_PPS = 500
INTERVAL = 2.0

# Measured on the AR9271. Lengths are what the sensor reports, which is the
# injected total plus the sensor's radiotap header minus scapy's 8-byte one.
GOOD_LEN = (87, 99)
SAFE_INJECT = (40, 52)

# Used only when no card is associated and the caller gave no --channel:
# the label does not depend on which channel the frames sit on.
FALLBACK_CHANNEL = 8

# The only driver that lets userspace choose a 1 Mbps data-frame rate. Anything
# else silently rewrites the rate and the whole run scores `normal`.
RATE_CAPABLE_DRIVERS = {"ath9k_htc"}

REQUIRED_TOOLS = {
    "iw": "iw",
    "ip": "iproute2",
    "nmcli": "network-manager",
    "tshark": "tshark",
}


def require_tools():
    """Fail with the package name, not a FileNotFoundError traceback."""
    missing = [pkg for tool, pkg in REQUIRED_TOOLS.items() if shutil.which(tool) is None]
    if missing:
        raise SystemExit(
            "missing packages: " + ", ".join(sorted(set(missing)))
            + "\n  sudo apt install -y " + " ".join(sorted(set(missing)))
        )


def run(args, check=True):
    proc = subprocess.run(args, capture_output=True, text=True)
    if check and proc.returncode:
        raise SystemExit(f"{' '.join(args)}: {proc.stderr.strip() or proc.returncode}")
    return proc


def driver_of(iface):
    try:
        link = os.path.realpath(f"/sys/class/net/{iface}/device/driver")
        return os.path.basename(link)
    except OSError:
        return None


def phy_of(iface):
    out = run(["iw", "dev", iface, "info"]).stdout
    for line in out.splitlines():
        if "wiphy" in line:
            return f"phy{line.split()[-1]}"
    raise SystemExit(f"cannot resolve phy for {iface}")


def phy_of_or_none(iface):
    try:
        return phy_of(iface)
    except SystemExit:
        return None


def wireless_ifaces():
    found = []
    for line in run(["iw", "dev"]).stdout.splitlines():
        line = line.strip()
        if line.startswith("Interface "):
            found.append(line.split(None, 1)[1])
    return found


def connected_wireless():
    for iface in wireless_ifaces():
        if "Connected to" in run(["iw", "dev", iface, "link"], check=False).stdout:
            return iface
    return None


def connected_target(sense):
    """BSSID, SSID and channel of the network the sensor card is joined to."""
    link = run(["iw", "dev", sense, "link"], check=False).stdout
    bssid = ssid = channel = None
    for line in link.splitlines():
        line = line.strip()
        if line.startswith("Connected to"):
            bssid = line.split()[2]
        elif line.startswith("SSID:"):
            ssid = line.split(":", 1)[1].strip()
        elif line.startswith("freq:"):
            freq = float(line.split(":", 1)[1])
            channel = int((freq - 2407) // 5) if freq < 3000 else int((freq - 5000) // 5)
    return bssid, ssid, channel


def channel_of(freq):
    freq = float(freq)
    return int((freq - 2407) // 5) if freq < 3000 else int((freq - 5000) // 5)


def current_channel(iface):
    for line in run(["iw", "dev", iface, "info"], check=False).stdout.splitlines():
        line = line.strip()
        if line.startswith("channel "):
            return int(line.split()[1])
        if "center1:" in line:
            return channel_of(line.split("center1:")[1].split()[0])
    return None


def supports_monitor(iface):
    phy = phy_of_or_none(iface)
    if not phy:
        return False
    info = run(["iw", "phy", phy, "info"], check=False).stdout
    block = info.split("Supported interface modes:", 1)
    if len(block) < 2:
        return False
    return "* monitor" in block[1].split("Band 1:", 1)[0]


def iface_type(iface):
    for line in run(["iw", "dev", iface, "info"], check=False).stdout.splitlines():
        line = line.strip()
        if line.startswith("type "):
            return line.split(None, 1)[1]
    return None


def wait_managed(iface, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if iface_type(iface) == "managed":
            state = run(["ip", "link", "show", iface], check=False).stdout
            if "state UP" in state or "state UNKNOWN" in state:
                return True
        time.sleep(0.1)
    return False


def rate_capable(iface):
    """Only ath9k_htc lets a data frame go out at 1 Mbps from userspace."""
    drv = driver_of(iface)
    if drv is None:
        return False, "no driver node; is this a USB or PCI wireless card?"
    if drv in RATE_CAPABLE_DRIVERS:
        return True, drv
    return False, drv


def pick_radios(inject, sense, channel=None):
    """Resolve the two roles.

    The injector is not probed by transmitting a beacon and watching for it:
    what matters here is the driver, because a card can transmit perfectly well
    and still be useless for this label if it rewrites the rate.

    With no card joined to a network the roles are decided by capability: the
    injector has to be the rate-capable card, so the sensor is anything else on
    a different phy. Refusing to start without an uplink is what made this tool
    look dead on a machine that was not associated.
    """
    sensor = sense or connected_wireless()
    if sensor is None:
        pool = [i for i in wireless_ifaces() if i not in (SENSOR_NAME, inject)]
        if not pool:
            raise SystemExit("no second wireless card; pass --sense")
        sensor = next((i for i in pool if not rate_capable(i)[0]), pool[0])
    kind = iface_type(sensor)
    if kind not in (None, "managed"):
        raise SystemExit(f"{sensor} is in {kind} mode; it must be managed")

    candidates = [inject] if inject else [
        i for i in wireless_ifaces()
        if i != sensor and i != SENSOR_NAME and phy_of_or_none(i) != phy_of_or_none(sensor)
    ]
    if not candidates:
        raise SystemExit("no second wireless card; this tool needs an AR9271")

    skipped = []
    for iface in candidates:
        if iface == sensor:
            raise SystemExit("injector and sensor must be different cards")
        if phy_of_or_none(iface) == phy_of_or_none(sensor):
            skipped.append((iface, "same phy as the sensor"))
            continue
        if not supports_monitor(iface):
            skipped.append((iface, "no monitor mode"))
            continue
        ok, why = rate_capable(iface)
        if ok:
            print(f"detect    {iface}: {why}, can set a 1 Mbps data rate")
            return iface, sensor
        skipped.append((iface, f"{why} pins the data rate; needs {' or '.join(sorted(RATE_CAPABLE_DRIVERS))}"))

    detail = "; ".join(f"{name}: {why}" for name, why in skipped)
    raise SystemExit(f"no usable injector ({detail})")


def set_monitor(iface, channel):
    run(["nmcli", "device", "set", iface, "managed", "no"], check=False)
    run(["ip", "link", "set", iface, "down"])
    run(["iw", "dev", iface, "set", "type", "monitor"])
    run(["ip", "link", "set", iface, "up"])
    run(["iw", "dev", iface, "set", "channel", str(channel)], check=False)


def add_sensor(base, channel=None):
    """Return (iface, converted) for a monitor interface on `base`.

    A card holding an association keeps it, so the monitor side is a VIF beside
    the uplink; that VIF rides the uplink channel and ignores `iw dev set
    channel`. A card with no association has nothing to preserve, and a monitor
    VIF on it never acquires a channel at all - it took 44 frames and dropped
    every one of them - so the card itself is switched to monitor instead.
    """
    run(["iw", "dev", SENSOR_NAME, "del"], check=False)
    if connected_target(base)[0] is None:
        if channel is None:
            raise SystemExit(f"{base} has no uplink; its monitor interface needs a channel")
        set_monitor(base, channel)
        return base, True
    proc = run(["iw", "dev", base, "interface", "add", SENSOR_NAME, "type", "monitor"], check=False)
    if proc.returncode:
        raise SystemExit(f"cannot add monitor VIF on {base}: {proc.stderr.strip()}")
    run(["ip", "link", "set", SENSOR_NAME, "up"])
    return SENSOR_NAME, False


def drop_sensor(monitor, converted):
    """Undo add_sensor.

    A converted card is a real netdev, not a VIF: deleting it takes the card off
    the system until the driver reloads, so it is handed back to managed mode
    instead.
    """
    if monitor is None:
        return
    if converted:
        restore(monitor)
    else:
        run(["iw", "dev", SENSOR_NAME, "del"], check=False)


def restore(inject):
    """Return the injector to managed mode so the desktop can pick it up again."""
    run(["iw", "dev", SENSOR_NAME, "del"], check=False)
    run(["ip", "link", "set", inject, "down"], check=False)
    run(["iw", "dev", inject, "set", "type", "managed"], check=False)
    run(["ip", "link", "set", inject, "up"], check=False)
    run(["nmcli", "device", "set", inject, "managed", "yes"], check=False)


def random_mac():
    """Locally administered unicast address: no vendor block, no collision with a real AP."""
    return "02:%02x:%02x:%02x:%02x:%02x" % tuple(random.randrange(256) for _ in range(5))


def build_frame(size):
    """Data frame with To-DS set, padded to `size` bytes.

    addr1 is broadcast on purpose. A unicast destination makes the card
    acknowledge and retransmit, and those retries leave with DS=0 and score
    `normal`, which pulls the label rate down to roughly 70%.
    """
    header = Dot11(
        type=2, subtype=0, FCfield=1,
        addr1="ff:ff:ff:ff:ff:ff",
        addr2=random_mac(),
        addr3="ff:ff:ff:ff:ff:ff",
    )
    frame = RadioTap(present="Rate", Rate=2) / header
    if len(bytes(frame)) > size:
        raise SystemExit(
            f"--size {size} is smaller than the {len(bytes(frame))} bytes the address "
            f"header alone needs")
    padding = size - len(bytes(frame))
    if padding:
        frame = frame / Raw(b"\x00" * padding)
    return frame


class NullMonitor:
    """Stand-in for the sensing card. --solo sends frames and reports nothing."""

    failed = None
    heard = 0
    rssi_min = None
    rssi_max = None
    lengths = {}
    rates = {}

    def start(self):
        pass

    def join(self, timeout=None):
        pass

    def stop(self):
        pass

    def avg_rssi(self):
        return None

    def dominant_length(self):
        return None

    def note(self):
        return "solo"

    def length_note(self):
        return "solo"


class RadioMonitor(threading.Thread):
    """Counts our frames off the sensor VIF and tracks the reported signal."""

    def __init__(self, iface):
        super().__init__(daemon=True)
        self.iface = iface
        self.heard = 0
        self.lengths = Counter()
        self.ds = Counter()
        self.rates = Counter()
        self.rssi_min = None
        self.rssi_max = None
        self.rssi_sum = 0.0
        self.rssi_n = 0
        self.failed = None
        self._stop = threading.Event()
        self._proc = None

    def run(self):
        cmd = [
            "tshark", "-i", self.iface, "-l", "-n", "-q",
            "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f",
            "-e", "frame.len", "-e", "wlan.fc.ds", "-e", "radiotap.datarate",
            "-e", "radiotap.dbm_antsignal",
            "-Y", "wlan.fc.type==2 && wlan.fc.subtype==0 && wlan.fc.tods==1",
        ]
        try:
            self._proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, bufsize=1,
            )
        except OSError as exc:
            self.failed = str(exc)
            return
        for line in self._proc.stdout:
            if self._stop.is_set():
                break
            parts = line.strip().split("\t")
            if not parts or not parts[0]:
                continue
            self.heard += 1
            try:
                self.lengths[int(parts[0])] += 1
            except ValueError:
                pass
            if len(parts) > 1 and parts[1]:
                self.ds[parts[1]] += 1
            if len(parts) > 2 and parts[2]:
                self.rates[parts[2]] += 1
            if len(parts) > 3 and parts[3]:
                try:
                    rssi = float(parts[3].split(",")[0])
                except ValueError:
                    continue
                self.rssi_sum += rssi
                self.rssi_n += 1
                self.rssi_min = rssi if self.rssi_min is None else min(self.rssi_min, rssi)
                self.rssi_max = rssi if self.rssi_max is None else max(self.rssi_max, rssi)

    def avg_rssi(self):
        return self.rssi_sum / self.rssi_n if self.rssi_n else None

    def stop(self):
        self._stop.set()
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()

    def dominant_length(self):
        """Length of our own frames, by mode rather than by range.

        Ordinary data traffic from the real network also matches the filter, so
        min/max would report every other station's frame size as ours.
        """
        if not self.lengths:
            return None
        return self.lengths.most_common(1)[0][0]

    def note(self):
        dominant = self.dominant_length()
        if dominant is None:
            return "len --"
        return f"len {dominant}"


def length_verdict(lengths):
    """Warn when our frames sit at a length the classifier does not read as class 3."""
    if not lengths:
        return "no length yet"
    dominant = lengths.most_common(1)[0][0]
    if GOOD_LEN[0] <= dominant <= GOOD_LEN[1]:
        return "in window"
    if dominant < GOOD_LEN[0]:
        return "too short, raise --size"
    return "too long, lower --size"


def rate_verdict(rates):
    """1 Mbps is `1` in radiotap; anything else means the driver overrode it."""
    if not rates:
        return "no rate yet"
    rate = rates.most_common(1)[0][0]
    if rate in ("1", "1.0"):
        return "1 Mbps"
    return f"{rate} Mbps, wrong rate"


def verdict(avg):
    if avg is None:
        return "no signal yet"
    if avg < -85:
        return "weak, move closer"
    return "in band"


EPILOG = """\
Card phat bat buoc la AR9271 (driver ath9k_htc). Card khac se bi tu choi:
RTL8188EUS ghim moi data frame o 26 Mbps bat ke radiotap khai gi, nen ca phien
chay se ra normal.

vi du:
  sudo %(prog)s
  sudo %(prog)s --pps 1000
  sudo %(prog)s --channel 1
  sudo %(prog)s --restore

--size la do dai frame truoc khi phat. Bo phan loai doc frame.len phia thu,
lon hon khoang 47 byte. Cua so an toan: --size 40..52 (phia thu 87..99).
Mac dinh 46 nam giua cua so.

dung bang Ctrl+C. Card inject tu ve managed mode khi thoat.
"""


def positive(text):
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError(f"phai > 0, nhan {value}")
    return value


def channel_arg(text):
    value = int(text)
    if not 1 <= value <= 196:
        raise argparse.ArgumentTypeError(f"phai trong 1..196, nhan {value}")
    return value


def frame_size(text):
    value = int(text)
    if value < 32:
        raise argparse.ArgumentTypeError(
            f"phai >= 32, nhan {value}; duoi muc do khong du cho header 802.11")
    if value > 2304:
        raise argparse.ArgumentTypeError(f"vuot qua MSDU toi da 2304, nhan {value}")
    return value


def main(argv):
    p = argparse.ArgumentParser(
        description="Phat data frame 802.11 o 1 Mbps CCK voi hinh dang frame ma bo phan "
                    "loai AWID2 gan nhan injection. Chay vo han, log ra man hinh, "
                    "khong ghi file.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--inject", metavar="IFACE",
                   help="card AR9271 phat; tu dong tim neu bo trong")
    p.add_argument("--sense", metavar="IFACE",
                   help="card lam sensor; mac dinh la card dang ket noi, card khong ket noi cung duoc (khi do can --ssid hoac --channel)")
    p.add_argument("--channel", type=channel_arg, metavar="N",
                   help="kenh phat 1..196; mac dinh lay tu AP dang ket noi")
    p.add_argument("--size", type=frame_size, default=DEFAULT_SIZE, metavar="BYTE",
                   help=f"do dai frame truoc khi phat, 32..2304 (mac dinh {DEFAULT_SIZE}; "
                        f"cua so an toan {SAFE_INJECT[0]}..{SAFE_INJECT[1]})")
    p.add_argument("--pps", type=positive, default=DEFAULT_PPS, metavar="N",
                   help=f"so frame moi giay (mac dinh {DEFAULT_PPS})")
    p.add_argument("--solo", action="store_true",
                   help="chi phat, khong can card cam bien: bo qua kiem chung; "
                        "kenh lay tu --channel hoac kenh dang dung")
    p.add_argument("--restore", action="store_true",
                   help="tra card ve managed mode roi thoat")
    args = p.parse_args(argv)

    if os.geteuid() != 0:
        raise SystemExit("must run as root")
    require_tools()

    if args.restore:
        sense = connected_wireless()
        sense_phy = phy_of(sense) if sense else None
        for iface in wireless_ifaces():
            if iface == sense or iface == SENSOR_NAME:
                continue
            if sense_phy and phy_of_or_none(iface) == sense_phy:
                continue
            restore(iface)
            print(f"{iface} back in managed mode")
        return 0

    if args.solo:
        # Transmit-only mode. The injector still has to be the rate-capable card,
        # so it is chosen by driver; no sensing interface is created.
        if args.inject:
            inject = args.inject
        else:
            pick = [i for i in wireless_ifaces() if rate_capable(i)[0]]
            if not pick:
                raise SystemExit("no rate-capable card (needs ath9k_htc); pass --inject")
            inject = pick[0]
        sense = None
        live_bssid, live_ssid, live_channel = None, None, None
    else:
        inject, sense = pick_radios(args.inject, args.sense, args.channel)
        live_bssid, live_ssid, live_channel = connected_target(sense)
    channel = args.channel or live_channel or current_channel(inject)
    if channel is None:
        # Nothing to derive the channel from when no card holds an association
        # and --channel was not given. The label is carried by frame length and
        # data rate, not by the channel, so any channel both cards share works.
        channel = FALLBACK_CHANNEL
        print(f"channel   no uplink and no --channel; using {channel} for both cards")

    # The sensor is a monitor VIF on the card that holds the uplink, and that
    # card's channel is fixed by its association. It cannot be parked on another
    # channel, so an injector set anywhere else is invisible to it: 0 of 200
    # frames were heard when the two sat on channel 1 and channel 8.
    if sense is not None and live_channel is not None and channel != live_channel:
        raise SystemExit(
            f"--channel {channel} does not match the uplink on channel {live_channel}. "
            f"The sensor VIF rides the uplink card and cannot leave its channel, so it "
            f"would hear nothing and every run would look like the injector was dead.\n"
            f"Either drop --channel and let the tool use {live_channel}, or move the "
            f"uplink to channel {channel} first.")

    frame = build_frame(args.size)
    wire = len(bytes(frame))

    print(f"injector  {inject}  -> monitor mode")
    if args.solo:
        print("sensor    none  -> --solo, transmit only")
    else:
        print(f"sensor    {sense}   -> " + ("monitor mode" if connected_target(sense)[0] is None else SENSOR_NAME))
    print(f"target    ch{channel}" + (f"  uplink \"{live_ssid}\"" if live_ssid else ""))
    print(f"frame     data 0x0020  {wire} B  to-DS  addr1 broadcast  addr2 random/frame")
    print()

    set_monitor(inject, channel)
    if args.solo:
        sensor, converted = None, False
        monitor = NullMonitor()
    else:
        sensor, converted = add_sensor(sense, channel)
        monitor = RadioMonitor(sensor)
    monitor.start()
    time.sleep(1.5)
    if monitor.failed:
        monitor.stop()
        monitor.join(timeout=5)
        drop_sensor(sensor, converted)
        restore(inject)
        raise SystemExit(f"sensor reader failed: {monitor.failed}")

    if args.solo:
        # No sensing card means nothing measures the received length or rate.
        # The frame is already the shape the classifier reads, so the run goes
        # straight to transmit.
        print(f"frame     {wire} B at 1 Mbps; --solo skips verification")
    else:
        # The window is measured on frame.len at the receiving VIF, which is the
        # injected length plus the sensor's radiotap header minus scapy's. That
        # offset is a property of the sensor card, not a constant, so it gets
        # measured here rather than assumed.
        calibrate = conf.L2socket(iface=inject)
        try:
            for _ in range(30):
                calibrate.send(frame)
        finally:
            calibrate.close()
        time.sleep(1.0)

        # Every path out of calibration restores the cards. Raising past this point
        # would leave the injector in monitor mode with NetworkManager holding a
        # stale view of it, and the next run would fight the leftover interface.
        def refuse(message):
            monitor.stop()
            monitor.join(timeout=5)
            drop_sensor(sensor, converted)
            restore(inject)
            raise SystemExit(message + f"\n{inject} back in managed mode")

        observed = monitor.dominant_length()
        if observed is None:
            inject_ch = current_channel(inject)
            sensor_ch = current_channel(sensor)
            if inject_ch is not None and sensor_ch is not None and inject_ch != sensor_ch:
                refuse(f"{inject} is on channel {inject_ch} and {sensor} is on channel "
                       f"{sensor_ch}; a monitor VIF only hears its own channel")
            refuse(f"{sensor} heard none of the calibration frames; the injector is not reaching the air")
        offset = observed - wire
        rate_seen = monitor.rates.most_common(1)[0][0] if monitor.rates else "?"
        print(f"calibrate injected {wire} B, heard {observed} B at {sensor}  (offset {offset:+d})")
        print(f"rate      {rate_seen} Mbps as received")
        if rate_seen not in ("1", "1.0"):
            refuse(f"the card put the frame on air at {rate_seen} Mbps, not 1 Mbps. "
                   f"`injection` needs 1 Mbps; this driver is overriding radiotap.")
        print(f"window    {GOOD_LEN[0]}..{GOOD_LEN[1]} B at the sensor")
        if not GOOD_LEN[0] <= observed <= GOOD_LEN[1]:
            wanted = GOOD_LEN[0] - offset, GOOD_LEN[1] - offset
            refuse(f"--size {args.size} puts frames at {observed} B, outside the window. "
                   f"Use --size {wanted[0]}..{wanted[1]} on this card pair.")
        print(f"label     injection  ({observed} B at 1 Mbps to-DS is inside the window)")
    if args.solo:
        print(f"label     injection  ({wire} B at 1 Mbps injected, unverified)")
    airtime = wire * 8 / 1e6 * args.pps * 100
    print(f"pps       {args.pps} fps  airtime ~{airtime:0.0f}%")
    print()

    stopped = {"flag": False}
    signal.signal(signal.SIGINT, lambda *_: stopped.update(flag=True))
    signal.signal(signal.SIGTERM, lambda *_: stopped.update(flag=True))

    interval = 1.0 / args.pps
    sock = conf.L2socket(iface=inject)
    sent, started = 0, time.time()
    baseline = monitor.heard
    next_report = started + INTERVAL
    try:
        while not stopped["flag"]:
            try:
                sock.send(build_frame(args.size))
            except OSError as exc:
                print(f"\n{inject} stopped transmitting: {exc}", flush=True)
                break
            sent += 1
            now = time.time()
            delay = started + sent * interval - now
            if delay > 0:
                time.sleep(delay)
            if now >= next_report:
                next_report = now + INTERVAL
                elapsed = now - started
                avg = monitor.avg_rssi()
                rssi = f"{avg:5.1f} dBm ({monitor.rssi_min:0.0f}..{monitor.rssi_max:0.0f})" if avg is not None else "   --"
                if args.solo:
                    print(f"[{elapsed:7.1f}s] sent {sent:7d} ({sent / elapsed:5.0f} fps)"
                          f" | transmit only", flush=True)
                else:
                    reach = 100.0 * (monitor.heard - baseline) / sent if sent else 0.0
                    print(
                        f"[{elapsed:7.1f}s] sent {sent:7d} ({sent / elapsed:5.0f} fps)"
                        f" | heard {monitor.heard - baseline:7d} ({reach:5.1f}%)"
                        f" | {monitor.note():<10} {length_verdict(monitor.lengths)}"
                        f" | {rate_verdict(monitor.rates)}"
                        f" | rssi {rssi}",
                        flush=True,
                    )
    finally:
        stopped["flag"] = True
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        sock.close()
        monitor.stop()
        monitor.join(timeout=5)
        elapsed = time.time() - started
        print()
        print(f"stopped after {elapsed:.1f}s, {sent} frames sent")
        if sent and not args.solo:
            heard = monitor.heard - baseline
            print(f"average {sent / elapsed:.0f} fps, heard {heard} ({100.0 * heard / sent:.1f}%)")
        elif sent:
            print(f"average {sent / elapsed:.0f} fps, transmit only")
        if monitor.lengths:
            top = monitor.lengths.most_common(4)
            print("lengths at the sensor: "
                  + ", ".join(f"{length} B x{count}" for length, count in top))
        if monitor.rates:
            print("rates at the sensor: "
                  + ", ".join(f"{rate} Mbps x{count}" for rate, count in monitor.rates.most_common(4)))
        drop_sensor(sensor, converted)
        restore(inject)
        print(f"{inject} back in managed mode")
        if sense is not None:
            link = run(["iw", "dev", sense, "link"], check=False).stdout
            first = link.splitlines()[0] if link.strip() else "not connected"
            print(f"{sense}: {first}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
