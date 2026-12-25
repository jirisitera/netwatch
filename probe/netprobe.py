"""Connection probe: where is it broken, is there a login page, how fast is it?

Exports Prometheus metrics on :9877. Standard library only, needs no privileges.
Send SIGUSR1 to run a speed test immediately.
"""
import http.client
import os
import random
import select
import signal
import socket
import statistics
import struct
import threading
import time
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 9877
SPEED_HOST = "speed.cloudflare.com"
PING_TARGETS = ("1.1.1.1", "8.8.8.8")  # used alternately, so one bad target isn't an outage
PING_TIMEOUT = 3
# Hop 1 is the Docker bridge, hop 2 the router, hop 3 the first ISP device.
SEGMENTS = {"router": 2, "isp": 3, "internet": 64}
STATES = {"online": 0, "login_page": 1, "no_internet": 2, "no_isp": 3, "no_router": 4}

INTERVAL_MIN = float(os.environ.get("SPEEDTEST_INTERVAL_MINUTES") or 60)
MAX_MB = float(os.environ.get("SPEEDTEST_MAX_MB") or 100)
ONLY_ISP = (os.environ.get("SPEEDTEST_ONLY_ISP") or "").strip().lower()
TEST_SECONDS = 10
STREAMS = 4
RESULT_VISIBLE_SECONDS = 60


def log(*args):
    print(time.strftime("%H:%M:%S"), *args, flush=True)


# --- metrics ---------------------------------------------------------------

HELP = {
    "netprobe_seconds_total": ("counter", "Seconds spent in each connection state"),
    "netprobe_pings_total": ("counter", "Pings evaluated per path segment"),
    "netprobe_pings_lost_total": ("counter", "Pings that did not get through the segment"),
    "netprobe_rtt_seconds_sum": ("counter", "Total round-trip time per segment"),
    "netprobe_rtt_seconds_count": ("counter", "Round-trip times measured per segment"),
    "netprobe_state": ("gauge", "Connection state: " + ", ".join(f"{v}={k}" for k, v in STATES.items())),
    "netprobe_connection_info": ("gauge", "Current provider and Cloudflare location"),
    "netprobe_dns_seconds": ("gauge", "Uncached DNS lookup time"),
    "netprobe_http_seconds": ("gauge", "Time to fetch a tiny page, including DNS and connect"),
    "netprobe_speedtest_download_bps": ("gauge", "Download speed, exposed briefly after a test"),
    "netprobe_speedtest_upload_bps": ("gauge", "Upload speed, exposed briefly after a test"),
    "netprobe_speedtest_latency_seconds": ("gauge", "Median ping while idle, downloading and uploading"),
    "netprobe_speedtest_bytes_total": ("counter", "Data used by speed tests"),
    "netprobe_speedtests_total": ("counter", "Speed tests run, by result"),
}
lock = threading.Lock()
metrics = defaultdict(dict)  # name -> {((label, value), ...): number}


def put(name, value, **labels):
    with lock:
        metrics[name][tuple(sorted(labels.items()))] = value


def inc(name, value=1, **labels):
    key = tuple(sorted(labels.items()))
    with lock:
        metrics[name][key] = metrics[name].get(key, 0) + value


def clear(*names):
    with lock:
        for name in names:
            metrics[name].clear()


def render():
    def escape(value):
        return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")

    out = []
    with lock:
        for name, series in metrics.items():
            if not series:
                continue
            kind, text = HELP[name]
            out += [f"# HELP {name} {text}", f"# TYPE {name} {kind}"]
            for labels, value in series.items():
                body = ",".join(f'{k}="{escape(v)}"' for k, v in labels)
                out.append(f"{name}{{{body}}} {value}")
    return ("\n".join(out) + "\n").encode()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = render()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


# --- ping ------------------------------------------------------------------

class Pinger:
    """Unprivileged ICMP. A low TTL makes the router at that hop answer instead."""

    def __init__(self, ttl):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        self.sock.setblocking(False)
        self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
        self.sock.setsockopt(socket.IPPROTO_IP, 11, 1)  # IP_RECVERR
        self.sent = {}

    def send(self, seq, host):
        packet = struct.pack("!BBHHH", 8, 0, 0, 0, seq & 0xFFFF) + b"netprobe" * 4
        self.sent[seq & 0xFFFF] = time.monotonic()
        for _ in range(2):  # the first call may only report an earlier ICMP error
            try:
                self.sock.sendto(packet, (host, 0))
                return
            except OSError:
                pass

    def receive(self):
        """Return [(seq, rtt)] for all waiting replies."""
        replies = []
        now = time.monotonic()
        for flags in (0, socket.MSG_ERRQUEUE):
            while True:
                try:
                    data, ancillary, _, _ = self.sock.recvmsg(256, 256, flags)
                except BlockingIOError:
                    break
                except OSError:
                    continue  # pending error, now cleared
                if flags:
                    # Byte 5 of sock_extended_err is the ICMP type; 11 = TTL exceeded.
                    if not any(len(d) > 5 and d[5] == 11 for _, _, d in ancillary):
                        continue
                if len(data) >= 8:
                    seq = struct.unpack("!H", data[6:8])[0]
                    if seq in self.sent:
                        replies.append((seq, now - self.sent.pop(seq)))
        return replies

    def close(self):
        self.sock.close()


def wait_readable(pingers, seconds):
    poller = select.poll()
    for pinger in pingers:
        poller.register(pinger.sock, select.POLLIN)
    poller.poll(max(0, seconds) * 1000)


def median_ping(stop, limit=None):
    """Ping every 200 ms until stopped; return the median RTT in seconds."""
    pinger, rtts, seq = Pinger(64), [], 0
    try:
        while not stop.is_set() and (limit is None or seq < limit):
            seq += 1
            pinger.send(seq, PING_TARGETS[0])
            deadline = time.monotonic() + 0.2
            while (left := deadline - time.monotonic()) > 0:
                wait_readable([pinger], left)
                rtts += [rtt for _, rtt in pinger.receive()]
        time.sleep(0.5)
        rtts += [rtt for _, rtt in pinger.receive()]
    finally:
        pinger.close()
    return statistics.median(rtts) if rtts else None


# --- connection monitoring -------------------------------------------------

class Connection:
    isp = "unknown"
    state = "starting"
    last_http = float("-inf")
    login_page = False
    refresh_isp = threading.Event()


conn = Connection()


def set_isp(isp):
    conn.isp = isp
    # Start series at zero so that Prometheus sees the first increase.
    for state in STATES:
        inc("netprobe_seconds_total", 0, state=state, isp=isp)
    for segment in SEGMENTS:
        inc("netprobe_pings_total", 0, segment=segment, isp=isp)
        inc("netprobe_pings_lost_total", 0, segment=segment, isp=isp)


def classify(now, seen):
    if conn.login_page:
        return "login_page"
    if now - seen["internet"] <= PING_TIMEOUT + 1:
        return "online"
    # Some networks block ping: trust web checks that kept working after pings stopped.
    if conn.last_http > seen["internet"] + 10 and now - conn.last_http < 25:
        return "online"
    if now - seen["isp"] <= PING_TIMEOUT + 1:
        return "no_internet"
    if now - seen["router"] <= PING_TIMEOUT + 1:
        return "no_isp"
    return "no_router"


def ping_loop():
    pingers = {name: Pinger(ttl) for name, ttl in SEGMENTS.items()}
    got = defaultdict(set)  # seq -> segments that answered
    start = time.monotonic()
    seen = dict.fromkeys(SEGMENTS, float("-inf"))
    reopened = start
    seq = 0
    while True:
        seq = (seq + 1) & 0xFFFF
        tick = time.monotonic()
        for pinger in pingers.values():
            pinger.send(seq, PING_TARGETS[seq % len(PING_TARGETS)])
        while (left := tick + 1 - time.monotonic()) > 0:
            wait_readable(pingers.values(), left)
            for name, pinger in pingers.items():
                for reply_seq, rtt in pinger.receive():
                    if rtt > PING_TIMEOUT:
                        continue
                    got[reply_seq].add(name)
                    inc("netprobe_rtt_seconds_sum", rtt, segment=name, isp=conn.isp)
                    inc("netprobe_rtt_seconds_count", segment=name, isp=conn.isp)
                    # A reply from further away proves the nearer segments work too,
                    # even if those devices never answer pings themselves.
                    order = list(SEGMENTS)
                    for nearer in order[: order.index(name) + 1]:
                        seen[nearer] = time.monotonic()

        now = time.monotonic()
        if now - start <= PING_TIMEOUT + 1:
            continue  # too early to call a missing reply lost
        old = (seq - PING_TIMEOUT) & 0xFFFF
        answered = got.pop(old, set())
        order = list(SEGMENTS)
        for i, name in enumerate(order):
            inc("netprobe_pings_total", segment=name, isp=conn.isp)
            if not answered & set(order[i:]):
                inc("netprobe_pings_lost_total", segment=name, isp=conn.isp)
        for pinger in pingers.values():
            pinger.sent.pop(old, None)

        previous, conn.state = conn.state, classify(now, seen)
        # The loop can be suspended with the laptop; never credit more than a moment.
        inc("netprobe_seconds_total", min(now - tick, 2), state=conn.state, isp=conn.isp)
        put("netprobe_state", STATES[conn.state])
        if conn.state != previous:
            log("state:", previous, "->", conn.state)
            if conn.state == "online":
                conn.refresh_isp.set()

        # A new network can leave old NAT entries behind; new sockets avoid them.
        if now - seen["internet"] > 10 and now - reopened > 10:
            for pinger in pingers.values():
                pinger.close()
            pingers = {name: Pinger(ttl) for name, ttl in SEGMENTS.items()}
            reopened = now


def web_loop():
    """Detect login pages and time DNS and HTTP."""
    while True:
        started = time.monotonic()
        try:
            client = http.client.HTTPConnection("connectivitycheck.gstatic.com", timeout=8)
            client.request("GET", "/generate_204")
            status = client.getresponse().status
            client.close()
            conn.login_page = status != 204
            if status == 204:
                conn.last_http = time.monotonic()
                put("netprobe_http_seconds", conn.last_http - started)
            else:
                clear("netprobe_http_seconds")
        except (OSError, http.client.HTTPException):
            conn.login_page = False
            clear("netprobe_http_seconds")

        # A random name is never cached. "No such name" is still a proper answer.
        begin = time.monotonic()
        try:
            socket.getaddrinfo(f"{random.getrandbits(48):x}.example.com", None, socket.AF_INET)
            answered = True
        except socket.gaierror as error:
            answered = error.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5))
        if answered:
            put("netprobe_dns_seconds", time.monotonic() - begin)
        else:
            clear("netprobe_dns_seconds")
        time.sleep(max(1, 10 - (time.monotonic() - started)))


def https_get(host, path):
    client = http.client.HTTPSConnection(host, timeout=8)
    try:
        client.request("GET", path, headers={"User-Agent": "netprobe"})
        response = client.getresponse()
        body = response.read(4096).decode("utf-8", "replace")
        if response.status != 200:
            raise OSError(f"{host}{path}: HTTP {response.status}")
        return body
    finally:
        client.close()


def isp_loop():
    """Name the provider. ipinfo.io is only asked when the public address changes."""
    known_ip = None
    while True:
        try:
            trace = dict(
                line.split("=", 1) for line in https_get(SPEED_HOST, "/cdn-cgi/trace").splitlines() if "=" in line
            )
            if trace.get("ip") != known_ip:
                # "AS1234 Some Provider" -> "Some Provider"
                name = https_get("ipinfo.io", "/org").strip()
                first, _, rest = name.partition(" ")
                set_isp(rest if first.startswith("AS") and rest else name or "unknown")
                known_ip = trace.get("ip")
                log("provider:", conn.isp)
            clear("netprobe_connection_info")
            put("netprobe_connection_info", 1, isp=conn.isp, colo=trace.get("colo", ""), country=trace.get("loc", ""))
        except (OSError, http.client.HTTPException) as error:
            log("provider lookup failed:", error)
        conn.refresh_isp.wait(300)
        time.sleep(2)
        conn.refresh_isp.clear()


# --- speed test ------------------------------------------------------------

class Transfer:
    """Move data over several connections for a fixed time or until the data cap."""

    def __init__(self, upload):
        self.upload = upload
        self.moved = [0] * STREAMS
        self.done = threading.Event()
        self.error = None

    def worker(self, index):
        base = 0
        while not self.done.is_set():
            client = http.client.HTTPSConnection(SPEED_HOST, timeout=5)
            try:
                client.connect()
                if self.upload:
                    self.send(client, index, base)
                else:
                    self.fetch(client, index)
            except (OSError, http.client.HTTPException) as error:
                self.error = error
                self.done.wait(0.5)
            finally:
                base = self.moved[index]
                client.close()

    def fetch(self, client, index):
        while not self.done.is_set():
            client.request("GET", "/__down?bytes=25000000", headers={"User-Agent": "netprobe"})
            response = client.getresponse()
            if response.status != 200:
                raise OSError(f"HTTP {response.status}")
            while not self.done.is_set() and (chunk := response.read1(65536)):
                self.moved[index] += len(chunk)

    def send(self, client, index, base):
        size = 25_000_000
        chunk = os.urandom(65536)
        while not self.done.is_set():
            client.putrequest("POST", "/__up")
            client.putheader("User-Agent", "netprobe")
            client.putheader("Content-Length", str(size))
            client.endheaders()
            left = size
            while left and not self.done.is_set():
                client.send(chunk[:left])
                left -= min(left, len(chunk))
                # Count what the server acknowledged (tcpi_bytes_acked), not what
                # is still sitting in local buffers.
                info = client.sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 128)
                self.moved[index] = base + struct.unpack_from("Q", info, 120)[0]
            if not left:
                response = client.getresponse()
                response.read()
                if response.status != 200:
                    raise OSError(f"HTTP {response.status}")

    def run(self):
        """Return (bits per second or None, median ping under load, bytes used)."""
        latency = []
        stop_ping = threading.Event()
        pinger = threading.Thread(target=lambda: latency.append(median_ping(stop_ping)), daemon=True)
        for index in range(STREAMS):
            threading.Thread(target=self.worker, args=(index,), daemon=True).start()
        pinger.start()
        start = time.monotonic()
        samples = [(0.0, 0)]
        while samples[-1][0] < TEST_SECONDS and samples[-1][1] < MAX_MB * 1e6:
            time.sleep(0.1)
            samples.append((time.monotonic() - start, sum(self.moved)))
        self.done.set()
        stop_ping.set()
        pinger.join(5)
        end, total = samples[-1]
        if not total:
            log("transfer failed:", self.error)
            return None, None, 0
        # Skip the first quarter, where the connections are still speeding up.
        ramp, before = next(sample for sample in samples if sample[0] >= end / 4)
        speed = (total - before) * 8 / (end - ramp) if end > ramp else total * 8 / end
        return speed, latency[0] if latency else None, total


SPEED_METRICS = (
    "netprobe_speedtest_download_bps", "netprobe_speedtest_upload_bps", "netprobe_speedtest_latency_seconds",
)


def speed_test():
    isp = conn.isp
    clear(*SPEED_METRICS)
    log("speed test started")
    idle = median_ping(threading.Event(), limit=15)
    down, down_ping, down_bytes = Transfer(upload=False).run()
    time.sleep(1)
    up, up_ping, up_bytes = Transfer(upload=True).run()
    inc("netprobe_speedtest_bytes_total", down_bytes + up_bytes)
    inc("netprobe_speedtests_total", result="ok" if down and up else "failed")
    if down:
        put("netprobe_speedtest_download_bps", down, isp=isp)
    if up:
        put("netprobe_speedtest_upload_bps", up, isp=isp)
    for phase, value in (("idle", idle), ("download", down_ping), ("upload", up_ping)):
        if value is not None:
            put("netprobe_speedtest_latency_seconds", value, phase=phase, isp=isp)
    log(f"speed test: down {(down or 0) / 1e6:.1f} Mbit/s, up {(up or 0) / 1e6:.1f} Mbit/s, "
        f"used {(down_bytes + up_bytes) / 1e6:.0f} MB")
    # Results disappear after a minute, so each test is one point in time
    # and an old result is never shown as if it were current.
    timer = threading.Timer(RESULT_VISIBLE_SECONDS, clear, SPEED_METRICS)
    timer.daemon = True
    timer.start()
    return timer


def main():
    requested = threading.Event()
    signal.signal(signal.SIGUSR1, lambda *_: requested.set())
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    set_isp("unknown")
    for result in ("ok", "failed"):
        inc("netprobe_speedtests_total", 0, result=result)
    inc("netprobe_speedtest_bytes_total", 0)

    def forever(loop):
        try:
            loop()
        except BaseException as error:  # a dead thread must not look like healthy data
            log(loop.__name__, "crashed:", repr(error))
            os._exit(1)

    for loop in (ping_loop, web_loop, isp_loop):
        threading.Thread(target=forever, args=(loop,), daemon=True).start()
    server = ThreadingHTTPServer(("", PORT), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    next_run = time.monotonic() + 60
    timer = None
    while True:
        # Short waits: signal handlers only run between them.
        manual = requested.wait(1)
        due = INTERVAL_MIN > 0 and time.monotonic() >= next_run
        if not manual and not due:
            continue
        requested.clear()
        if due:
            next_run = time.monotonic() + INTERVAL_MIN * 60
        if conn.state != "online":
            log("speed test skipped: not online")
        elif not manual and ONLY_ISP and ONLY_ISP not in conn.isp.lower():
            log("speed test skipped: provider is", conn.isp)
        else:
            if timer:
                timer.cancel()
            timer = speed_test()


if __name__ == "__main__":
    main()
