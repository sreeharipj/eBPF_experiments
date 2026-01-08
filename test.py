from bcc import BPF
import time
import signal
import curses
from collections import defaultdict

# =============================
# BPF PROGRAM
# =============================
bpf_program = r"""
#include <uapi/linux/ptrace.h>

struct event_t {
    u32 pid;
    u32 size;
    char comm[16];
};

BPF_RINGBUF_OUTPUT(events, 256);

int kprobe__vfs_write(struct pt_regs *ctx)
{
    struct event_t *e;
    size_t count = (size_t)PT_REGS_PARM3(ctx);

    e = events.ringbuf_reserve(sizeof(*e));
    if (!e)
        return 0;

    u64 pid_tgid = bpf_get_current_pid_tgid();
    e->pid = (u32)pid_tgid;
    e->size = (count > 0xffffffff) ? 0xffffffff : (u32)count;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    events.ringbuf_submit(e, 0);
    return 0;
}
"""

# =============================
# LOG-SCALE BUCKETS
# =============================
BUCKETS = [
    ("1B",1,2),("2B",2,4),("4B",4,8),("8B",8,16),("16B",16,32),
    ("32B",32,64),("64B",64,128),("128B",128,256),("256B",256,512),
    ("512B",512,1024),("1K",1024,2048),("2K",2048,4096),
    ("4K",4096,8192),("8K",8192,16384),("16K",16384,32768),
    ("32K",32768,65536),("64K",65536,131072),("128K",131072,262144),
    ("256K",262144,524288),("512K",524288,1048576),("1M+",1048576,None)
]

def bucket_name(sz):
    for name, lo, hi in BUCKETS:
        if hi is None:
            if sz >= lo: return name
        else:
            if lo <= sz < hi: return name
    return "?"

# =============================
# STATE
# =============================
running = True
start_time = time.time()

total_events = 0
total_bytes = 0

size_hist = defaultdict(int)

bytes_per_pid = defaultdict(int)
events_per_pid = defaultdict(int)
comm_per_pid = {}

small_writes = 0
page_writes = 0

# =============================
# SIGNAL
# =============================
def stop(sig, frame):
    global running
    running = False

signal.signal(signal.SIGINT, stop)
signal.signal(signal.SIGTERM, stop)

# =============================
# EVENT HANDLER
# =============================
def handle(cpu, data, size):
    global total_events, total_bytes, small_writes, page_writes
    evt = b["events"].event(data)

    pid = int(evt.pid)
    sz  = int(evt.size)
    comm = evt.comm.decode("utf-8","replace").rstrip("\x00")

    total_events += 1
    total_bytes += sz

    if sz <= 16:
        small_writes += 1
    if sz >= 4096:
        page_writes += 1

    size_hist[bucket_name(sz)] += 1
    bytes_per_pid[pid] += sz
    events_per_pid[pid] += 1
    comm_per_pid[pid] = comm

# =============================
# UI HELPERS
# =============================
def draw_bar(stdscr, y, x, width, filled, ch):
    filled = max(0, min(width, filled))
    stdscr.addstr(y, x, ch * filled + " " * (width - filled))

# =============================
# DASHBOARD
# =============================
def dashboard(stdscr):
    curses.curs_set(0)
    stdscr.nodelay(True)

    block = "█"

    while running:
        try:
            b.ring_buffer_poll(timeout=100)
        except Exception:
            pass

        stdscr.erase()
        h, w = stdscr.getmaxyx()
        if h < 35 or w < 130:
            stdscr.addstr(0,0,"Resize terminal (min 130x35)")
            stdscr.refresh()
            time.sleep(0.3)
            continue

        mid = w // 2
        left_w = mid - 4
        right_x = mid + 2

        elapsed = time.time() - start_time
        avg_evt = total_events / elapsed if elapsed else 0
        avg_bps = total_bytes / elapsed if elapsed else 0
        avg_sz  = total_bytes / total_events if total_events else 0

        # ===== Header =====
        stdscr.addstr(0,2,"vfs_write — histogram & writer insight",curses.A_BOLD)

        # ===== Histogram =====
        stdscr.addstr(2,2,"Write size histogram:",curses.A_UNDERLINE)
        max_cnt = max(size_hist.values()) if size_hist else 1
        bar_w = left_w - 22

        for i,(name,_,_) in enumerate(BUCKETS):
            cnt = size_hist.get(name,0)
            bl = int(cnt/max_cnt*bar_w)
            y = 3+i
            stdscr.addstr(y,2,f"{name:6s}")
            draw_bar(stdscr,y,10,bar_w,bl,block)
            stdscr.addstr(y,10+bar_w+1,f"{cnt}")

        # ===== Top Writers =====
        base = 3+len(BUCKETS)+1
        stdscr.addstr(base,2,"Top writers (bytes | events | avg size | %bytes):",curses.A_UNDERLINE)

        top = sorted(bytes_per_pid.items(), key=lambda x:x[1], reverse=True)[:10]
        max_b = top[0][1] if top else 1

        for i,(pid,bts) in enumerate(top):
            evs = events_per_pid[pid]
            avg = bts/evs if evs else 0
            pct = bts/total_bytes*100 if total_bytes else 0
            comm = comm_per_pid.get(pid,"?")
            y = base+1+i
            bl = int(bts/max_b*bar_w)
            label = f"{pid:<6d} {comm:<14s}"
            stdscr.addstr(y,2,label)
            draw_bar(stdscr,y,24,bar_w,bl,block)
            stdscr.addstr(
                y,24+bar_w+1,
                f"{bts:7d}B {evs:6d} {avg:6.1f}B {pct:5.1f}%"
            )

        # ===== Right Panel =====
        stdscr.addstr(2,right_x,"Hotness & ratios:",curses.A_UNDERLINE)
        stdscr.addstr(3,right_x,f"Runtime:          {elapsed:8.1f}s")
        stdscr.addstr(4,right_x,f"Events/sec:       {avg_evt:8.1f}")
        stdscr.addstr(5,right_x,f"Bytes/sec:        {avg_bps:8.1f}")
        stdscr.addstr(6,right_x,f"Avg write size:   {avg_sz:8.1f}B")
        stdscr.addstr(7,right_x,f"Total events:     {total_events}")
        stdscr.addstr(8,right_x,f"Total bytes:      {total_bytes}")
        stdscr.addstr(9,right_x,f"% writes <=16B:   {small_writes/total_events*100 if total_events else 0:6.1f}%")
        stdscr.addstr(10,right_x,f"% writes >=4K:    {page_writes/total_events*100 if total_events else 0:6.1f}%")

        stdscr.addstr(h-1,2,"Ctrl+C to exit | Insight view")
        stdscr.refresh()
        time.sleep(0.05)

# =============================
# MAIN
# =============================
if __name__ == "__main__":
    print("[*] Loading BPF program...")
    b = BPF(text=bpf_program)
    b["events"].open_ring_buffer(handle)

    print("[*] Starting dashboard (Ctrl+C to exit)")
    try:
        curses.wrapper(dashboard)
    except KeyboardInterrupt:
        pass
