
# VFS Write Histogram & Insight (Ransomware R&D)

##  Project Overview
This tool is a **pre-development experiment** designed to profile Linux filesystem write patterns using eBPF (BCC).

The goal is to determine the viability of a **high-entropy ransomware detector**. Specifically, it validates the hypothesis that we can filter out the majority of system noise (small writes) to perform expensive entropy calculations only on "suspicious" large write buffers in userspace, avoiding the limitations of performing complex math (Shannon entropy) inside the Linux kernel.

##  The Hypothesis
**"Most system writes are tiny (logs, flags), while Ransomware writes are block-aligned and larger."**

Based on preliminary data (see screenshot):
- **95.5%** of system writes are $\le$ 16 Bytes.
- **0.3%** of system writes are $\ge$ 4KB.

**Implication for the Project:**
We do **not** need to calculate entropy for every write. By implementing a size threshold (e.g., `> 64B`) in the eBPF kernel probe, we can discard ~95% of events. This makes sending the remaining data payloads to userspace for entropy analysis computationally cheap and feasible.

## 🛠 Features
- **Kprobe Hook:** Attaches to `vfs_write` to capture every filesystem write attempt.
- **Log-Scale Histogram:** Visualizes write sizes from 1 Byte up to 1MB+.
- **Top Writers:** Identifies which processes (PIDs/Comms) are generating the most I/O traffic.
- **Metric Tracking:** Real-time calculation of "Small Writes" vs. "Page Writes" to assist in threshold tuning.
- **Zero-Copy Profiling:** Uses `BPF_RINGBUF` for efficient event submission (currently metadata only).


## 🧪 Testing Plan (Next Steps)
1. **Baseline:** Run this tool on a normal, idle system (Completed).
2. **Workload:** Run this tool while performing heavy user tasks (browsing, compiling).
3. **Simulation:** Run a **Dummy Ransomware** script (simulated encryption).
   - **Expectation:** The histogram should shift dramatically to the right (spikes in 4K, 16K, or 64K buckets).
   - **Verification:** If the "Top Writers" section shows the ransomware PID with a high "Avg Write Size," the hypothesis is confirmed.

---

##  Developer Notes: Path to MVP

### 1. The "Entropy Problem"
Calculating Shannon Entropy in eBPF (Kernel C) is difficult because:
- Floating point math is disabled.
- Loops are restricted (though improved in newer kernels).
- It consumes high CPU cycles in a critical path.

### 2. The Solution (Validated by this tool)
Since **20,239 out of 45,040 events were exactly 1 Byte** (see screenshot), checking entropy on them is useless.

**Proposed MVP Architecture:**
1. **Kernel (eBPF):**
   - Hook `vfs_write`.
   - **IF** `size < 64` **THEN** return (ignore).
   - **IF** `size >= 64`: Capture `char *buf`, `pid`, `size`.
   - Push data to RingBuffer.
2. **Userspace (Python/C++):**
   - Poll RingBuffer.
   - Calculate Entropy on the received buffer.
   - **IF** `Entropy > 7.8` (Random/Encrypted) **AND** `WriteFreq is High`:
     - **ALERT:** Ransomware detected.

---

###  Interpretation of Screenshot Data
* **1B - 8B Buckets:** These are huge bars. `gnome-shell`, `sqlite`, and logging daemons constantly write tiny updates. These are safe to ignore.
* **4K+ Buckets:** Almost empty (0.3%).
* **Top Writers:** `gnome-shell` wrote 7MB, but the average size was only 172 Bytes. This indicates it is chatty but not performing bulk data transformation.
* **Goal:** When the ransomware runs, we expect to see a PID with `Total Bytes: High` and `Avg Size: 4096B+`.
