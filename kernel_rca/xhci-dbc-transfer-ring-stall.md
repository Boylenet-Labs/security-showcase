# Linux Kernel RCA: `xhci_dbc` Transfer-Ring `-EBUSY` Stall at 254 TRBs (`260,096 B`)

## Executive Summary

A Linux xHCI Debug Capability (`xhci_dbc`, `/dev/ttyDBC0`) regression introduced by upstream commit [`7ee645963075651d72f8d85bee428a9b7f1f148c`](https://github.com/torvalds/linux/commit/7ee645963075651d72f8d85bee428a9b7f1f148c) (*"usb: xhci: remove legacy 'num_trbs_free' tracking"*) deterministically stalls `BULK_IN` / `BULK_OUT` transmission after **exactly 254 bulk transfers (`254 × 1024 B = 260,096 B`)**. On transfer `#255`, `xhci_dbc_queue_bulk_tx()` returns `-EBUSY` permanently, `dbc_ep_do_queue()` logs `failed to queue trbs` (`-EFAULT`), and throughput drops to `0 B/s` until USB disconnect or controller reset.

- **Affected upstream window (verified 2026-12-29):** Introduced in `v7.2-rc1`; remained unpatched through the `v7.4` release tag and in `-stable` trees `linux-7.2.y`, `linux-7.3.y`, and `linux-7.4.y` (latest `drivers/usb/host/xhci-dbgcap.c` commit `31620fc1c810`, `2026-06-25`) and `stable-queue.git` (`0` matches as of `2026-12-29T21:13:05Z`), plus distribution kernels carrying the backport (observed by the author on Ubuntu 26.04 `7.0.0-44-generic` and `7.0.0-48-generic`). Fixed in `torvalds/linux` `master` as of `2026-12-28T17:47:21Z` (see Upstream disposition below).
- **Root cause:** `xhci_num_trbs_free(ring)` computes free Transfer Request Blocks (TRBs) from the distance between `ring->enqueue` and `ring->dequeue`, yet `xhci-dbgcap.c` never advances `dep->ring->dequeue` when bulk requests complete.
- **Upstream disposition (verified 2026-12-29):** Reported in [Kernel Bugzilla `#222348`](https://bugzilla.kernel.org/show_bug.cgi?id=222348) (`2026-11-30T01:44:19Z`). Linux xHCI maintainer Mathias Nyman authored commit [`07c25043b233834ee0c407f41875161f4fea1bb6`](https://github.com/torvalds/linux/commit/07c25043b233834ee0c407f41875161f4fea1bb6) (*"xhci: dbc: advance transfer ring dequeue pointer"*, `2026-12-11T17:11:22Z`, [`v2` patch thread](https://patch.msgid.link/20261211171122.1099419-1-mathias.nyman@linux.intel.com)), carrying `Reported-by: Matthew Boyle`, `Closes: https://bugzilla.kernel.org/show_bug.cgi?id=222348`, `Fixes: 7ee645963075 ("usb: xhci: remove legacy 'num_trbs_free' tracking")`, and `Cc: stable mailing list`. USB maintainer Greg Kroah-Hartman committed it to [`gregkh/usb.git`](https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/usb.git/commit/?id=07c25043b233834ee0c407f41875161f4fea1bb6) on `2026-12-11T18:01:34Z`. **Linus Torvalds merged it into `torvalds/linux` `master` on `2026-12-28T17:47:21Z`** via merge commit `8561eff870a7fdd00d8b29d410dcc2ec6ec08221` (*"Merge tag 'usb-7.5-rc1' of git://git.kernel.org/pub/scm/linux/kernel/git/gregkh/usb"*), targeting `v7.5-rc1` (not yet tagged as of `2026-12-29`; latest release tag is `v7.4`). Verified present in `drivers/usb/host/xhci-dbgcap.c` on `torvalds/linux` `master` (line 838). It is **not yet in `v7.4`, `-stable` trees (`linux-7.2.y`, `linux-7.3.y`, `linux-7.4.y`), `stable-queue.git`, or distribution updates**, and Bugzilla `#222348` remains `NEW`.

---

## Hardware & Kernel Context

| Component | Observation / Reference |
|---|---|
| Controller (author lab) | Intel 800-Series (Arrow Lake / Q870) PCH xHCI (`0000:80:14.0`) |
| Link / Speed (author lab) | SuperSpeedPlus `10000M` USB 3.2 Gen 2 host-to-host DbC (`1d6b:0010` / `usb_debug` on host; `/dev/ttyDBC0` on target) |
| Physical Wiring Note | PCH downstream-facing ports (`DFP`) present `Rp` on CC; connecting a USB-A-side adapter presenting `5.1 kΩ Rd` into the peer's `dbc`-enabled port prevents `Rp <-> Rp` link lockout |
| Kernels Inspected | Author hardware tests on Ubuntu 26.04 `7.0.0-44-generic` and `7.0.0-48-generic` (`CONFIG_USB_XHCI_HCD=y`, `CONFIG_USB_XHCI_DBGCAP=y`); upstream source inspected in `torvalds/linux` `v7.4-rc5` / `v7.4-rc6`, and upstream disposition re-verified `2026-12-29` in `torvalds/linux` `master` (fix present at `drivers/usb/host/xhci-dbgcap.c` line 838) plus `v7.4`, `linux-7.2.y`, `linux-7.3.y`, `linux-7.4.y`, and `stable-queue.git` (fix absent) |

> **Scope note:** Hardware measurements and kernel traces below come from the author's bare-metal test environment (summarized in [Bugzilla `#222348`](https://bugzilla.kernel.org/show_bug.cgi?id=222348)); raw `dmesg`/`ftrace` captures are not published in this repository.

---

## Deterministic Reproducer

1. Connect two Linux hosts over a 10 Gbps USB-C DbC cable (`usb_debug` bound on host `/dev/ttyUSB0`, DbC enabled on target via `echo enable > /sys/bus/pci/devices/0000:80:14.0/dbc`, exposing `/dev/ttyDBC0`).
2. Put both TTYs into raw non-blocking mode (`stty -F <dev> raw -echo`; in custom C bridges, open `/dev/ttyDBC0` with `O_RDWR | O_NOCTTY | O_NONBLOCK`, `CLOCAL | CREAD`, and `VMIN=1, VTIME=0` so empty reads return `-EAGAIN` to `poll()` rather than spurious `EOF`).
3. Stream payloads exceeding `260 KiB`:

| Direction / Pattern | Observed Bytes Before Wedge | TRB Count | Rate / Pacing | Outcome |
|---|---|---|---|---|
| Target → Host (unpaced `1024 B` writes) | `260,096 B` | `254` | ~`213 Mbps` | Permanent `-EBUSY` stall on write `#255` |
| Host → Target (unpaced `1024 B` writes) | `260,096 B` | `254` | ~`130 Mbps` | Permanent `-EBUSY` stall on write `#255` |
| Target → Host (`300 × 1024 B`, `2 ms` sleep between writes) | `260,096 B` | `254` | ~`4 Mbps` | Still stalls at exact byte `260,096` |

The paced `4 Mbps` test eliminates bus congestion or completion races as triggers: the failure is strictly bound to **254 queued bulk TRBs**.

---

## `dmesg` and `ftrace` Diagnostic Methodology

1. **Kernel log signature (`dmesg -w`):** Immediately upon transfer `#255`, the target logs:
   ```text
   xhci_hcd 0000:80:14.0: failed to queue trbs
   ```
   originating from `dbc_ep_do_queue()` (`drivers/usb/host/xhci-dbgcap.c`) when `xhci_dbc_queue_bulk_tx()` returns non-zero (`-EBUSY`), which `dbc_ep_do_queue()` converts into `-EFAULT`.

2. **Tracing ring enqueue vs. completion retirement (`ftrace`):** Tracing `xhci_dbc_queue_bulk_tx`, `dbc_ep_do_queue`, `dbc_handle_xfer_event`, and `xhci_dbc_giveback` via `/sys/kernel/debug/tracing` (`function_graph` / `set_ftrace_filter`) confirmed:
   - Calls `1..254` to `xhci_dbc_queue_bulk_tx()` return `0`, and `dbc_handle_xfer_event()` retires each completed `dbc_request` through `xhci_dbc_giveback()`.
   - Hardware drains the ring cleanly (`dep->list_pending` empties between paced `2 ms` writes), yet `xhci_dbc_queue_bulk_tx()` returns `-EBUSY` deterministically on call `#255` and on every subsequent attempt.
   - `inc_evt_deq()` executes for `dbc->ring_evt` (the DbC event ring), whereas no dequeue-pointer update occurs for `dep->ring` (the `BULK_IN` / `BULK_OUT` transfer rings).

---

## Root Cause: Ring Segment & TRB Accounting

Prior to commit `7ee645963075651d72f8d85bee428a9b7f1f148c`, `struct xhci_ring` carried an explicit `ring->num_trbs_free` counter decremented in `xhci_dbc_queue_trb()` and incremented in `dbc_handle_xfer_event()`. Commit `7ee645963075` deleted `num_trbs_free` and updated `xhci_dbc_queue_bulk_tx()` to check free space dynamically via `xhci_num_trbs_free(ring)`:

```c
if (xhci_num_trbs_free(ring) <= num_trbs)
    return -EBUSY;
```

`xhci_num_trbs_free(ring)` (`drivers/usb/host/xhci-ring.c`) derives free slots from the ring geometry between `ring->enqueue` and `ring->dequeue`:

```c
if (enq == ring->dequeue)
    return ring->num_segs * (TRBS_PER_SEGMENT - 1);
...
last_on_seg = &enq_seg->trbs[TRBS_PER_SEGMENT - 1];
free += last_on_seg - enq;
```

Because `drivers/usb/host/xhci-dbgcap.c` never updated `dep->ring->dequeue` when retiring completed bulk transfers:

1. `dep->ring->dequeue` stays permanently pinned at `&deq_seg->trbs[0]`.
2. A DbC endpoint transfer ring is allocated as a single segment (`TRBS_PER_SEGMENT = 256`), where index `255` holds the **Link TRB** wrapping back to `trbs[0]`.
3. Enqueuing transfers `1..254` advances `ring->enqueue` from `trbs[0]` to `trbs[254]`.
4. After transfer `#254`, `xhci_num_trbs_free(ring)` computes `&trbs[255] - &trbs[254] = 1`.
5. On transfer `#255` (`num_trbs = 1`), `xhci_num_trbs_free(ring) <= 1` (`1 <= 1`) is **true** and returns `-EBUSY` permanently, blocking the enqueue path right before the Link TRB wrap-around.

> **Note on prior related work:** Earlier upstream commit [`a5c98e8b1398534ae1feb6e95e2d3ee5215538ed`](https://github.com/torvalds/linux/commit/a5c98e8b1398534ae1feb6e95e2d3ee5215538ed) (*"xhci: dbc: Fix full DbC transfer ring after several reconnects"*) reinitializes endpoint rings via `xhci_dbc_reinit_ep_rings()` on cable disconnect/reconnect, preventing stale cancelled No-op TRBs from accumulating across reconnect cycles, but does not advance `dep->ring->dequeue` during steady-state transfers.

---

## Upstream Fix & Interim Workaround

### 1. Upstream Maintainer Patch (Merged into `torvalds/linux` `master` via `usb-7.5-rc1`)

In commit [`07c25043b233834ee0c407f41875161f4fea1bb6`](https://github.com/torvalds/linux/commit/07c25043b233834ee0c407f41875161f4fea1bb6) (also in [`gregkh/usb.git`](https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/usb.git/commit/?id=07c25043b233834ee0c407f41875161f4fea1bb6), authored `2026-12-11T17:11:22Z`, committed `2026-12-11T18:01:34Z`, merged into `torvalds/linux` `master` by Linus Torvalds on `2026-12-28T17:47:21Z` via merge commit `8561eff870a7fdd00d8b29d410dcc2ec6ec08221`, tag `usb-7.5-rc1`), Linux xHCI maintainer Mathias Nyman exposed `xhci_dma_to_trb()` from `drivers/usb/host/xhci-ring.c` in `drivers/usb/host/xhci.h` and updated `dbc_handle_xfer_event()` in `drivers/usb/host/xhci-dbgcap.c` to set `ring->dequeue` directly from the completed request's DMA TRB pointer:

```c
/* drivers/usb/host/xhci-dbgcap.c (commit 07c25043b233; master line 838 via usb-7.5-rc1) */
if (r->trb_dma == event->trans_event.buffer) {
    ring->dequeue = xhci_dma_to_trb(ring->deq_seg, r->trb_dma, &ring->deq_seg);
    req = r;
    break;
}
```

### 2. Initial Proposal (`Bugzilla #222348`) & Private Interim Livepatch

- **Initial author proposal:** In [Bugzilla `#222348`](https://bugzilla.kernel.org/show_bug.cgi?id=222348) (filed `2026-11-30T01:44:19Z`; patch email sent `2026-12-02T16:10:39Z` with attachments `311649` / `311650` at `2026-12-02T16:11:00Z` and `2026-12-02T16:11:23Z`), the author originally proposed advancing `ring->dequeue = req->trb + 1` on request retirement and wrapping past `TRB_TYPE_LINK` at `TRBS_PER_SEGMENT - 1`. In the upstream commit message, Mathias Nyman credited `Reported-by: Matthew Boyle` while choosing the `xhci_dma_to_trb()` lookup above instead.
- **Private interim livepatch (not shipped here):** To keep local USB-C DbC links usable on Ubuntu kernels awaiting upstream and vendor updates, the author applied a private out-of-tree kernel livepatch (`klp_xhci_dbc`) around `xhci_dbc_queue_bulk_tx()` in their own environment. That livepatch source is private and not included in this showcase.

---

## Attribution, Observations & Remaining Uncertainty

| Category | Verifiable Boundary |
|---|---|
| **Personal observations (Matthew Boyle)** | Bare-metal reproduction on Intel 800-Series PCH xHCI (`0000:80:14.0`) with Ubuntu 26.04 `7.0.0-44-generic` / `7.0.0-48-generic`; paced `2 ms` isolation of the 254-TRB (`260,096 B`) stall; private `dmesg` / `ftrace` diagnostics; filing [Bugzilla `#222348`](https://bugzilla.kernel.org/show_bug.cgi?id=222348) and initial `req->trb + 1` patch attachments. |
| **AI assistance** | AI coding/analysis tools assisted in checking ring-wrapping arithmetic, inspecting kernel paths, and drafting/editing documentation; all hardware experiments, traces, Bugzilla reports, and mailing-list submissions were executed and verified directly by the author. |
| **Community & maintainer contributions** | Michał Pecio reviewed Bugzilla `#222348` (`2026-12-02T08:02:22Z`) and directed mailing-list submission; Mathias Nyman authored [`07c25043b233834ee0c407f41875161f4fea1bb6`](https://github.com/torvalds/linux/commit/07c25043b233834ee0c407f41875161f4fea1bb6) (`2026-12-11T17:11:22Z`, `xhci_dma_to_trb()` approach, crediting `Reported-by: Matthew Boyle`); Greg Kroah-Hartman reviewed `v1`, requested a `usb-testing` rebase, and committed `v2` (`2026-12-11T18:01:34Z`) in [`gregkh/usb.git`](https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/usb.git/commit/?id=07c25043b233834ee0c407f41875161f4fea1bb6); Linus Torvalds merged tag `usb-7.5-rc1` (`8561eff870a7fdd00d8b29d410dcc2ec6ec08221`) into `torvalds/linux` `master` on `2026-12-28T17:47:21Z`. |
| **Remaining uncertainty** | As of `2026-12-29` (`2026-12-29T21:13:05Z`), `07c25043b233` **is merged into `torvalds/linux` `master`** (`23,679` commits behind `master` tip, `0` ahead; `23,310` behind merge commit `8561eff870a7fdd00d8b29d410dcc2ec6ec08221`, `0` ahead) targeting `v7.5-rc1` (not yet tagged; latest release tag is `v7.4`), carrying `Cc: stable mailing list`. It is **not yet in `v7.4`, `-stable` trees (`linux-7.2.y`, `linux-7.3.y`, `linux-7.4.y`, each at `xhci-dbgcap.c` commit `31620fc1c810` from `2026-06-25`), `stable-queue.git` (`0` matches), or Ubuntu vendor kernels**; Bugzilla `#222348` remains `NEW` (last changed `2026-12-02T16:11:23Z`). This public repository does not claim independent hardware re-verification of Mathias Nyman's `v2` (`xhci_dma_to_trb()`) patch beyond inspecting the public commit and `master` tree state. |

---

## References

- Merged upstream commit (`torvalds/linux` `master`, `Reported-by: Matthew Boyle`): [`07c25043b233834ee0c407f41875161f4fea1bb6`](https://github.com/torvalds/linux/commit/07c25043b233834ee0c407f41875161f4fea1bb6) ([`gregkh/usb.git` commit](https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/usb.git/commit/?id=07c25043b233834ee0c407f41875161f4fea1bb6)); merged `2026-12-28T17:47:21Z` via `usb-7.5-rc1` merge commit `8561eff870a7fdd00d8b29d410dcc2ec6ec08221` (*"Merge tag 'usb-7.5-rc1' of git://git.kernel.org/pub/scm/linux/kernel/git/gregkh/usb"*)
- Upstream `v2` patch thread (`linux-usb` / `stable`): [`20261211171122.1099419-1-mathias.nyman@linux.intel.com`](https://patch.msgid.link/20261211171122.1099419-1-mathias.nyman@linux.intel.com)
- Linux Kernel Bugzilla report: [`Bug 222348`](https://bugzilla.kernel.org/show_bug.cgi?id=222348)
- Introducing commit: [`7ee645963075651d72f8d85bee428a9b7f1f148c`](https://github.com/torvalds/linux/commit/7ee645963075651d72f8d85bee428a9b7f1f148c) (*"usb: xhci: remove legacy 'num_trbs_free' tracking"*, [patch link](https://patch.msgid.link/20260603091132.1110849-3-mathias.nyman@linux.intel.com))
- Prior DbC reconnect ring-reinit commit: [`a5c98e8b1398534ae1feb6e95e2d3ee5215538ed`](https://github.com/torvalds/linux/commit/a5c98e8b1398534ae1feb6e95e2d3ee5215538ed) ([lore thread](https://lore.kernel.org/r/20250902105306.877476-3-mathias.nyman@linux.intel.com))
