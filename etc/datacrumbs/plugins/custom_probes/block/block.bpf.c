#include "block.bpf.h"

#include <datacrumbs/server/bpf/common.h>

#include "../gdstrace_corr.bpf.h"  // cross-layer correlation (maps owned by the cuFile plugin)

#define BLOCK_EVENT_ID_START 300000

/* Point event at NVMe command setup. Entry-only (dur=0): records the device-command size+sector for
 * the traced process's threads (need_tracing filters by TGID). nvme_setup_cmd runs in the submitting
 * process context for GDS reads (verified), so worker-thread GDS commands are captured. */
#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1) && defined(DATACRUMBS_MODE) && \
    (DATACRUMBS_MODE == 1)
static inline __attribute__((always_inline)) int block_point(struct pt_regs* ctx, u64 event_id,
                                                             u64 size, u64 sector, u64 op, u64 ts) {
  struct fn_key_t key = {};
  key.event_id = event_id;
  u64 start_ts;
  if (!need_tracing(&key, &start_ts)) return 0;  // only the traced process's contexts
  struct block_event_t* event;
  DATACRUMBS_RB_RESERVE(output, struct block_event_t, event);
  event->type = 5;  // -> get_data_5
  event->id = key.id;
  event->event_id = event_id;
  event->ts = ts;
  event->dur = 0;
  event->size = size;
  event->sector = sector;
  event->op = op;  // read vs write: RMW under a write workload shows up as REQ_OP_READ commands
  u32 sync = 0;
  event->corr_id = gdstrace_corr_current(&sync);  // the cuFileRead this NVMe cmd belongs to (0 if none)
  event->sync = sync;                             // 1 = same-thread valid owner; 0 = fallback/none
  DATACRUMBS_EVENT_SUBMIT(event, key.id, event_id);
  return 0;
}
#else
static inline __attribute__((always_inline)) int block_point(struct pt_regs* ctx, u64 event_id,
                                                             u64 size, u64 sector, u64 op, u64 ts) {
  return 0;
}
#endif

/* NVMe completions. A completion runs in interrupt context, not in the traced process, so need_tracing cannot
 * filter it. nvme_setup_cmd records each traced command's request pointer with its issue time, size, sector and
 * direction; the completion probe looks the request up, emits one interval event (ts = issue, dur = latency) and
 * drops the entry. Busy time and queue depth follow offline from these intervals. Completions take
 * nvme_complete_rq, or nvme_complete_batch_req on the batched path. */
struct nvme_inflight_t { u64 ts; u64 id; u64 size; u64 sector; u64 op; };
DATACRUMBS_MAP(nvme_inflight, u64, struct nvme_inflight_t);
#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1) && defined(DATACRUMBS_MODE) && \
    (DATACRUMBS_MODE == 1)
static inline __attribute__((always_inline)) void nvme_inflight_put(u64 req, u64 size, u64 sector, u64 op,
                                                                   u64 ts) {
  struct fn_key_t key = {};
  u64 start_ts;
  if (!need_tracing(&key, &start_ts)) return;
  struct nvme_inflight_t v = {};
  v.ts = ts; v.id = key.id; v.size = size; v.sector = sector; v.op = op;
  bpf_map_update_elem(&nvme_inflight, &req, &v, BPF_ANY);
}
static inline __attribute__((always_inline)) int nvme_complete(u64 req) {
  struct nvme_inflight_t* v = bpf_map_lookup_elem(&nvme_inflight, &req);
  if (v == 0) return 0;  // not a traced command
  u64 te = bpf_ktime_get_ns();
  struct block_event_t* event;
  DATACRUMBS_RB_RESERVE(output, struct block_event_t, event);
  event->type = 5;
  event->id = v->id;
  event->event_id = BLOCK_EVENT_ID_START + 1;
  event->ts = v->ts;
  event->dur = te - v->ts;
  event->size = v->size;
  event->sector = v->sector;
  event->op = v->op;
  event->corr_id = 0;
  event->sync = 0;
  u64 id = v->id;
  bpf_map_delete_elem(&nvme_inflight, &req);
  DATACRUMBS_EVENT_SUBMIT(event, id, BLOCK_EVENT_ID_START + 1);
  return 0;
}
#else
static inline __attribute__((always_inline)) void nvme_inflight_put(u64 req, u64 size, u64 sector, u64 op,
                                                                   u64 ts) {}
static inline __attribute__((always_inline)) int nvme_complete(u64 req) { return 0; }
#endif
SEC("kprobe/nvme_complete_rq")
int BPF_KPROBE(nvme_complete_rq_entry, struct request* req) { return nvme_complete((u64)req); }
SEC("kprobe/nvme_complete_batch_req")
int BPF_KPROBE(nvme_complete_batch_req_entry, struct request* req) { return nvme_complete((u64)req); }

/* req->cmd_flags low bits hold the operation (REQ_OP_READ=0, REQ_OP_WRITE=1); REQ_OP_BITS is 8.
 * Defined locally because vmlinux BTF carries the field, not the kernel's REQ_OP_* macros. */
#define GDS_REQ_OP_MASK ((u64)((1 << 8) - 1))

/* nvme_setup_cmd(struct nvme_ns *ns, struct request *req) -- one NVMe command being issued.
 * size = req->__data_len (bytes), sector = req->__sector, op = direction. request is in vmlinux BTF. */
SEC("kprobe/nvme_setup_cmd")
int BPF_KPROBE(nvme_setup_cmd_entry, void* ns, struct request* req) {
  u64 size = BPF_CORE_READ(req, __data_len);
  u64 sector = BPF_CORE_READ(req, __sector);
  u32 cf = 0;
  bpf_core_read(&cf, sizeof(cf), &req->cmd_flags);
  u64 op = (u64)cf & GDS_REQ_OP_MASK;
  u64 ts = bpf_ktime_get_ns();  // one clock read: the issue event and its completion carry the same issue time
  int r = block_point(ctx, BLOCK_EVENT_ID_START + 0, size, sector, op, ts);
  nvme_inflight_put((u64)req, size, sector, op, ts);
  return r;
}
