#include "cufile.bpf.h"

#include <datacrumbs/server/bpf/common.h>

/* cuFile plugin OWNS the GDS-Trace correlation maps; nvidiafs/block extern them. */
#define GDSTRACE_CORR_OWNER
#include "../gdstrace_corr.bpf.h"

/* carry entry args (size/offset/count) to the matching uretprobe, keyed per (tid,event_id) */
DATACRUMBS_MAP(cufile_args_map, struct fn_key_t, struct cufile_args_t);
/* cuFileBatchIOGetStatus fills *nr and the events array on RETURN, so the pointers must be carried
 * from entry to exit. Keyed by pid_tgid: one outstanding reap call per thread. */
struct cufile_reap_t { unsigned long long nr_ptr; unsigned long long ev_ptr; };
DATACRUMBS_MAP(cufile_reap_map, u64, struct cufile_reap_t);

#define CUFILE_EVENT_ID_START 200000
/* Overridable so a wrapper (cufile_cuda128.bpf.c) can target another CUDA libcufile. */
#ifndef CUFILE_LIB
#define CUFILE_LIB "/usr/local/cuda-12.6/targets/x86_64-linux/lib/libcufile.so"
#endif

/* CUfileIOParams_t layout (cufile.h): stride 64 B; file_offset @ +16, size @ +32 (union.batch). */
#define CUFILE_IOPARAMS_STRIDE 64
#define CUFILE_IOPARAMS_OFF_FILEOFFSET 16
#define CUFILE_IOPARAMS_OFF_SIZE 32
#define CUFILE_IOPARAMS_OFF_COOKIE 56  /* cookie @ +56; callers set it per entry (NIXL: &params[i]) */
#define CUFILE_BATCH_MAX 256  /* loop cap for the verifier */

/* CUfileIOEvents_t layout (cufile.h): {void* cookie; CUfileStatus_t status; size_t ret} -> 24 B,
 * cookie first. cuFileBatchIOGetStatus fills this array, so a completion carries back the same
 * cookie the submit set, which is what retires an op from the address candidate set. */
#define CUFILE_IOEVENTS_STRIDE 24
#define CUFILE_IOEVENTS_OFF_COOKIE 0

/* ---- entry: stamp start time; optionally stash signature-derived size/offset/count ---- */
#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1)
static inline __attribute__((always_inline)) int cufile_entry(struct pt_regs* ctx, u64 event_id,
                                                              u64 size, u64 offset, u64 count,
                                                              int has_args, u64 buf) {
  struct fn_key_t key = {};
  key.event_id = event_id;
  u64 start_ts;
  if (!need_tracing(&key, &start_ts)) return 0;  // not tracing this process
  struct fn_value_t fn = {};
  fn.ts = bpf_ktime_get_ns();
  bpf_map_update_elem(&fn_pid_map, &key, &fn, BPF_ANY);
  /* register this op's corr_id (= entry ts) so device ops (nvfs_io/NVMe) attribute to it by id,
   * whether they fire on this thread (synchronous) or on cuFile's worker threads (fastsafetensors). */
  gdstrace_corr_begin(fn.ts);
  if (has_args) {
    struct cufile_args_t a = {};
    a.size = size;
    a.offset = offset;
    a.count = count;
    a.buf = buf;
    bpf_map_update_elem(&cufile_args_map, &key, &a, BPF_ANY);
  }
  return 0;
}
#else
static inline __attribute__((always_inline)) int cufile_entry(struct pt_regs* ctx, u64 event_id,
                                                              u64 size, u64 offset, u64 count,
                                                              int has_args, u64 buf) {
  return 0;
}
#endif

/* ---- exit: emit cufile_event_t (type=4) with duration (+ size/offset/count if captured) ---- */
#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1) && defined(DATACRUMBS_MODE) && \
    (DATACRUMBS_MODE == 1)
static inline __attribute__((always_inline)) int cufile_exit(struct pt_regs* ctx, u64 event_id) {
  u64 te = bpf_ktime_get_ns();
  struct fn_key_t key = {};
  key.event_id = event_id;
  u64 start_ts;
  if (!need_tracing(&key, &start_ts)) return 0;
  struct fn_value_t* fn = bpf_map_lookup_elem(&fn_pid_map, &key);
  if (fn == 0) return 0;  // missed entry
  u64 corr = fn->ts;     // this op's correlation id (= entry ts)
  gdstrace_corr_end();   // op done: stop attributing device ops to it
  DATACRUMBS_SKIP_SMALL_EVENTS(fn, te);
  struct cufile_event_t* event;
  DATACRUMBS_RB_RESERVE(output, struct cufile_event_t, event);
  event->type = 4;  // -> get_data_4 (1=general,2=sys_io,3=usdt already used)
  event->id = key.id;
  event->event_id = event_id;
  DATACRUMBS_COLLECT_TIME(event);
  event->corr_id = corr;
  event->size = 0;
  event->offset = 0;
  event->count = 0;
  event->buf = 0;
  struct cufile_args_t* a = bpf_map_lookup_elem(&cufile_args_map, &key);
  if (a != 0) {
    event->size = a->size;
    event->offset = a->offset;
    event->count = a->count;
    event->buf = a->buf;
    bpf_map_delete_elem(&cufile_args_map, &key);
  }
  DATACRUMBS_EVENT_SUBMIT(event, key.id, event_id);
  return 0;
}
#else
static inline __attribute__((always_inline)) int cufile_exit(struct pt_regs* ctx, u64 event_id) {
  return 0;
}
#endif

/* ===== per-entry batch OP records =====
 * cuFileBatchIOSubmit carries nr independent (offset,size) requests. The one call is one temporal
 * event (batch-granular time basis), but the address basis needs each entry's range, so we emit one
 * 'batchentry' event per iocbp[i] carrying its own offset/size and the shared batch corr_id. */
#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1) && defined(DATACRUMBS_MODE) && \
    (DATACRUMBS_MODE == 1)
struct batch_emit_ctx_t {
  void* iocbp;
  u64 corr;
  u64 id;
};
static long batch_emit_cb(u32 i, void* data) {
  struct batch_emit_ctx_t* c = data;
  u64 event_id = CUFILE_EVENT_ID_START + 6;   /* 'batchentry' */
  u64 sz = 0, off = 0, ck = 0;
  char* p = (char*)c->iocbp + (u64)i * CUFILE_IOPARAMS_STRIDE;
  bpf_probe_read_user(&sz, sizeof(sz), p + CUFILE_IOPARAMS_OFF_SIZE);
  bpf_probe_read_user(&off, sizeof(off), p + CUFILE_IOPARAMS_OFF_FILEOFFSET);
  bpf_probe_read_user(&ck, sizeof(ck), p + CUFILE_IOPARAMS_OFF_COOKIE);
  struct cufile_event_t* event;
  DATACRUMBS_RB_RESERVE(output, struct cufile_event_t, event);
  event->type = 4;
  event->id = c->id;
  event->event_id = event_id;
  event->ts = c->corr; event->dur = 0;
  event->corr_id = c->corr;
  event->size = sz; event->offset = off; event->count = ck;  /* cookie identifies this entry */
  event->buf = 0;
  DATACRUMBS_EVENT_SUBMIT(event, c->id, event_id);
  return 0;
}
static inline __attribute__((always_inline)) int batch_emit(struct pt_regs* ctx, void* iocbp,
                                                            unsigned int nr) {
  u64 event_id = CUFILE_EVENT_ID_START + 6;   /* 'batchentry' */
  struct fn_key_t key = {};
  key.event_id = CUFILE_EVENT_ID_START + 3;   /* the batch op registered its corr_id under this key */
  u64 start_ts;
  if (!need_tracing(&key, &start_ts)) return 0;
  struct fn_value_t* fn = bpf_map_lookup_elem(&fn_pid_map, &key);
  struct batch_emit_ctx_t c = {.iocbp = iocbp, .corr = fn ? fn->ts : 0, .id = key.id};
  unsigned int n = nr;
  if (n > CUFILE_BATCH_MAX) n = CUFILE_BATCH_MAX;
  /* bpf_loop: the verifier checks the body once instead of unrolling CUFILE_BATCH_MAX iterations;
   * kernel 7.0's verifier rejected the unrolled loop with E2BIG (complexity limit). */
  bpf_loop(n, batch_emit_cb, &c, 0);
  return 0;
}
#else
static inline __attribute__((always_inline)) int batch_emit(struct pt_regs* ctx, void* iocbp,
                                                            unsigned int nr) { return 0; }
#endif

/* ===== explicit, signature-aware SEC programs per cuFile function =====
 * cuFileRead/Write(fh, bufPtr_base, size, file_offset, bufPtr_offset): size=arg3, offset=arg4;
 * the data lands at bufPtr_base + bufPtr_offset. */
SEC("uprobe/" CUFILE_LIB ":cuFileRead")
int BPF_UPROBE(cuFileRead_entry, void* fh, void* buf, u64 size, u64 file_offset, u64 buf_off) {
  return cufile_entry(ctx, CUFILE_EVENT_ID_START + 0, size, file_offset, 0, 1, (u64)buf + buf_off);
}
SEC("uretprobe/" CUFILE_LIB ":cuFileRead")
int BPF_URETPROBE(cuFileRead_exit) { return cufile_exit(ctx, CUFILE_EVENT_ID_START + 0); }

SEC("uprobe/" CUFILE_LIB ":cuFileWrite")
int BPF_UPROBE(cuFileWrite_entry, void* fh, void* buf, u64 size, u64 file_offset, u64 buf_off) {
  return cufile_entry(ctx, CUFILE_EVENT_ID_START + 1, size, file_offset, 0, 1, (u64)buf + buf_off);
}
SEC("uretprobe/" CUFILE_LIB ":cuFileWrite")
int BPF_URETPROBE(cuFileWrite_exit) { return cufile_exit(ctx, CUFILE_EVENT_ID_START + 1); }

/* cuFileReadAsync(fh, buf, size_t* size_p, off_t* file_offset_p, ...): size/offset are POINTERS. */
SEC("uprobe/" CUFILE_LIB ":cuFileReadAsync")
int BPF_UPROBE(cuFileReadAsync_entry, void* fh, void* buf, u64* size_p, u64* file_offset_p) {
  u64 size = 0, off = 0;
  if (size_p) bpf_probe_read_user(&size, sizeof(size), size_p);
  if (file_offset_p) bpf_probe_read_user(&off, sizeof(off), file_offset_p);
  return cufile_entry(ctx, CUFILE_EVENT_ID_START + 2, size, off, 0, 1, (u64)buf);
}
SEC("uretprobe/" CUFILE_LIB ":cuFileReadAsync")
int BPF_URETPROBE(cuFileReadAsync_exit) { return cufile_exit(ctx, CUFILE_EVENT_ID_START + 2); }

/* cuFileWriteAsync(fh, buf, size_t* size_p, off_t* file_offset_p, ...): the write-side mirror; the stream
 * API both directions use (LMCache's GDS tier stores KV this way). Index 12 in probes*.json. */
SEC("uprobe/" CUFILE_LIB ":cuFileWriteAsync")
int BPF_UPROBE(cuFileWriteAsync_entry, void* fh, void* buf, u64* size_p, u64* file_offset_p) {
  u64 size = 0, off = 0;
  if (size_p) bpf_probe_read_user(&size, sizeof(size), size_p);
  if (file_offset_p) bpf_probe_read_user(&off, sizeof(off), file_offset_p);
  return cufile_entry(ctx, CUFILE_EVENT_ID_START + 12, size, off, 0, 1, (u64)buf);
}
SEC("uretprobe/" CUFILE_LIB ":cuFileWriteAsync")
int BPF_URETPROBE(cuFileWriteAsync_exit) { return cufile_exit(ctx, CUFILE_EVENT_ID_START + 12); }

struct batch_sum_ctx_t {
  void* iocbp;
  u64 total;
  u64 off0;
};
static long batch_sum_cb(u32 i, void* data) {
  struct batch_sum_ctx_t* s = data;
  u64 sz = 0;
  char* p = (char*)s->iocbp + (u64)i * CUFILE_IOPARAMS_STRIDE;
  bpf_probe_read_user(&sz, sizeof(sz), p + CUFILE_IOPARAMS_OFF_SIZE);
  s->total += sz;
  if (i == 0) bpf_probe_read_user(&s->off0, sizeof(s->off0), p + CUFILE_IOPARAMS_OFF_FILEOFFSET);
  return 0;
}

/* cuFileBatchIOSubmit(batch, nr, CUfileIOParams_t* iocbp, flags): walk the array, sum per-op sizes,
 * record nr as count and the total requested bytes as size. */
SEC("uprobe/" CUFILE_LIB ":cuFileBatchIOSubmit")
int BPF_UPROBE(cuFileBatchIOSubmit_entry, void* batch, unsigned int nr, void* iocbp,
               unsigned int flags) {
  struct batch_sum_ctx_t s = {.iocbp = iocbp};
  unsigned int n = nr;
  if (n > CUFILE_BATCH_MAX) n = CUFILE_BATCH_MAX;
  bpf_loop(n, batch_sum_cb, &s, 0);
  cufile_entry(ctx, CUFILE_EVENT_ID_START + 3, s.total, s.off0, nr, 1, 0); /* batch-level: corr_id + aggregate */
  return batch_emit(ctx, iocbp, nr);                                  /* per-entry OP records for address */
}
SEC("uretprobe/" CUFILE_LIB ":cuFileBatchIOSubmit")
int BPF_URETPROBE(cuFileBatchIOSubmit_exit) { return cufile_exit(ctx, CUFILE_EVENT_ID_START + 3); }

/* ===== per-entry batch COMPLETION records =====
 * An async submit returns before the device I/O runs, so the submit alone cannot say when an entry
 * stopped being in flight. cuFileBatchIOGetStatus reaps completions and hands back each entry's
 * cookie. Emitting one 'batchdone' per cookie lets offline attribution retire a completed operation
 * from the address candidate set, so a later command over the same byte range is not ambiguous. */
#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1) && defined(DATACRUMBS_MODE) && \
    (DATACRUMBS_MODE == 1)
struct batch_done_ctx_t {
  void* ev;
  u64 now;
  u64 id;
};
static long batch_done_cb(u32 i, void* data) {
  struct batch_done_ctx_t* c = data;
  u64 event_id = CUFILE_EVENT_ID_START + 9;   /* 'batchdone' */
  u64 ck = 0;
  char* q = (char*)c->ev + (u64)i * CUFILE_IOEVENTS_STRIDE;
  bpf_probe_read_user(&ck, sizeof(ck), q + CUFILE_IOEVENTS_OFF_COOKIE);
  if (!ck) return 0;
  struct cufile_event_t* event;
  DATACRUMBS_RB_RESERVE(output, struct cufile_event_t, event);
  event->type = 4;
  event->id = c->id;
  event->event_id = event_id;
  event->ts = c->now; event->dur = 0;
  event->corr_id = 0;
  event->size = 0; event->offset = 0; event->count = ck;   /* cookie of the entry that completed */
  event->buf = 0;
  DATACRUMBS_EVENT_SUBMIT(event, c->id, event_id);
  return 0;
}
static inline __attribute__((always_inline)) int batch_done(struct pt_regs* ctx, void* ev,
                                                            unsigned int nr) {
  u64 event_id = CUFILE_EVENT_ID_START + 9;   /* 'batchdone' (index 9 in probes.json) */
  struct fn_key_t key = {};
  key.event_id = CUFILE_EVENT_ID_START + 3;   /* same context the batch submit registered under */
  u64 start_ts;
  if (!need_tracing(&key, &start_ts)) return 0;
  struct batch_done_ctx_t c = {.ev = ev, .now = bpf_ktime_get_ns(), .id = key.id};
  unsigned int n = nr;
  if (n > CUFILE_BATCH_MAX) n = CUFILE_BATCH_MAX;
  bpf_loop(n, batch_done_cb, &c, 0);
  return 0;
}
#else
static inline __attribute__((always_inline)) int batch_done(struct pt_regs* ctx, void* ev,
                                                            unsigned int nr) { return 0; }
#endif

/* cuFileBatchIOGetStatus(batch, min_nr, unsigned* nr, CUfileIOEvents_t* iocbp, timeout):
 * nr and iocbp are OUT parameters, so stash them at entry and read them at return. */
SEC("uprobe/" CUFILE_LIB ":cuFileBatchIOGetStatus")
int BPF_UPROBE(cuFileBatchIOGetStatus_entry, void* batch, unsigned int min_nr, void* nr_p,
               void* iocbp) {
  u64 tid = bpf_get_current_pid_tgid();
  struct cufile_reap_t v = {};
  v.nr_ptr = (u64)nr_p; v.ev_ptr = (u64)iocbp;
  bpf_map_update_elem(&cufile_reap_map, &tid, &v, BPF_ANY);
  return 0;
}
SEC("uretprobe/" CUFILE_LIB ":cuFileBatchIOGetStatus")
int BPF_URETPROBE(cuFileBatchIOGetStatus_exit) {
  u64 tid = bpf_get_current_pid_tgid();
  struct cufile_reap_t* v = bpf_map_lookup_elem(&cufile_reap_map, &tid);
  if (!v) return 0;
  unsigned int nr = 0;
  if (v->nr_ptr) bpf_probe_read_user(&nr, sizeof(nr), (void*)v->nr_ptr);
  void* ev = (void*)v->ev_ptr;
  bpf_map_delete_elem(&cufile_reap_map, &tid);
  if (!ev || !nr) return 0;
  return batch_done(ctx, ev, nr);
}

SEC("uprobe/" CUFILE_LIB ":cuFileHandleRegister")
int BPF_UPROBE(cuFileHandleRegister_entry) {
  return cufile_entry(ctx, CUFILE_EVENT_ID_START + 4, 0, 0, 0, 0, 0);
}
SEC("uretprobe/" CUFILE_LIB ":cuFileHandleRegister")
int BPF_URETPROBE(cuFileHandleRegister_exit) { return cufile_exit(ctx, CUFILE_EVENT_ID_START + 4); }

/* ===== POSIX pread offset capture (for the silent kvikio POSIX-bypass class) =====
 * These reads never enter cuFile, so they must NOT register a corr_id (that is the whole point: the
 * time basis cannot see them). We only capture size+offset so the ADDRESS basis can attribute each
 * bypassed device command to the exact pread that issued it. libc pread64==pread==__pread64 (aliases). */
#define LIBC_PATH "/usr/lib/x86_64-linux-gnu/libc.so.6"
#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1)
static inline __attribute__((always_inline)) int pread_entry(struct pt_regs* ctx, u64 event_id,
                                                             u64 count, u64 offset, u64 buf) {
  struct fn_key_t key = {};
  key.event_id = event_id;
  u64 start_ts;
  if (!need_tracing(&key, &start_ts)) return 0;  // not tracing this process
  struct fn_value_t fn = {};
  fn.ts = bpf_ktime_get_ns();
  bpf_map_update_elem(&fn_pid_map, &key, &fn, BPF_ANY);
  struct cufile_args_t a = {};
  a.size = count; a.offset = offset; a.count = 0; a.buf = buf;  // NB: no corr_id for POSIX
  bpf_map_update_elem(&cufile_args_map, &key, &a, BPF_ANY);
  return 0;
}
#else
static inline __attribute__((always_inline)) int pread_entry(struct pt_regs* ctx, u64 event_id,
                                                             u64 count, u64 offset, u64 buf) { return 0; }
#endif

#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1) && defined(DATACRUMBS_MODE) && \
    (DATACRUMBS_MODE == 1)
static inline __attribute__((always_inline)) int pread_exit(struct pt_regs* ctx, u64 event_id) {
  u64 te = bpf_ktime_get_ns();
  struct fn_key_t key = {};
  key.event_id = event_id;
  u64 start_ts;
  if (!need_tracing(&key, &start_ts)) return 0;
  struct fn_value_t* fn = bpf_map_lookup_elem(&fn_pid_map, &key);
  if (fn == 0) return 0;  // missed entry
  DATACRUMBS_SKIP_SMALL_EVENTS(fn, te);
  struct cufile_event_t* event;
  DATACRUMBS_RB_RESERVE(output, struct cufile_event_t, event);
  event->type = 4;
  event->id = key.id;
  event->event_id = event_id;
  DATACRUMBS_COLLECT_TIME(event);
  event->corr_id = 0;  // POSIX: no cuFile correlation id
  event->size = 0; event->offset = 0; event->count = 0; event->buf = 0;
  struct cufile_args_t* a = bpf_map_lookup_elem(&cufile_args_map, &key);
  if (a != 0) {
    event->size = a->size; event->offset = a->offset; event->buf = a->buf;
    bpf_map_delete_elem(&cufile_args_map, &key);
  }
  DATACRUMBS_EVENT_SUBMIT(event, key.id, event_id);
  return 0;
}
#else
static inline __attribute__((always_inline)) int pread_exit(struct pt_regs* ctx, u64 event_id) { return 0; }
#endif

/* pread(fd, buf, count, offset): count=arg3, offset=arg4. */
SEC("uprobe/" LIBC_PATH ":pread")
int BPF_UPROBE(pread_gds_entry, int fd, void* buf, u64 count, u64 offset) {
  return pread_entry(ctx, CUFILE_EVENT_ID_START + 5, count, offset, (u64)buf);
}
SEC("uretprobe/" LIBC_PATH ":pread")
int BPF_URETPROBE(pread_gds_exit) { return pread_exit(ctx, CUFILE_EVENT_ID_START + 5); }

/* pwrite(fd, buf, count, offset): the write-side mirror. A library that routes sub-threshold WRITES
 * around cuFile (kvikio's POSIX shortcut) is invisible to the time basis for the same reason pread is,
 * and its misaligned writes additionally make the device read whole blocks. Capturing size+offset lets
 * the address basis attribute those read-modify-write commands to the exact pwrite that caused them.
 * The entry/exit helpers are direction-agnostic, so they are reused as-is. libc pwrite64==pwrite. */
SEC("uprobe/" LIBC_PATH ":pwrite")
int BPF_UPROBE(pwrite_gds_entry, int fd, void* buf, u64 count, u64 offset) {
  return pread_entry(ctx, CUFILE_EVENT_ID_START + 7, count, offset, (u64)buf);
}
SEC("uretprobe/" LIBC_PATH ":pwrite")
int BPF_URETPROBE(pwrite_gds_exit) { return pread_exit(ctx, CUFILE_EVENT_ID_START + 7); }

/* ===== Vector and STDIO data calls =====
 * preadv/preadv2/pwritev/pwritev2(fd, iov, iovcnt, offset[, flags]) carry a file offset and an iovec array: the
 * request size is the sum of iov_len (read here, first GDSIGHT_IOV_MAX entries) and the buffer is iov[0].base, so
 * the address basis can attribute device commands to them exactly as for pread. An offset of -1 (preadv2: use
 * the file position) is recorded as is. fread/fwrite(ptr, size, nmemb, FILE*) have no file offset at this layer;
 * they are recorded with size*nmemb and offset 0, and the read()/write() calls they issue are in sys_io. */
#define GDSIGHT_IOV_MAX 64
struct gdsight_iovec_t { u64 base; u64 len; };
static inline __attribute__((always_inline)) u64 gdsight_iov_total(const void* iov, int cnt, u64* first) {
  u64 total = 0;
  *first = 0;
  for (int i = 0; i < GDSIGHT_IOV_MAX; i++) {
    if (i >= cnt) break;
    struct gdsight_iovec_t v = {};
    if (bpf_probe_read_user(&v, sizeof(v), (const char*)iov + i * sizeof(v)) != 0) break;
    if (i == 0) *first = v.base;
    total += v.len;
  }
  return total;
}
SEC("uprobe/" LIBC_PATH ":preadv")
int BPF_UPROBE(preadv_gds_entry, int fd, const void* iov, int iovcnt, u64 offset) {
  u64 b; u64 n = gdsight_iov_total(iov, iovcnt, &b);
  return pread_entry(ctx, CUFILE_EVENT_ID_START + 16, n, offset, b);
}
SEC("uretprobe/" LIBC_PATH ":preadv")
int BPF_URETPROBE(preadv_gds_exit) { return pread_exit(ctx, CUFILE_EVENT_ID_START + 16); }
SEC("uprobe/" LIBC_PATH ":preadv2")
int BPF_UPROBE(preadv2_gds_entry, int fd, const void* iov, int iovcnt, u64 offset) {
  u64 b; u64 n = gdsight_iov_total(iov, iovcnt, &b);
  return pread_entry(ctx, CUFILE_EVENT_ID_START + 17, n, offset, b);
}
SEC("uretprobe/" LIBC_PATH ":preadv2")
int BPF_URETPROBE(preadv2_gds_exit) { return pread_exit(ctx, CUFILE_EVENT_ID_START + 17); }
SEC("uprobe/" LIBC_PATH ":pwritev")
int BPF_UPROBE(pwritev_gds_entry, int fd, const void* iov, int iovcnt, u64 offset) {
  u64 b; u64 n = gdsight_iov_total(iov, iovcnt, &b);
  return pread_entry(ctx, CUFILE_EVENT_ID_START + 18, n, offset, b);
}
SEC("uretprobe/" LIBC_PATH ":pwritev")
int BPF_URETPROBE(pwritev_gds_exit) { return pread_exit(ctx, CUFILE_EVENT_ID_START + 18); }
SEC("uprobe/" LIBC_PATH ":pwritev2")
int BPF_UPROBE(pwritev2_gds_entry, int fd, const void* iov, int iovcnt, u64 offset) {
  u64 b; u64 n = gdsight_iov_total(iov, iovcnt, &b);
  return pread_entry(ctx, CUFILE_EVENT_ID_START + 19, n, offset, b);
}
SEC("uretprobe/" LIBC_PATH ":pwritev2")
int BPF_URETPROBE(pwritev2_gds_exit) { return pread_exit(ctx, CUFILE_EVENT_ID_START + 19); }
SEC("uprobe/" LIBC_PATH ":fread")
int BPF_UPROBE(fread_gds_entry, void* ptr, u64 size, u64 nmemb) {
  return pread_entry(ctx, CUFILE_EVENT_ID_START + 20, size * nmemb, 0, (u64)ptr);
}
SEC("uretprobe/" LIBC_PATH ":fread")
int BPF_URETPROBE(fread_gds_exit) { return pread_exit(ctx, CUFILE_EVENT_ID_START + 20); }
SEC("uprobe/" LIBC_PATH ":fwrite")
int BPF_UPROBE(fwrite_gds_entry, const void* ptr, u64 size, u64 nmemb) {
  return pread_entry(ctx, CUFILE_EVENT_ID_START + 21, size * nmemb, 0, (u64)ptr);
}
SEC("uretprobe/" LIBC_PATH ":fwrite")
int BPF_URETPROBE(fwrite_gds_exit) { return pread_exit(ctx, CUFILE_EVENT_ID_START + 21); }

/* ===== GPU buffer registration =====
 * cuFileBufRegister(devPtr_base, length, flags) / cuFileBufDeregister(devPtr_base). cuFile stages a
 * read into an unregistered buffer through its own internal buffers and copies it after, so the device
 * data lands outside the application's buffer. Recording the registered ranges lets offline
 * attribution tell a staged op from one that read straight into the application's memory. These calls
 * are not I/O, so they register no corr_id (the pread helpers never do). */
SEC("uprobe/" CUFILE_LIB ":cuFileBufRegister")
int BPF_UPROBE(cuFileBufRegister_entry, void* dev_ptr, u64 length) {
  return pread_entry(ctx, CUFILE_EVENT_ID_START + 10, length, 0, (u64)dev_ptr);
}
SEC("uretprobe/" CUFILE_LIB ":cuFileBufRegister")
int BPF_URETPROBE(cuFileBufRegister_exit) { return pread_exit(ctx, CUFILE_EVENT_ID_START + 10); }

SEC("uprobe/" CUFILE_LIB ":cuFileBufDeregister")
int BPF_UPROBE(cuFileBufDeregister_entry, void* dev_ptr) {
  return pread_entry(ctx, CUFILE_EVENT_ID_START + 11, 0, 0, (u64)dev_ptr);
}
SEC("uretprobe/" CUFILE_LIB ":cuFileBufDeregister")
int BPF_URETPROBE(cuFileBufDeregister_exit) { return pread_exit(ctx, CUFILE_EVENT_ID_START + 11); }

/* ===== CUDA runtime copies (opt-in: define GDSIGHT_CUDART_PROBES) =====
 * Libraries that stage GPU I/O through host memory move the data with cudaMemcpy*, outside cuFile, so
 * neither the time basis nor the address basis sees that cost (e.g. the HDF5 GDS VFD scatters a cached
 * chunk into GPU memory with one synchronous cudaMemcpy per chunk row). These probes record each copy:
 *   size = bytes (width * height for 2-D), offset = cudaMemcpyKind (0 H2H, 1 H2D, 2 D2H, 3 D2D, 4 default),
 *   count = rows (2-D only), buf = destination address. No corr_id (not file I/O).
 * They attach to one fixed path; point it at the libcudart the traced process loads:
 *   sudo ln -sf <libcudart.so.12 of the process> /var/lib/gdsight/libcudart.so
 * Event ids: CUFILE_EVENT_ID_START + 13 (cudaMemcpy), + 14 (cudaMemcpy2D), + 15 (cudaMemcpyAsync). */
#ifdef GDSIGHT_CUDART_PROBES
#ifndef CUDART_LIB
#define CUDART_LIB "/var/lib/gdsight/libcudart.so"
#endif
/* cudaMemcpy(dst, src, count, kind) */
SEC("uprobe/" CUDART_LIB ":cudaMemcpy")
int BPF_UPROBE(cudaMemcpy_entry, void* dst, const void* src, u64 count, int kind) {
  return pread_entry(ctx, CUFILE_EVENT_ID_START + 13, count, (u64)kind, (u64)dst);
}
SEC("uretprobe/" CUDART_LIB ":cudaMemcpy")
int BPF_URETPROBE(cudaMemcpy_exit) { return pread_exit(ctx, CUFILE_EVENT_ID_START + 13); }

/* cudaMemcpy2D(dst, dpitch, src, spitch, width, height, kind): height in r9, kind is the 7th argument
 * (on the stack above the return address at uprobe entry). */
#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1)
SEC("uprobe/" CUDART_LIB ":cudaMemcpy2D")
int BPF_UPROBE(cudaMemcpy2D_entry, void* dst, u64 dpitch, const void* src, u64 spitch, u64 width) {
  u64 height = ctx->r9;
  int kind = 0;
  bpf_probe_read_user(&kind, sizeof(kind), (void*)(ctx->sp + 8));
  struct fn_key_t key = {};
  key.event_id = CUFILE_EVENT_ID_START + 14;
  u64 start_ts;
  if (!need_tracing(&key, &start_ts)) return 0;
  struct fn_value_t fn = {};
  fn.ts = bpf_ktime_get_ns();
  bpf_map_update_elem(&fn_pid_map, &key, &fn, BPF_ANY);
  struct cufile_args_t a = {};
  a.size = width * height; a.offset = (u64)kind; a.count = height; a.buf = (u64)dst;
  bpf_map_update_elem(&cufile_args_map, &key, &a, BPF_ANY);
  return 0;
}
#else
SEC("uprobe/" CUDART_LIB ":cudaMemcpy2D")
int BPF_UPROBE(cudaMemcpy2D_entry) { return 0; }
#endif
/* pread_exit copies size/offset/buf but not count; the 2-D exit needs count (rows) too. */
#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1) && defined(DATACRUMBS_MODE) && \
    (DATACRUMBS_MODE == 1)
SEC("uretprobe/" CUDART_LIB ":cudaMemcpy2D")
int BPF_URETPROBE(cudaMemcpy2D_exit) {
  u64 te = bpf_ktime_get_ns();
  u64 event_id = CUFILE_EVENT_ID_START + 14;
  struct fn_key_t key = {};
  key.event_id = event_id;
  u64 start_ts;
  if (!need_tracing(&key, &start_ts)) return 0;
  struct fn_value_t* fn = bpf_map_lookup_elem(&fn_pid_map, &key);
  if (fn == 0) return 0;
  DATACRUMBS_SKIP_SMALL_EVENTS(fn, te);
  struct cufile_event_t* event;
  DATACRUMBS_RB_RESERVE(output, struct cufile_event_t, event);
  event->type = 4;
  event->id = key.id;
  event->event_id = event_id;
  DATACRUMBS_COLLECT_TIME(event);
  event->corr_id = 0;
  event->size = 0; event->offset = 0; event->count = 0; event->buf = 0;
  struct cufile_args_t* a = bpf_map_lookup_elem(&cufile_args_map, &key);
  if (a != 0) {
    event->size = a->size; event->offset = a->offset; event->count = a->count; event->buf = a->buf;
    bpf_map_delete_elem(&cufile_args_map, &key);
  }
  DATACRUMBS_EVENT_SUBMIT(event, key.id, event_id);
  return 0;
}
#else
SEC("uretprobe/" CUDART_LIB ":cudaMemcpy2D")
int BPF_URETPROBE(cudaMemcpy2D_exit) { return 0; }
#endif

/* cudaMemcpy2DAsync(dst, dpitch, src, spitch, width, height, kind, stream): like cudaMemcpy2D (height in r9,
 * kind the 7th argument on the stack), plus the stream. Libraries and applications place staged chunks with it,
 * so a copy tail after the reads is visible. Event id CUFILE_EVENT_ID_START + 22. */
#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1)
SEC("uprobe/" CUDART_LIB ":cudaMemcpy2DAsync")
int BPF_UPROBE(cudaMemcpy2DAsync_entry, void* dst, u64 dpitch, const void* src, u64 spitch, u64 width) {
  u64 height = ctx->r9;
  int kind = 0;
  bpf_probe_read_user(&kind, sizeof(kind), (void*)(ctx->sp + 8));
  struct fn_key_t key = {};
  key.event_id = CUFILE_EVENT_ID_START + 22;
  u64 start_ts;
  if (!need_tracing(&key, &start_ts)) return 0;
  struct fn_value_t fn = {};
  fn.ts = bpf_ktime_get_ns();
  bpf_map_update_elem(&fn_pid_map, &key, &fn, BPF_ANY);
  struct cufile_args_t a = {};
  a.size = width * height; a.offset = (u64)kind; a.count = height; a.buf = (u64)dst;
  bpf_map_update_elem(&cufile_args_map, &key, &a, BPF_ANY);
  return 0;
}
#else
SEC("uprobe/" CUDART_LIB ":cudaMemcpy2DAsync")
int BPF_UPROBE(cudaMemcpy2DAsync_entry) { return 0; }
#endif
#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1) && defined(DATACRUMBS_MODE) && \
    (DATACRUMBS_MODE == 1)
SEC("uretprobe/" CUDART_LIB ":cudaMemcpy2DAsync")
int BPF_URETPROBE(cudaMemcpy2DAsync_exit) {
  u64 te = bpf_ktime_get_ns();
  u64 event_id = CUFILE_EVENT_ID_START + 22;
  struct fn_key_t key = {};
  key.event_id = event_id;
  u64 start_ts;
  if (!need_tracing(&key, &start_ts)) return 0;
  struct fn_value_t* fn = bpf_map_lookup_elem(&fn_pid_map, &key);
  if (fn == 0) return 0;
  DATACRUMBS_SKIP_SMALL_EVENTS(fn, te);
  struct cufile_event_t* event;
  DATACRUMBS_RB_RESERVE(output, struct cufile_event_t, event);
  event->type = 4;
  event->id = key.id;
  event->event_id = event_id;
  DATACRUMBS_COLLECT_TIME(event);
  event->corr_id = 0;
  event->size = 0; event->offset = 0; event->count = 0; event->buf = 0;
  struct cufile_args_t* a = bpf_map_lookup_elem(&cufile_args_map, &key);
  if (a != 0) {
    event->size = a->size; event->offset = a->offset; event->count = a->count; event->buf = a->buf;
    bpf_map_delete_elem(&cufile_args_map, &key);
  }
  DATACRUMBS_EVENT_SUBMIT(event, key.id, event_id);
  return 0;
}
#else
SEC("uretprobe/" CUDART_LIB ":cudaMemcpy2DAsync")
int BPF_URETPROBE(cudaMemcpy2DAsync_exit) { return 0; }
#endif

/* cudaMemcpyAsync(dst, src, count, kind, stream) */
SEC("uprobe/" CUDART_LIB ":cudaMemcpyAsync")
int BPF_UPROBE(cudaMemcpyAsync_entry, void* dst, const void* src, u64 count, int kind) {
  return pread_entry(ctx, CUFILE_EVENT_ID_START + 15, count, (u64)kind, (u64)dst);
}
SEC("uretprobe/" CUDART_LIB ":cudaMemcpyAsync")
int BPF_URETPROBE(cudaMemcpyAsync_exit) { return pread_exit(ctx, CUFILE_EVENT_ID_START + 15); }
/* CUDA driver API copies (same opt-in). Code that calls the driver directly is invisible to the runtime probes:
 * CuPy links the runtime statically (no libcudart is mapped) and KvikIO copies with cuMemcpy*. Each records
 * bytes, the copy kind as a cudaMemcpyKind (1 H2D, 2 D2H, 3 D2D, 4 unified/default) and the destination.
 * A copy made through a dynamically linked runtime shows at both levels; analysis drops the driver event
 * nested in a runtime copy on the same thread. Event ids CUFILE_EVENT_ID_START + 23 .. 32, in this order. */
#ifndef CUDA_DRIVER_LIB
#define CUDA_DRIVER_LIB "/usr/lib/x86_64-linux-gnu/libcuda.so.1"
#endif
#define GDSIGHT_DRIVER_COPY(fn, id, kind) \
  SEC("uprobe/" CUDA_DRIVER_LIB ":" #fn) \
  int BPF_UPROBE(fn##_gds_entry, u64 dst, u64 src, u64 bytes) { \
    return pread_entry(ctx, CUFILE_EVENT_ID_START + (id), bytes, (kind), dst); \
  } \
  SEC("uretprobe/" CUDA_DRIVER_LIB ":" #fn) \
  int BPF_URETPROBE(fn##_gds_exit) { return pread_exit(ctx, CUFILE_EVENT_ID_START + (id)); }
GDSIGHT_DRIVER_COPY(cuMemcpy, 23, 4)
GDSIGHT_DRIVER_COPY(cuMemcpyAsync, 24, 4)
GDSIGHT_DRIVER_COPY(cuMemcpyAsync_ptsz, 25, 4)
GDSIGHT_DRIVER_COPY(cuMemcpyHtoD_v2, 26, 1)
GDSIGHT_DRIVER_COPY(cuMemcpyHtoDAsync_v2, 27, 1)
GDSIGHT_DRIVER_COPY(cuMemcpyHtoDAsync_v2_ptsz, 28, 1)
GDSIGHT_DRIVER_COPY(cuMemcpyDtoH_v2, 29, 2)
GDSIGHT_DRIVER_COPY(cuMemcpyDtoHAsync_v2, 30, 2)
GDSIGHT_DRIVER_COPY(cuMemcpyDtoD_v2, 31, 3)
GDSIGHT_DRIVER_COPY(cuMemcpyDtoDAsync_v2, 32, 3)
/* cuMemcpyBatchAsync(dsts, srcs, sizes, count, ...): one call carries count copies (KvikIO moves its small POSIX
 * reads to the GPU this way). size = sum of sizes[] (first GDSIGHT_IOV_MAX entries), buffer = dsts[0], kind unknown
 * (4). The _v2 form takes the same first four arguments. Event ids CUFILE_EVENT_ID_START + 33, 34. */
static inline __attribute__((always_inline)) u64 gdsight_batch_total(const u64* sizes, u64 count) {
  u64 total = 0;
  for (int i = 0; i < GDSIGHT_IOV_MAX; i++) {
    if ((u64)i >= count) break;
    u64 v = 0;
    if (bpf_probe_read_user(&v, sizeof(v), (const char*)sizes + i * sizeof(v)) != 0) break;
    total += v;
  }
  return total;
}
SEC("uprobe/" CUDA_DRIVER_LIB ":cuMemcpyBatchAsync")
int BPF_UPROBE(cuMemcpyBatchAsync_gds_entry, const u64* dsts, const u64* srcs, const u64* sizes, u64 count) {
  u64 d0 = 0;
  if (dsts) bpf_probe_read_user(&d0, sizeof(d0), dsts);
  return pread_entry(ctx, CUFILE_EVENT_ID_START + 33, gdsight_batch_total(sizes, count), 4, d0);
}
SEC("uretprobe/" CUDA_DRIVER_LIB ":cuMemcpyBatchAsync")
int BPF_URETPROBE(cuMemcpyBatchAsync_gds_exit) { return pread_exit(ctx, CUFILE_EVENT_ID_START + 33); }
SEC("uprobe/" CUDA_DRIVER_LIB ":cuMemcpyBatchAsync_v2")
int BPF_UPROBE(cuMemcpyBatchAsync_v2_gds_entry, const u64* dsts, const u64* srcs, const u64* sizes, u64 count) {
  u64 d0 = 0;
  if (dsts) bpf_probe_read_user(&d0, sizeof(d0), dsts);
  return pread_entry(ctx, CUFILE_EVENT_ID_START + 34, gdsight_batch_total(sizes, count), 4, d0);
}
SEC("uretprobe/" CUDA_DRIVER_LIB ":cuMemcpyBatchAsync_v2")
int BPF_URETPROBE(cuMemcpyBatchAsync_v2_gds_exit) { return pread_exit(ctx, CUFILE_EVENT_ID_START + 34); }
#endif  /* GDSIGHT_CUDART_PROBES */
