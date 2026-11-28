/* cuFile plugin against a libcufile shipped in a Python wheel (nvidia-cufile-cu12), which PyTorch,
 * KvikIO and other pip-installed libraries load instead of the CUDA toolkit's copy. Uprobes attach to
 * one file, so the toolkit-path plugins never see their calls. This variant probes a fixed path; point
 * it at the wheel's library before tracing:
 *   sudo mkdir -p /var/lib/gdsight
 *   sudo ln -sf <venv>/lib/python3.X/site-packages/nvidia/cufile/lib/libcufile.so.0 \
 *               /var/lib/gdsight/libcufile-wheel.so
 * The kernel resolves the link when the probes attach, so they fire for the wheel's file itself.
 * Same handlers as cufile.bpf.c. */
#define CUFILE_LIB "/var/lib/gdsight/libcufile-wheel.so"
#include "cufile.bpf.c"
