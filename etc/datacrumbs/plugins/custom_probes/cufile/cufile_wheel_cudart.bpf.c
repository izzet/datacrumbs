/* cuFile plugin against a wheel libcufile (/var/lib/gdsight/libcufile-wheel.so, see cufile_wheel.bpf.c)
 * plus the CUDA runtime copy probes on /var/lib/gdsight/libcudart.so. See cufile.bpf.c. */
#define CUFILE_LIB "/var/lib/gdsight/libcufile-wheel.so"
#define GDSIGHT_CUDART_PROBES
#include "cufile.bpf.c"
