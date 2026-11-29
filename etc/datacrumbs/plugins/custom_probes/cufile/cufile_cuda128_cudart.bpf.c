/* cuFile plugin against the CUDA 12.8 libcufile plus the CUDA runtime copy probes (cudaMemcpy,
 * cudaMemcpy2D, cudaMemcpyAsync) on /var/lib/gdsight/libcudart.so. See cufile.bpf.c. */
#define CUFILE_LIB "/usr/local/cuda-12.8/targets/x86_64-linux/lib/libcufile.so"
#define GDSIGHT_CUDART_PROBES
#include "cufile.bpf.c"
