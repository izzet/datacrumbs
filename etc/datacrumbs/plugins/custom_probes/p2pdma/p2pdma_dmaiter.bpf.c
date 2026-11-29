/* p2pdma plugin for kernels 6.17+ (block-layer DMA iterator API): probes __pci_p2pdma_update_state
 * instead of pci_p2pdma_map_segment, which those kernels no longer have. See p2pdma.bpf.c. */
#define GDSIGHT_P2PDMA_DMA_ITER
#include "p2pdma.bpf.c"
