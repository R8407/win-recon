// primitive_stub.cpp
// ---------------------------------------------------------------------------
// Drop-in template for a real volume-byte-read primitive (EoP / vendor bug).
//
// Wire this as Vol.read instead of pipe_client or volume_file.
//
// Contract:
//   offset, size  — byte offset from start of NTFS volume, length in bytes
//   buf           — caller-owned buffer of at least `size` bytes
//   ctx           — your session / handle / RPC binding
//   return        — true only if exactly `size` bytes were written to buf
//
// Notes:
//   - Prefer sector-aligned requests if your primitive requires it; the
//     engine can be taught to pad (Phase 1/v1 backend policy).
//   - Do not open the target *file path* here. Only volume/sector I/O.
//   - See docs/ARCHITECTURE.md and docs/PLAN.md (X05/X06).
// ---------------------------------------------------------------------------

#include <stdint.h>

struct PrimitiveCtx {
    // HANDLE, RPC binding, socket, ...
    void* opaque;
};

bool primitive_read(uint64_t offset, uint32_t size, uint8_t* buf, void* ctx) {
    PrimitiveCtx* c = static_cast<PrimitiveCtx*>(ctx);
    (void)c;
    (void)offset;
    (void)size;
    (void)buf;
    // TODO: call your primitive; fill buf[0..size)
    return false;
}
