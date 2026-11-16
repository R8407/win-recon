#pragma once

#include <windows.h>
#include <stdint.h>
#include <vector>
#include <string>
#include "hiveoracle/ntfs_parser.h"

// ---------------------------------------------------------------------------
// OPSEC / read policy (applied in volume_file_read and pipe reads)
// ---------------------------------------------------------------------------
extern uint32_t g_ho_delay_ms;       // sleep between read chunks (0 = off)
extern uint32_t g_ho_max_read_chunk; // 0 = default 1 MiB cap per ReadFile

// Volume / image / partition backend
struct VolumeFileCtx {
    HANDLE   h = INVALID_HANDLE_VALUE;
    uint64_t base_offset = 0; // byte offset of NTFS start (partition or 0)
};

struct PartInfo {
    uint32_t    index = 0;
    uint64_t    start_lba = 0;
    uint64_t    size_lba = 0;
    uint32_t    sector_size = 512;
    std::string type;       // "NTFS", "EFI", GUID, "MBR-0x07", ...
    bool        likely_ntfs = false;
    bool        gpt = false;
};

// Open raw path (\\.\C:, \\.\PhysicalDrive0, or .img/.raw file). base_offset=0.
bool volume_file_open(VolumeFileCtx& ctx, const wchar_t* path);

// Open path and select partition index (0-based). For GPT/MBR disks and images.
// part_index < 0 → treat entire file/device as NTFS volume (base 0).
bool volume_file_open_part(VolumeFileCtx& ctx, const wchar_t* path, int part_index);

void volume_file_close(VolumeFileCtx& ctx);
bool volume_file_read(uint64_t offset, uint32_t size, uint8_t* buf, void* ctx);

// Enumerate partitions on a disk or raw image (does not keep handle open).
bool disk_list_partitions(const wchar_t* path, std::vector<PartInfo>& parts);

// Named-pipe chain (lab arb-read stand-in)
#define HO_PIPE_NAME L"\\\\.\\pipe\\HiveOracle_read"
#define HO_MAGIC_REQ 0x44414552u // 'READ'

bool pipe_server_run(const wchar_t* volume, bool persistent);
bool pipe_client_connect(HANDLE* out_pipe);
void pipe_client_close(HANDLE pipe);
bool pipe_client_read(uint64_t offset, uint32_t size, uint8_t* buf, void* ctx);

struct PipeClientCtx {
    HANDLE pipe;
};
