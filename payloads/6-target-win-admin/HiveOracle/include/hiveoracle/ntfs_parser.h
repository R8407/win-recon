// hiveoracle/ntfs_parser.h — HiveOracle engine API (Phase 1–3)
// All volume I/O goes through read_fn_t. See docs/ARCHITECTURE.md

#pragma once

#include <stdint.h>
#include <vector>
#include <string>
#include <utility>

// 0=quiet (errors only), 1=normal, 2=verbose
extern int g_ho_log;

typedef bool (*read_fn_t)(uint64_t offset, uint32_t size, uint8_t* buf, void* ctx);

struct Vol {
    read_fn_t read;
    void*     ctx;
    uint32_t  bytes_per_sector;
    uint32_t  sectors_per_cluster;
    uint32_t  bytes_per_cluster;
    uint32_t  bytes_per_mft_record;
    uint32_t  bytes_per_index_record;
    uint64_t  mft_lcn;
    uint64_t  mft_record_count;
    uint64_t  total_clusters; // from BPB when known (0 if unknown)
    std::vector<std::pair<uint64_t, uint64_t>> mft_runs;
};

struct MftNameHit {
    uint64_t     recno;
    std::wstring name;
    uint64_t     parent_ref;
    uint64_t     real_size;
    uint16_t     flags;
    bool         is_directory;
    bool         in_use; // MFT record IN_USE flag
};

struct CarveHit {
    uint64_t byte_offset; // volume-relative
    uint64_t cluster;
    bool     free_cluster;
    char     magic[8];    // e.g. "regf"
};

bool init_volume(Vol& v);

uint64_t resolve_path(Vol& v, const std::wstring& path);

bool extract_file(Vol& v, uint64_t recno, std::vector<uint8_t>& out);

// max_bytes=0 → full file; otherwise stop after writing this many bytes (USN safety).
bool extract_file_to_path(Vol& v, uint64_t recno, const std::wstring& out_path,
                          const std::wstring& stream_name = L"",
                          uint64_t max_bytes = 0);

bool list_directory(Vol& v, uint64_t dir_recno, std::vector<MftNameHit>& kids);

bool rebuild_path(Vol& v, uint64_t recno, std::wstring& path_out);

bool mft_find_name(Vol& v, const std::wstring& name, std::vector<MftNameHit>& hits,
                   bool stop_at_first = true, uint64_t max_records = 0);

// include_deleted: also emit records with IN_USE clear (name may still be present)
bool mft_list(Vol& v, std::vector<MftNameHit>& out, uint64_t max_records = 10000,
              const std::wstring& name_substr = L"", bool include_deleted = false);

// Only non-IN_USE records that still have a $FILE_NAME
bool mft_list_deleted(Vol& v, std::vector<MftNameHit>& out, uint64_t max_records = 10000);

// Load $Bitmap (MFT#6) and report free/allocated cluster counts
bool bitmap_stats(Vol& v, uint64_t& free_clusters, uint64_t& total_bits);

// Scan for registry hive magic "regf" (default: free clusters only)
// max_hits caps results; max_clusters caps how many clusters to examine (0 = auto cap)
bool carve_regf(Vol& v, std::vector<CarveHit>& hits, uint64_t max_hits = 32,
                bool free_only = true, uint64_t max_clusters = 0);

// Convenience: extract \$Extend\$UsnJrnl:$J (default cap 64 MiB — journal can be huge)
bool extract_usn_j(Vol& v, const std::wstring& out_path, uint64_t max_bytes = 64ull << 20);

// \$LogFile and \$Secure (forensic raw extract)
bool extract_logfile(Vol& v, const std::wstring& out_path, uint64_t max_bytes = 64ull << 20);
bool extract_secure(Vol& v, const std::wstring& out_path);
