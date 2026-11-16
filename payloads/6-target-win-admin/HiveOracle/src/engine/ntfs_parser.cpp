// ntfs_parser.cpp — HiveOracle Phase 1 engine
// ATTR_LIST, bounds checks, run-aware MFT read, stream extract, MFT find/list

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <algorithm>
#include <set>
#include <functional>
#include <cwctype>
#include "hiveoracle/ntfs_parser.h"

int g_ho_log = 1;

#define HO_ERR(...)  fprintf(stderr, __VA_ARGS__)
#define HO_LOG(...)  do { if (g_ho_log >= 1) fprintf(stderr, __VA_ARGS__); } while (0)
#define HO_VLOG(...) do { if (g_ho_log >= 2) fprintf(stderr, __VA_ARGS__); } while (0)

#pragma pack(push, 1)
struct BootSector {
    uint8_t  Jump[3];
    uint8_t  Oem[8];
    uint16_t BytesPerSector;
    uint8_t  SectorsPerCluster;
    uint8_t  Reserved1[7];
    uint8_t  MediaDescriptor;
    uint8_t  Reserved2[2];
    uint16_t SectorsPerTrack;
    uint16_t NumberOfHeads;
    uint8_t  Reserved3[8];
    uint8_t  Reserved4[4];
    uint64_t TotalSectors;
    uint64_t MftLcn;
    uint64_t MftMirrorLcn;
    int8_t   ClustersPerMftRecord;
    uint8_t  Reserved5[3];
    int8_t   ClustersPerIndexRecord;
    uint8_t  Reserved6[3];
    uint64_t SerialNumber;
    uint32_t Checksum;
};

struct MftRecord {
    char     Magic[4];
    uint16_t UsaOffset;
    uint16_t UsaCount;
    uint64_t Lsn;
    uint16_t SequenceNumber;
    uint16_t HardLinkCount;
    uint16_t AttributesOffset;
    uint16_t Flags;
    uint32_t UsedSize;
    uint32_t AllocatedSize;
    uint64_t BaseRecord;
    uint16_t NextAttributeId;
    uint16_t Padding;
    uint32_t RecordNumber;
};

struct AttrHeader {
    uint32_t Type;
    uint32_t Length;
    uint8_t  NonResident;
    uint8_t  NameLength;
    uint16_t NameOffset;
    uint16_t Flags;
    uint16_t AttributeId;
};

struct ResidentAttr {
    AttrHeader hdr;
    uint32_t   ValueLength;
    uint16_t   ValueOffset;
    uint8_t    IndexedFlag;
    uint8_t    Padding;
};

struct NonResidentAttr {
    AttrHeader hdr;
    uint64_t   StartVCN;
    uint64_t   LastVCN;
    uint16_t   DataRunsOffset;
    uint16_t   CompressionUnitSize;
    uint32_t   Padding;
    uint64_t   AllocatedSize;
    uint64_t   RealSize;
    uint64_t   InitializedSize;
};

struct FileNameAttr {
    uint64_t ParentRef;
    uint64_t CreationTime;
    uint64_t ModifiedTime;
    uint64_t MftModifiedTime;
    uint64_t AccessTime;
    uint64_t AllocatedSize;
    uint64_t RealSize;
    uint32_t FileAttributes;
    uint32_t Reparse;
    uint8_t  FileNameLength;
    uint8_t  FileNameNamespace;
    wchar_t  FileName[1];
};

struct IndexRoot {
    uint32_t IndexedAttrType;
    uint32_t CollationRule;
    uint32_t IndexAllocationSize;
    uint8_t  ClustersPerIndexBuffer;
    uint8_t  Padding[3];
};

struct IndexHeader {
    uint32_t EntriesOffset;
    uint32_t EntriesEnd;
    uint32_t AllocatedSize;
    uint8_t  Flags;
    uint8_t  Padding[3];
};

struct IndexEntry {
    uint64_t FileReference;
    uint16_t Length;
    uint16_t AttributeLength;
    uint16_t Flags;
    uint16_t Padding;
};

// $ATTRIBUTE_LIST entry (variable length)
struct AttrListEntry {
    uint32_t type;
    uint16_t length;
    uint8_t  name_length;
    uint8_t  name_offset;
    uint64_t start_vcn;
    uint64_t base_ref;
    uint16_t attr_id;
};
#pragma pack(pop)

static const uint64_t kSparseLcn = (uint64_t)-1;
static const uint64_t kFileRefMask = 0x0000FFFFFFFFFFFFULL;

static bool read_at(Vol& v, uint64_t off, uint32_t size, uint8_t* buf) {
    if (!v.read) return false;
    return v.read(off, size, buf, v.ctx);
}

static bool apply_fixup(uint8_t* rec, uint32_t rec_size, uint32_t sector_size) {
    if (sector_size < 2 || rec_size < sector_size) return false;
    uint16_t usa_off = *(uint16_t*)(rec + 4);
    uint16_t usa_cnt = *(uint16_t*)(rec + 6);
    if (usa_off == 0 || usa_cnt == 0) return false;
    if ((uint32_t)usa_off + (uint32_t)usa_cnt * 2u > rec_size) return false;
    uint16_t* usa = (uint16_t*)(rec + usa_off);
    uint16_t sig = usa[0];
    uint16_t* repl = usa + 1;
    uint32_t sectors = rec_size / sector_size;
    if (sectors + 1u != (uint32_t)usa_cnt) return false;
    for (uint32_t i = 0; i < sectors; ++i) {
        uint16_t* tail = (uint16_t*)(rec + (i + 1) * sector_size - 2);
        if (*tail != sig) {
            HO_VLOG("[-] fixup sig mismatch sector %u\n", i);
            // still apply — some images are dirty; log only at verbose
        }
        *tail = repl[i];
    }
    return true;
}

static std::vector<std::pair<uint64_t, uint64_t>>
parse_runs(const uint8_t* p, uint32_t max) {
    std::vector<std::pair<uint64_t, uint64_t>> out;
    int64_t prev_lcn = 0;
    uint32_t i = 0;
    while (i < max && p[i] != 0) {
        uint8_t hdr = p[i++];
        uint8_t len_sz = hdr & 0x0F;
        uint8_t off_sz = (hdr >> 4) & 0x0F;
        if (len_sz == 0 || len_sz > 8 || off_sz > 8) break;
        if (i + len_sz + off_sz > max) break;
        uint64_t length = 0;
        for (uint32_t k = 0; k < len_sz; ++k)
            length |= (uint64_t)p[i + k] << (8 * k);
        i += len_sz;
        if (length == 0) break;
        // Cap absurd run lengths ( > 1 TiB clusters worth of weirdness )
        if (length > 0x10000000ULL) {
            HO_ERR("[-] run length absurd (%llu), aborting runlist\n",
                   (unsigned long long)length);
            break;
        }
        if (off_sz == 0) {
            out.push_back(std::make_pair(kSparseLcn, length));
            continue;
        }
        int64_t off = 0;
        for (uint32_t k = 0; k < off_sz; ++k)
            off |= (int64_t)p[i + k] << (8 * k);
        if (p[i + off_sz - 1] & 0x80) {
            for (uint32_t k = off_sz; k < 8; ++k)
                off |= (int64_t)0xFF << (8 * k);
        }
        i += off_sz;
        prev_lcn += off;
        out.push_back(std::make_pair((uint64_t)prev_lcn, length));
    }
    return out;
}

static bool map_mft_vcn(Vol& v, uint64_t vcn, uint64_t& lcn_out) {
    uint64_t cur = 0;
    for (size_t i = 0; i < v.mft_runs.size(); ++i) {
        auto& r = v.mft_runs[i];
        if (vcn < cur + r.second) {
            if (r.first == kSparseLcn) return false;
            lcn_out = r.first + (vcn - cur);
            return true;
        }
        cur += r.second;
    }
    return false;
}

// Read exact byte range from $MFT via run list (run-aware).
static bool read_mft_bytes(Vol& v, uint64_t byte_offset, uint32_t size, uint8_t* out) {
    uint32_t left = size;
    uint64_t cur = byte_offset;
    uint8_t* dst = out;
    while (left > 0) {
        uint64_t cluster_index = cur / v.bytes_per_cluster;
        uint64_t intra = cur % v.bytes_per_cluster;
        uint64_t lcn = 0;
        if (!map_mft_vcn(v, cluster_index, lcn)) return false;
        uint32_t can = v.bytes_per_cluster - (uint32_t)intra;
        if (can > left) can = left;
        if (!read_at(v, lcn * v.bytes_per_cluster + intra, can, dst)) return false;
        dst += can;
        cur += can;
        left -= can;
    }
    return true;
}

static bool read_mft_record(Vol& v, uint64_t recno, std::vector<uint8_t>& out) {
    if (v.bytes_per_mft_record == 0 || v.bytes_per_mft_record > 65536) return false;
    out.assign(v.bytes_per_mft_record, 0);
    uint64_t byte_offset = recno * (uint64_t)v.bytes_per_mft_record;
    if (!read_mft_bytes(v, byte_offset, v.bytes_per_mft_record, out.data()))
        return false;
    if (memcmp(out.data(), "FILE", 4) != 0) return false;
    apply_fixup(out.data(), v.bytes_per_mft_record, v.bytes_per_sector);
    return true;
}

// First record of $MFT before mft_runs is known — direct LCN read.
static bool read_mft0_bootstrap(Vol& v, std::vector<uint8_t>& out) {
    out.assign(v.bytes_per_mft_record, 0);
    if (!read_at(v, v.mft_lcn * v.bytes_per_cluster, v.bytes_per_mft_record, out.data()))
        return false;
    if (memcmp(out.data(), "FILE", 4) != 0) return false;
    apply_fixup(out.data(), v.bytes_per_mft_record, v.bytes_per_sector);
    return true;
}

static bool attr_in_bounds(const uint8_t* rec, uint32_t rec_size, const AttrHeader* a) {
    const uint8_t* base = (const uint8_t*)a;
    if (base < rec || base + sizeof(AttrHeader) > rec + rec_size) return false;
    if (a->Length < sizeof(AttrHeader)) return false;
    if (base + a->Length > rec + rec_size) return false;
    return true;
}

// Walk attributes in one MFT record; callback returns true to stop.
static void foreach_attr(uint8_t* rec, uint32_t rec_size,
                         const std::function<bool(AttrHeader*)>& fn) {
    if (rec_size < sizeof(MftRecord)) return;
    MftRecord* mft = (MftRecord*)rec;
    if (mft->AttributesOffset >= rec_size) return;
    uint32_t used = mft->UsedSize;
    if (used == 0 || used > rec_size) used = rec_size;
    uint8_t* p = rec + mft->AttributesOffset;
    uint8_t* end = rec + used;
    while (p + sizeof(AttrHeader) <= end) {
        AttrHeader* a = (AttrHeader*)p;
        if (a->Type == 0xFFFFFFFFu) break;
        if (a->Length < sizeof(AttrHeader) || p + a->Length > end) break;
        if (fn(a)) return;
        p += a->Length;
    }
}

// name_mode: 0 = any, 1 = unnamed only, 2 = prefer name match (e.g. $I30) then any
static bool attr_name_is(AttrHeader* a, const wchar_t* want) {
    if (!want || a->NameLength == 0) return false;
    const wchar_t* n = (const wchar_t*)((uint8_t*)a + a->NameOffset);
    // NameOffset/Length in UTF-16 code units
    if (a->NameOffset + a->NameLength * 2u > a->Length) return false;
    std::wstring got(n, a->NameLength);
    return _wcsicmp(got.c_str(), want) == 0;
}

static AttrHeader* find_attr_in_record(uint8_t* rec, uint32_t rec_size, uint32_t type,
                                       int name_mode, const wchar_t* prefer_name = nullptr) {
    AttrHeader* any = nullptr;
    AttrHeader* preferred = nullptr;
    foreach_attr(rec, rec_size, [&](AttrHeader* a) {
        if (a->Type != type) return false;
        if (name_mode == 1 && a->NameLength != 0) return false;
        if (prefer_name && attr_name_is(a, prefer_name)) {
            preferred = a;
            return true;
        }
        if (!any) any = a;
        if (name_mode == 1) {
            any = a;
            return true;
        }
        return false; // keep scanning for preferred
    });
    if (preferred) return preferred;
    if (name_mode == 1) return any;
    return any; // type match, any name
}

static bool read_clusters(Vol& v, uint64_t lcn, uint64_t n_clusters, uint8_t* buf) {
    if (n_clusters > 0x100000ULL) {
        HO_ERR("[-] cluster read too large\n");
        return false;
    }
    uint64_t off = lcn * v.bytes_per_cluster;
    uint64_t total = n_clusters * v.bytes_per_cluster;
    while (total > 0) {
        uint32_t chunk = (uint32_t)((total > 0x100000ULL) ? 0x100000ULL : total);
        if (!read_at(v, off, chunk, buf)) return false;
        off += chunk;
        buf += chunk;
        total -= chunk;
    }
    return true;
}

// Read full content of an attribute (resident or non-resident) into memory.
// Used for ATTR_LIST and small attrs — not for huge $DATA.
static bool read_attr_content(Vol& v, AttrHeader* a, uint8_t* rec, uint32_t rec_size,
                              std::vector<uint8_t>& out) {
    if (!attr_in_bounds(rec, rec_size, a)) return false;
    if (a->NonResident == 0) {
        if (a->Length < sizeof(ResidentAttr)) return false;
        ResidentAttr* ra = (ResidentAttr*)a;
        if ((uint32_t)ra->ValueOffset + ra->ValueLength > a->Length) return false;
        uint8_t* val = (uint8_t*)a + ra->ValueOffset;
        out.assign(val, val + ra->ValueLength);
        return true;
    }
    if (a->Length < sizeof(NonResidentAttr)) return false;
    NonResidentAttr* nr = (NonResidentAttr*)a;
    if (nr->DataRunsOffset >= a->Length) return false;
    uint32_t runs_max = a->Length - nr->DataRunsOffset;
    auto runs = parse_runs((uint8_t*)a + nr->DataRunsOffset, runs_max);
    uint64_t real = nr->RealSize;
    if (real > 64 * 1024 * 1024ULL) {
        HO_ERR("[-] attr content too large for in-memory read (%llu)\n",
               (unsigned long long)real);
        return false;
    }
    out.assign((size_t)real, 0);
    uint64_t written = 0;
    for (size_t i = 0; i < runs.size() && written < real; ++i) {
        auto& r = runs[i];
        uint64_t cluster_bytes = r.second * (uint64_t)v.bytes_per_cluster;
        uint64_t bytes = cluster_bytes;
        if (written + bytes > real) bytes = real - written;
        if (r.first != kSparseLcn) {
            std::vector<uint8_t> tmp((size_t)cluster_bytes);
            if (!read_clusters(v, r.first, r.second, tmp.data())) return false;
            memcpy(out.data() + written, tmp.data(), (size_t)bytes);
        }
        written += bytes;
    }
    return true;
}

// Load base MFT record + extension records referenced by $ATTRIBUTE_LIST.
static bool load_record_set(Vol& v, uint64_t base_recno,
                            std::vector<std::vector<uint8_t>>& records) {
    records.clear();
    std::vector<uint8_t> base;
    if (!read_mft_record(v, base_recno, base)) {
        HO_ERR("[-] read MFT recno %llu failed\n", (unsigned long long)base_recno);
        return false;
    }
    records.push_back(base);

    AttrHeader* al = find_attr_in_record(base.data(), (uint32_t)base.size(), 0x20, 1);
    if (!al) return true;

    std::vector<uint8_t> list_bytes;
    if (!read_attr_content(v, al, base.data(), (uint32_t)base.size(), list_bytes)) {
        HO_ERR("[-] failed to read $ATTRIBUTE_LIST on recno %llu\n",
               (unsigned long long)base_recno);
        return false;
    }

    std::set<uint64_t> recnos;
    recnos.insert(base_recno);
    size_t off = 0;
    while (off + 26 <= list_bytes.size()) { // min entry size without name
        AttrListEntry* e = (AttrListEntry*)(list_bytes.data() + off);
        if (e->length < 26 || off + e->length > list_bytes.size()) break;
        uint64_t ref = e->base_ref & kFileRefMask;
        if (ref) recnos.insert(ref);
        off += e->length;
        if (e->length == 0) break;
    }

    HO_VLOG("[*] ATTR_LIST: %zu records for base %llu\n",
            recnos.size(), (unsigned long long)base_recno);

    for (uint64_t r : recnos) {
        if (r == base_recno) continue;
        std::vector<uint8_t> ext;
        if (!read_mft_record(v, r, ext)) {
            HO_ERR("[-] extension MFT recno %llu failed\n", (unsigned long long)r);
            continue;
        }
        records.push_back(std::move(ext));
    }
    return true;
}

static AttrHeader* find_attr_multi(std::vector<std::vector<uint8_t>>& records,
                                   uint32_t type, int name_mode,
                                   const wchar_t* prefer_name = nullptr) {
    for (auto& rec : records) {
        AttrHeader* a = find_attr_in_record(rec.data(), (uint32_t)rec.size(), type,
                                            name_mode, prefer_name);
        if (a) return a;
    }
    return nullptr;
}

struct DataInfo {
    bool resident = false;
    uint16_t flags = 0;
    uint64_t real_size = 0;
    uint64_t init_size = 0;
    std::vector<uint8_t> resident_bytes;
    std::vector<std::pair<uint64_t, uint64_t>> runs;
};

static bool stream_name_matches(AttrHeader* a, const std::wstring& stream_name) {
    if (stream_name.empty()) return a->NameLength == 0;
    return attr_name_is(a, stream_name.c_str());
}

// stream_name empty = default unnamed $DATA; else ADS / named stream (e.g. Zone.Identifier)
static bool get_stream_data(Vol& v, uint64_t recno, const std::wstring& stream_name,
                            DataInfo& di) {
    std::vector<std::vector<uint8_t>> records;
    if (!load_record_set(v, recno, records)) return false;

    // Resident matching $DATA
    for (auto& rec : records) {
        foreach_attr(rec.data(), (uint32_t)rec.size(), [&](AttrHeader* a) {
            if (a->Type != 0x80 || !stream_name_matches(a, stream_name)) return false;
            if (a->NonResident != 0) return false;
            if (!attr_in_bounds(rec.data(), (uint32_t)rec.size(), a)) return false;
            if (a->Length < sizeof(ResidentAttr)) return false;
            ResidentAttr* ra = (ResidentAttr*)a;
            if ((uint32_t)ra->ValueOffset + ra->ValueLength > a->Length) return false;
            di.resident = true;
            di.flags = a->Flags;
            di.real_size = ra->ValueLength;
            uint8_t* val = (uint8_t*)a + ra->ValueOffset;
            di.resident_bytes.assign(val, val + ra->ValueLength);
            return true; // stop
        });
        if (di.resident) return true;
    }

    struct Frag {
        uint64_t start_vcn;
        uint64_t real_size;
        uint64_t init_size;
        uint16_t flags;
        std::vector<std::pair<uint64_t, uint64_t>> runs;
    };
    std::vector<Frag> frags;

    for (auto& rec : records) {
        foreach_attr(rec.data(), (uint32_t)rec.size(), [&](AttrHeader* a) {
            if (a->Type != 0x80 || !stream_name_matches(a, stream_name)) return false;
            if (a->NonResident == 0) return false;
            if (!attr_in_bounds(rec.data(), (uint32_t)rec.size(), a)) return false;
            if (a->Length < sizeof(NonResidentAttr)) return false;
            NonResidentAttr* nr = (NonResidentAttr*)a;
            if (nr->DataRunsOffset >= a->Length) return false;
            Frag f;
            f.start_vcn = nr->StartVCN;
            f.real_size = nr->RealSize;
            f.init_size = nr->InitializedSize;
            f.flags = a->Flags;
            f.runs = parse_runs((uint8_t*)a + nr->DataRunsOffset,
                                a->Length - nr->DataRunsOffset);
            frags.push_back(std::move(f));
            return false;
        });
    }

    if (frags.empty()) {
        if (stream_name.empty())
            HO_ERR("[-] No unnamed $DATA on recno %llu\n", (unsigned long long)recno);
        else
            fwprintf(stderr, L"[-] No $DATA stream \"%ls\" on recno %llu\n",
                     stream_name.c_str(), (unsigned long long)recno);
        return false;
    }

    std::sort(frags.begin(), frags.end(),
              [](const Frag& a, const Frag& b) { return a.start_vcn < b.start_vcn; });

    di.resident = false;
    di.flags = frags[0].flags;
    di.real_size = frags[0].real_size;
    di.init_size = frags[0].init_size;
    for (auto& f : frags) {
        if (f.start_vcn == 0) {
            di.real_size = f.real_size;
            di.init_size = f.init_size;
            di.flags = f.flags;
        }
        for (auto& r : f.runs) di.runs.push_back(r);
    }
    return true;
}

static uint64_t scan_index_entries(uint8_t* entries, uint32_t entries_len,
                                   const std::wstring& name,
                                   std::vector<uint64_t>& subnodes) {
    uint8_t* p = entries;
    uint8_t* end = entries + entries_len;
    while (p + sizeof(IndexEntry) <= end) {
        IndexEntry* e = (IndexEntry*)p;
        if (e->Length < sizeof(IndexEntry) || p + e->Length > end) break;
        if (e->Flags & 0x01) {
            if (e->Length >= sizeof(IndexEntry) + 8)
                subnodes.push_back(*(uint64_t*)(p + e->Length - 8));
        }
        if (e->Flags & 0x02) break;
        if (e->AttributeLength > 0) {
            if (sizeof(IndexEntry) + 0x42 > e->AttributeLength + sizeof(IndexEntry) &&
                e->AttributeLength < 0x42) {
                // too small for FILENAME min — skip carefully
            }
            if ((uint32_t)sizeof(IndexEntry) + e->AttributeLength <= e->Length) {
                FileNameAttr* fn = (FileNameAttr*)(p + sizeof(IndexEntry));
                size_t max_chars =
                    (e->AttributeLength > 0x42)
                        ? (e->AttributeLength - 0x42) / sizeof(wchar_t)
                        : 0;
                // FILENAME layout: 0x42 bytes before name (0x40 + len + ns) wait:
                // ParentRef.. through FileNameNamespace is 0x42 bytes (66)
                // Actually: up to FileNameNamespace is offset 0x41, name at 0x42
                const size_t kFnHeader = offsetof(FileNameAttr, FileName);
                if (e->AttributeLength >= kFnHeader + sizeof(wchar_t) &&
                    fn->FileNameNamespace != 2) {
                    uint8_t nlen = fn->FileNameLength;
                    if (nlen > 0 &&
                        kFnHeader + nlen * sizeof(wchar_t) <= e->AttributeLength) {
                        std::wstring n(fn->FileName, nlen);
                        if (_wcsicmp(n.c_str(), name.c_str()) == 0)
                            return e->FileReference & kFileRefMask;
                    }
                }
                (void)max_chars;
            }
        }
        p += e->Length;
    }
    return 0;
}

static uint64_t lookup_child(Vol& v, uint64_t dir_recno, const std::wstring& name) {
    std::vector<std::vector<uint8_t>> records;
    if (!load_record_set(v, dir_recno, records)) return 0;

    // Directory indexes use named $I30 INDEX_ROOT / INDEX_ALLOCATION
    AttrHeader* ir = find_attr_multi(records, 0x90, 0, L"$I30");
    if (!ir || ir->NonResident != 0) return 0;

    // INDEX_ROOT is resident — find which record owns the pointer
    uint8_t* ir_rec = nullptr;
    uint32_t ir_rec_size = 0;
    for (auto& rec : records) {
        AttrHeader* a =
            find_attr_in_record(rec.data(), (uint32_t)rec.size(), 0x90, 0, L"$I30");
        if (a == ir) {
            ir_rec = rec.data();
            ir_rec_size = (uint32_t)rec.size();
            break;
        }
    }
    if (!ir_rec) return 0;
    if (!attr_in_bounds(ir_rec, ir_rec_size, ir)) return 0;
    ResidentAttr* ir_res = (ResidentAttr*)ir;
    if ((uint32_t)ir_res->ValueOffset + ir_res->ValueLength > ir->Length) return 0;
    uint8_t* ir_val = (uint8_t*)ir + ir_res->ValueOffset;
    if (ir_res->ValueLength < sizeof(IndexRoot) + sizeof(IndexHeader)) return 0;

    IndexRoot* root = (IndexRoot*)ir_val;
    IndexHeader* hdr = (IndexHeader*)(root + 1);
    if (hdr->EntriesOffset > ir_res->ValueLength ||
        hdr->EntriesEnd > ir_res->ValueLength ||
        hdr->EntriesEnd < hdr->EntriesOffset)
        return 0;
    uint8_t* entries = (uint8_t*)hdr + hdr->EntriesOffset;
    uint32_t entries_len = hdr->EntriesEnd - hdr->EntriesOffset;

    std::vector<uint64_t> queue;
    uint64_t hit = scan_index_entries(entries, entries_len, name, queue);
    if (hit) return hit;
    if (queue.empty()) return 0;

    AttrHeader* ia = find_attr_multi(records, 0xA0, 0, L"$I30");
    if (!ia || ia->NonResident == 0) return 0;

    uint8_t* ia_rec = nullptr;
    uint32_t ia_rec_size = 0;
    for (auto& rec : records) {
        AttrHeader* a =
            find_attr_in_record(rec.data(), (uint32_t)rec.size(), 0xA0, 0, L"$I30");
        if (a) {
            ia = a;
            ia_rec = rec.data();
            ia_rec_size = (uint32_t)rec.size();
            break;
        }
    }
    if (!ia_rec || !attr_in_bounds(ia_rec, ia_rec_size, ia)) return 0;

    // Merge INDEX_ALLOCATION runs from all records (ATTR_LIST), prefer $I30
    std::vector<std::pair<uint64_t, std::vector<std::pair<uint64_t, uint64_t>>>> ia_frags;
    for (auto& rec : records) {
        foreach_attr(rec.data(), (uint32_t)rec.size(), [&](AttrHeader* a) {
            if (a->Type != 0xA0 || a->NonResident == 0) return false;
            if (a->NameLength != 0 && !attr_name_is(a, L"$I30")) return false;
            if (a->Length < sizeof(NonResidentAttr)) return false;
            NonResidentAttr* nr = (NonResidentAttr*)a;
            if (nr->DataRunsOffset >= a->Length) return false;
            auto runs = parse_runs((uint8_t*)a + nr->DataRunsOffset,
                                   a->Length - nr->DataRunsOffset);
            ia_frags.push_back({nr->StartVCN, std::move(runs)});
            return false;
        });
    }
    std::sort(ia_frags.begin(), ia_frags.end(),
              [](auto& a, auto& b) { return a.first < b.first; });
    std::vector<std::pair<uint64_t, uint64_t>> ia_runs;
    for (auto& f : ia_frags)
        for (auto& r : f.second) ia_runs.push_back(r);

    uint32_t ib_size = root->IndexAllocationSize;
    if (ib_size == 0) ib_size = v.bytes_per_index_record;
    if (ib_size == 0 || ib_size > 64 * 1024 * 1024u) return 0;

    while (!queue.empty()) {
        uint64_t vcn = queue.back();
        queue.pop_back();
        uint64_t cur_vcn = 0;
        uint64_t lcn = 0;
        bool found = false;
        for (size_t i = 0; i < ia_runs.size(); ++i) {
            auto& r = ia_runs[i];
            uint64_t end_vcn = cur_vcn + r.second;
            if (vcn < end_vcn) {
                if (r.first == kSparseLcn) break;
                lcn = r.first + (vcn - cur_vcn);
                found = true;
                break;
            }
            cur_vcn = end_vcn;
        }
        if (!found) continue;

        std::vector<uint8_t> ib(ib_size);
        if (!read_at(v, lcn * v.bytes_per_cluster, ib_size, ib.data())) continue;
        if (memcmp(ib.data(), "INDX", 4) != 0) continue;
        apply_fixup(ib.data(), ib_size, v.bytes_per_sector);

        IndexHeader* bh = (IndexHeader*)(ib.data() + 0x18);
        if (0x18 + sizeof(IndexHeader) > ib_size) continue;
        if (bh->EntriesEnd > ib_size - 0x18 || bh->EntriesOffset > bh->EntriesEnd)
            continue;
        uint8_t* be = (uint8_t*)bh + bh->EntriesOffset;
        uint32_t be_len = bh->EntriesEnd - bh->EntriesOffset;
        hit = scan_index_entries(be, be_len, name, queue);
        if (hit) return hit;
    }
    return 0;
}

static bool write_all(HANDLE h, const uint8_t* p, uint64_t n) {
    while (n > 0) {
        DWORD chunk = (n > 0x100000ULL) ? 0x100000UL : (DWORD)n;
        DWORD wrote = 0;
        if (!WriteFile(h, p, chunk, &wrote, NULL) || wrote != chunk) return false;
        p += wrote;
        n -= wrote;
    }
    return true;
}

static bool stream_runs_to_handle(Vol& v, const DataInfo& di, HANDLE outh,
                                  uint64_t max_bytes) {
    uint64_t written = 0;
    uint64_t real = di.real_size;
    if (max_bytes && max_bytes < real) real = max_bytes;
    for (size_t i = 0; i < di.runs.size() && written < real; ++i) {
        auto& r = di.runs[i];
        uint64_t cluster_bytes = r.second * (uint64_t)v.bytes_per_cluster;
        uint64_t bytes = cluster_bytes;
        if (written + bytes > real) bytes = real - written;

        if (r.first == kSparseLcn) {
            // Sparse: write zeros only up to remaining budget (capped dumps stay small)
            std::vector<uint8_t> zero(1 << 20, 0);
            uint64_t left = bytes;
            while (left > 0) {
                DWORD n = (left > zero.size()) ? (DWORD)zero.size() : (DWORD)left;
                if (!write_all(outh, zero.data(), n)) return false;
                left -= n;
            }
        } else {
            uint64_t off = r.first * (uint64_t)v.bytes_per_cluster;
            uint64_t left = bytes;
            std::vector<uint8_t> buf(1 << 20);
            while (left > 0) {
                uint32_t n = (left > buf.size()) ? (uint32_t)buf.size() : (uint32_t)left;
                if (!read_at(v, off, n, buf.data())) return false;
                if (!write_all(outh, buf.data(), n)) return false;
                off += n;
                left -= n;
            }
        }
        written += bytes;
    }
    return written >= real || real == 0;
}

bool extract_file(Vol& v, uint64_t recno, std::vector<uint8_t>& out) {
    DataInfo di;
    if (!get_stream_data(v, recno, L"", di)) return false;
    if (di.flags & 0x0001) {
        HO_ERR("[-] $DATA compressed (unsupported)\n");
        return false;
    }
    if (di.flags & 0x4000) {
        HO_ERR("[-] $DATA encrypted/EFS (unsupported)\n");
        return false;
    }
    if (di.resident) {
        out = di.resident_bytes;
        HO_LOG("[+] Resident $DATA, %zu bytes\n", out.size());
        return true;
    }
    if (di.real_size > 512 * 1024 * 1024ULL) {
        HO_ERR("[-] file too large for memory extract (%llu); use extract_file_to_path\n",
               (unsigned long long)di.real_size);
        return false;
    }
    HO_LOG("[+] Non-resident $DATA: real=%llu init=%llu, %zu runs\n",
           (unsigned long long)di.real_size, (unsigned long long)di.init_size,
           di.runs.size());
    out.assign((size_t)di.real_size, 0);
    uint64_t written = 0;
    for (size_t i = 0; i < di.runs.size() && written < di.real_size; ++i) {
        auto& r = di.runs[i];
        uint64_t cluster_bytes = r.second * (uint64_t)v.bytes_per_cluster;
        uint64_t bytes = cluster_bytes;
        if (written + bytes > di.real_size) bytes = di.real_size - written;
        if (r.first != kSparseLcn) {
            std::vector<uint8_t> tmp((size_t)cluster_bytes);
            if (!read_clusters(v, r.first, r.second, tmp.data())) return false;
            memcpy(out.data() + (size_t)written, tmp.data(), (size_t)bytes);
        }
        written += bytes;
    }
    return true;
}

bool extract_file_to_path(Vol& v, uint64_t recno, const std::wstring& out_path,
                          const std::wstring& stream_name, uint64_t max_bytes) {
    DataInfo di;
    if (!get_stream_data(v, recno, stream_name, di)) return false;
    if (di.flags & 0x0001) {
        HO_ERR("[-] $DATA compressed (unsupported)\n");
        return false;
    }
    if (di.flags & 0x4000) {
        HO_ERR("[-] $DATA encrypted/EFS (unsupported)\n");
        return false;
    }

    if (!stream_name.empty())
        fwprintf(stderr, L"[*] stream: %ls\n", stream_name.c_str());

    HANDLE outh = CreateFileW(out_path.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (outh == INVALID_HANDLE_VALUE) {
        HO_ERR("[-] CreateFileW(out) failed: %lu\n", GetLastError());
        return false;
    }

    bool ok = false;
    uint64_t wrote_log = 0;
    if (di.resident) {
        size_t n = di.resident_bytes.size();
        if (max_bytes && max_bytes < n) n = (size_t)max_bytes;
        HO_LOG("[+] Resident $DATA, %zu bytes\n", n);
        ok = write_all(outh, di.resident_bytes.data(), n);
        wrote_log = n;
    } else {
        uint64_t target = di.real_size;
        if (max_bytes && max_bytes < target) target = max_bytes;
        HO_LOG("[+] Non-resident $DATA: real=%llu init=%llu, %zu runs (streaming%s)\n",
               (unsigned long long)di.real_size, (unsigned long long)di.init_size,
               di.runs.size(),
               max_bytes ? ", capped" : "");
        ok = stream_runs_to_handle(v, di, outh, max_bytes);
        wrote_log = target;
    }

    if (!ok) HO_ERR("[-] write output incomplete\n");
    CloseHandle(outh);
    if (!ok) {
        DeleteFileW(out_path.c_str());
        return false;
    }
    HO_LOG("[+] Wrote %llu bytes to output\n", (unsigned long long)wrote_log);
    return true;
}

// ---- Phase 2: directory list + path rebuild --------------------------------

static void collect_index_names(uint8_t* entries, uint32_t entries_len,
                                std::vector<uint64_t>& subnodes,
                                std::vector<MftNameHit>& kids) {
    uint8_t* p = entries;
    uint8_t* end = entries + entries_len;
    while (p + sizeof(IndexEntry) <= end) {
        IndexEntry* e = (IndexEntry*)p;
        if (e->Length < sizeof(IndexEntry) || p + e->Length > end) break;
        if (e->Flags & 0x01) {
            if (e->Length >= sizeof(IndexEntry) + 8)
                subnodes.push_back(*(uint64_t*)(p + e->Length - 8));
        }
        if (e->Flags & 0x02) break;
        if (e->AttributeLength > 0 &&
            (uint32_t)sizeof(IndexEntry) + e->AttributeLength <= e->Length) {
            FileNameAttr* fn = (FileNameAttr*)(p + sizeof(IndexEntry));
            const size_t kFnHeader = offsetof(FileNameAttr, FileName);
            if (e->AttributeLength >= kFnHeader && fn->FileNameNamespace != 2) {
                uint8_t nlen = fn->FileNameLength;
                if (nlen > 0 &&
                    kFnHeader + nlen * sizeof(wchar_t) <= e->AttributeLength) {
                    MftNameHit h;
                    h.recno = e->FileReference & kFileRefMask;
                    h.name.assign(fn->FileName, nlen);
                    h.parent_ref = fn->ParentRef & kFileRefMask;
                    h.real_size = fn->RealSize;
                    h.flags = 0;
                    h.is_directory = (fn->FileAttributes & 0x10000000) != 0;
                    h.in_use = true;
                    kids.push_back(std::move(h));
                }
            }
        }
        p += e->Length;
    }
}

static bool load_i30_runs(Vol& v, uint64_t dir_recno, IndexRoot*& root_out,
                          uint8_t*& ir_val_out, uint32_t& ir_val_len,
                          std::vector<std::pair<uint64_t, uint64_t>>& ia_runs,
                          std::vector<std::vector<uint8_t>>& records_keep) {
    records_keep.clear();
    if (!load_record_set(v, dir_recno, records_keep)) return false;
    AttrHeader* ir = find_attr_multi(records_keep, 0x90, 0, L"$I30");
    if (!ir || ir->NonResident != 0) return false;
    uint8_t* ir_rec = nullptr;
    uint32_t ir_rec_size = 0;
    for (auto& rec : records_keep) {
        AttrHeader* a =
            find_attr_in_record(rec.data(), (uint32_t)rec.size(), 0x90, 0, L"$I30");
        if (a == ir) {
            ir_rec = rec.data();
            ir_rec_size = (uint32_t)rec.size();
            break;
        }
    }
    if (!ir_rec || !attr_in_bounds(ir_rec, ir_rec_size, ir)) return false;
    ResidentAttr* ir_res = (ResidentAttr*)ir;
    if ((uint32_t)ir_res->ValueOffset + ir_res->ValueLength > ir->Length) return false;
    ir_val_out = (uint8_t*)ir + ir_res->ValueOffset;
    ir_val_len = ir_res->ValueLength;
    if (ir_val_len < sizeof(IndexRoot) + sizeof(IndexHeader)) return false;
    root_out = (IndexRoot*)ir_val_out;

    ia_runs.clear();
    std::vector<std::pair<uint64_t, std::vector<std::pair<uint64_t, uint64_t>>>> frags;
    for (auto& rec : records_keep) {
        foreach_attr(rec.data(), (uint32_t)rec.size(), [&](AttrHeader* a) {
            if (a->Type != 0xA0 || a->NonResident == 0) return false;
            if (a->NameLength != 0 && !attr_name_is(a, L"$I30")) return false;
            if (a->Length < sizeof(NonResidentAttr)) return false;
            NonResidentAttr* nr = (NonResidentAttr*)a;
            if (nr->DataRunsOffset >= a->Length) return false;
            auto runs = parse_runs((uint8_t*)a + nr->DataRunsOffset,
                                   a->Length - nr->DataRunsOffset);
            frags.push_back({nr->StartVCN, std::move(runs)});
            return false;
        });
    }
    std::sort(frags.begin(), frags.end(),
              [](auto& a, auto& b) { return a.first < b.first; });
    for (auto& f : frags)
        for (auto& r : f.second) ia_runs.push_back(r);
    return true;
}

bool list_directory(Vol& v, uint64_t dir_recno, std::vector<MftNameHit>& kids) {
    kids.clear();
    IndexRoot* root = nullptr;
    uint8_t* ir_val = nullptr;
    uint32_t ir_val_len = 0;
    std::vector<std::pair<uint64_t, uint64_t>> ia_runs;
    std::vector<std::vector<uint8_t>> records;
    if (!load_i30_runs(v, dir_recno, root, ir_val, ir_val_len, ia_runs, records)) {
        HO_ERR("[-] list_directory: no $I30 on recno %llu\n",
               (unsigned long long)dir_recno);
        return false;
    }
    IndexHeader* hdr = (IndexHeader*)(root + 1);
    if (hdr->EntriesEnd > ir_val_len || hdr->EntriesOffset > hdr->EntriesEnd)
        return false;
    uint8_t* entries = (uint8_t*)hdr + hdr->EntriesOffset;
    uint32_t entries_len = hdr->EntriesEnd - hdr->EntriesOffset;

    std::vector<uint64_t> queue;
    collect_index_names(entries, entries_len, queue, kids);

    uint32_t ib_size = root->IndexAllocationSize;
    if (ib_size == 0) ib_size = v.bytes_per_index_record;
    if (ib_size == 0 || ib_size > 64 * 1024 * 1024u) {
        HO_LOG("[+] listed %zu entries (root only)\n", kids.size());
        return true;
    }

    while (!queue.empty()) {
        uint64_t vcn = queue.back();
        queue.pop_back();
        uint64_t cur_vcn = 0, lcn = 0;
        bool found = false;
        for (auto& r : ia_runs) {
            uint64_t end_vcn = cur_vcn + r.second;
            if (vcn < end_vcn) {
                if (r.first == kSparseLcn) break;
                lcn = r.first + (vcn - cur_vcn);
                found = true;
                break;
            }
            cur_vcn = end_vcn;
        }
        if (!found) continue;
        std::vector<uint8_t> ib(ib_size);
        if (!read_at(v, lcn * v.bytes_per_cluster, ib_size, ib.data())) continue;
        if (memcmp(ib.data(), "INDX", 4) != 0) continue;
        apply_fixup(ib.data(), ib_size, v.bytes_per_sector);
        IndexHeader* bh = (IndexHeader*)(ib.data() + 0x18);
        if (0x18 + sizeof(IndexHeader) > ib_size) continue;
        if (bh->EntriesEnd > ib_size - 0x18 || bh->EntriesOffset > bh->EntriesEnd)
            continue;
        collect_index_names((uint8_t*)bh + bh->EntriesOffset,
                            bh->EntriesEnd - bh->EntriesOffset, queue, kids);
    }
    HO_LOG("[+] listed %zu directory entries\n", kids.size());
    return true;
}

static bool preferred_filename(uint8_t* rec, uint32_t rec_size, std::wstring& name,
                               uint64_t& parent_ref, bool& is_dir) {
    name.clear();
    parent_ref = 0;
    is_dir = false;
    MftRecord* mft = (MftRecord*)rec;
    if (mft->Flags & 0x02) is_dir = true;
    bool got = false;
    foreach_attr(rec, rec_size, [&](AttrHeader* a) {
        if (a->Type != 0x30 || a->NonResident != 0) return false;
        if (a->Length < sizeof(ResidentAttr)) return false;
        ResidentAttr* ra = (ResidentAttr*)a;
        if ((uint32_t)ra->ValueOffset + ra->ValueLength > a->Length) return false;
        if (ra->ValueLength < offsetof(FileNameAttr, FileName)) return false;
        FileNameAttr* fn = (FileNameAttr*)((uint8_t*)a + ra->ValueOffset);
        if (fn->FileNameNamespace == 2) return false; // prefer non-DOS; keep scanning
        uint8_t nlen = fn->FileNameLength;
        if (offsetof(FileNameAttr, FileName) + nlen * sizeof(wchar_t) > ra->ValueLength)
            return false;
        // Prefer Win32 (1) over POSIX (0) / Win32+DOS (3)
        bool better = !got || fn->FileNameNamespace == 1;
        if (better) {
            name.assign(fn->FileName, nlen);
            parent_ref = fn->ParentRef & kFileRefMask;
            if (fn->FileAttributes & 0x10000000) is_dir = true;
            got = true;
            if (fn->FileNameNamespace == 1) return true; // stop
        }
        return false;
    });
    return got;
}

bool rebuild_path(Vol& v, uint64_t recno, std::wstring& path_out) {
    path_out.clear();
    if (recno == 5) {
        path_out = L"\\";
        return true;
    }
    std::vector<std::wstring> parts;
    uint64_t cur = recno;
    for (int depth = 0; depth < 256 && cur != 0 && cur != 5; ++depth) {
        std::vector<uint8_t> rec;
        if (!read_mft_record(v, cur, rec)) {
            HO_ERR("[-] rebuild_path: read recno %llu failed\n",
                   (unsigned long long)cur);
            return false;
        }
        std::wstring name;
        uint64_t parent = 0;
        bool is_dir = false;
        if (!preferred_filename(rec.data(), (uint32_t)rec.size(), name, parent, is_dir)) {
            HO_ERR("[-] rebuild_path: no $FILE_NAME on recno %llu\n",
                   (unsigned long long)cur);
            return false;
        }
        parts.push_back(name);
        if (parent == cur) break;
        cur = parent;
    }
    path_out = L"\\";
    for (int i = (int)parts.size() - 1; i >= 0; --i) {
        path_out += parts[i];
        if (i > 0) path_out += L"\\";
    }
    return true;
}

bool init_volume(Vol& v) {
    v.mft_record_count = 0;
    v.total_clusters = 0;
    v.mft_runs.clear();

    uint8_t bs[512];
    if (!read_at(v, 0, 512, bs)) {
        HO_ERR("[-] read sector 0 failed\n");
        return false;
    }
    if (memcmp(bs + 3, "NTFS    ", 8) != 0) {
        HO_ERR("[-] not NTFS\n");
        return false;
    }
    BootSector* bsp = (BootSector*)bs;
    v.bytes_per_sector = bsp->BytesPerSector;
    v.sectors_per_cluster = bsp->SectorsPerCluster;
    if (v.bytes_per_sector == 0 || v.sectors_per_cluster == 0) {
        HO_ERR("[-] invalid BPB\n");
        return false;
    }
    v.bytes_per_cluster = v.bytes_per_sector * v.sectors_per_cluster;
    v.mft_lcn = bsp->MftLcn;
    if (bsp->TotalSectors && v.sectors_per_cluster)
        v.total_clusters = bsp->TotalSectors / v.sectors_per_cluster;
    if (bsp->ClustersPerMftRecord >= 0)
        v.bytes_per_mft_record =
            (uint32_t)bsp->ClustersPerMftRecord * v.bytes_per_cluster;
    else
        v.bytes_per_mft_record = 1u << (uint32_t)(-bsp->ClustersPerMftRecord);
    if (bsp->ClustersPerIndexRecord >= 0)
        v.bytes_per_index_record =
            (uint32_t)bsp->ClustersPerIndexRecord * v.bytes_per_cluster;
    else
        v.bytes_per_index_record = 1u << (uint32_t)(-bsp->ClustersPerIndexRecord);

    if (v.bytes_per_mft_record < 512 || v.bytes_per_mft_record > 65536) {
        HO_ERR("[-] weird MFT record size %u\n", v.bytes_per_mft_record);
        return false;
    }

    HO_LOG("[+] BPB: %uB/sec %u sec/cl %uB/cl  MFT@LCN%llu  MftRec=%u IdxRec=%u\n",
           v.bytes_per_sector, v.sectors_per_cluster, v.bytes_per_cluster,
           (unsigned long long)v.mft_lcn, v.bytes_per_mft_record,
           v.bytes_per_index_record);

    std::vector<uint8_t> mft0;
    if (!read_mft0_bootstrap(v, mft0)) {
        HO_ERR("[-] read MFT[0] failed\n");
        return false;
    }

    // $MFT $DATA — may use ATTR_LIST on huge volumes; try simple first then multi
    AttrHeader* da = find_attr_in_record(mft0.data(), (uint32_t)mft0.size(), 0x80, 1);
    std::vector<std::pair<uint64_t, uint64_t>> runs;
    if (da && da->NonResident) {
        NonResidentAttr* nr = (NonResidentAttr*)da;
        if (nr->DataRunsOffset < da->Length)
            runs = parse_runs((uint8_t*)da + nr->DataRunsOffset,
                              da->Length - nr->DataRunsOffset);
    }

    // If ATTR_LIST on MFT[0], merge $DATA runs (bootstrap: list must be resident or
    // in first extent we can read via temporary mft_runs = first guess)
    AttrHeader* al = find_attr_in_record(mft0.data(), (uint32_t)mft0.size(), 0x20, 1);
    if (al && runs.empty()) {
        // Need partial runs to load extensions — if $DATA missing entirely, fail
        HO_ERR("[-] $MFT $DATA missing in MFT[0]\n");
        return false;
    }
    if (al) {
        v.mft_runs = runs; // temporary for extension reads
        std::vector<std::vector<uint8_t>> recs;
        // load_record_set uses mft_runs — set first
        if (load_record_set(v, 0, recs)) {
            DataInfo di;
            // manually merge $DATA from recs without relying on full get_
            std::vector<std::pair<uint64_t, std::vector<std::pair<uint64_t, uint64_t>>>> frags;
            for (auto& rec : recs) {
                foreach_attr(rec.data(), (uint32_t)rec.size(), [&](AttrHeader* a) {
                    if (a->Type != 0x80 || a->NameLength != 0 || !a->NonResident)
                        return false;
                    NonResidentAttr* nr = (NonResidentAttr*)a;
                    if (nr->DataRunsOffset >= a->Length) return false;
                    auto rr = parse_runs((uint8_t*)a + nr->DataRunsOffset,
                                         a->Length - nr->DataRunsOffset);
                    frags.push_back({nr->StartVCN, std::move(rr)});
                    return false;
                });
            }
            if (!frags.empty()) {
                std::sort(frags.begin(), frags.end(),
                          [](auto& a, auto& b) { return a.first < b.first; });
                runs.clear();
                for (auto& f : frags)
                    for (auto& r : f.second) runs.push_back(r);
            }
        }
    }

    if (runs.empty()) {
        HO_ERR("[-] $MFT $DATA runs missing\n");
        return false;
    }
    v.mft_runs = std::move(runs);

    uint64_t total_clusters = 0;
    for (size_t i = 0; i < v.mft_runs.size(); ++i)
        total_clusters += v.mft_runs[i].second;
    v.mft_record_count =
        (total_clusters * v.bytes_per_cluster) / v.bytes_per_mft_record;

    HO_LOG("[+] $MFT runs: %zu fragments, %llu clusters (~%llu records)\n",
           v.mft_runs.size(), (unsigned long long)total_clusters,
           (unsigned long long)v.mft_record_count);
    return true;
}

uint64_t resolve_path(Vol& v, const std::wstring& path) {
    uint64_t cur = 5; // root
    size_t i = 0;
    while (i < path.size()) {
        while (i < path.size() && (path[i] == L'\\' || path[i] == L'/')) ++i;
        if (i >= path.size()) break;
        size_t j = path.find_first_of(L"\\/", i);
        if (j == std::wstring::npos) j = path.size();
        std::wstring comp = path.substr(i, j - i);
        i = j;
        if (comp.empty() || comp == L".") continue;
        uint64_t next = lookup_child(v, cur, comp);
        if (!next) {
            fwprintf(stderr, L"[-] not found: %ls (under recno %llu)\n", comp.c_str(),
                     (unsigned long long)cur);
            return 0;
        }
        if (g_ho_log >= 1)
            fwprintf(stderr, L"[+] %ls -> recno %llu\n", comp.c_str(),
                     (unsigned long long)next);
        cur = next;
    }
    return cur;
}

static void collect_names_from_record(uint8_t* rec, uint32_t rec_size, uint64_t recno,
                                      std::vector<MftNameHit>& hits,
                                      const std::wstring* exact,
                                      const std::wstring* substr) {
    MftRecord* mft = (MftRecord*)rec;
    if (!(mft->Flags & 0x01) && exact == nullptr) {
        // still allow find on unused? skip unused for list
    }
    foreach_attr(rec, rec_size, [&](AttrHeader* a) {
        if (a->Type != 0x30) return false; // $FILE_NAME
        if (a->NonResident != 0) return false;
        if (a->Length < sizeof(ResidentAttr)) return false;
        ResidentAttr* ra = (ResidentAttr*)a;
        if ((uint32_t)ra->ValueOffset + ra->ValueLength > a->Length) return false;
        if (ra->ValueLength < offsetof(FileNameAttr, FileName)) return false;
        FileNameAttr* fn = (FileNameAttr*)((uint8_t*)a + ra->ValueOffset);
        if (fn->FileNameNamespace == 2) return false; // DOS
        uint8_t nlen = fn->FileNameLength;
        if (offsetof(FileNameAttr, FileName) + nlen * sizeof(wchar_t) > ra->ValueLength)
            return false;
        std::wstring n(fn->FileName, nlen);
        if (exact && _wcsicmp(n.c_str(), exact->c_str()) != 0) return false;
        if (substr && !substr->empty()) {
            // case-insensitive substr
            std::wstring nl = n, sl = *substr;
            for (auto& c : nl) c = (wchar_t)towlower(c);
            for (auto& c : sl) c = (wchar_t)towlower(c);
            if (nl.find(sl) == std::wstring::npos) return false;
        }
        MftNameHit h;
        h.recno = recno;
        h.name = n;
        h.parent_ref = fn->ParentRef & kFileRefMask;
        h.real_size = fn->RealSize;
        h.flags = mft->Flags;
        h.is_directory = (mft->Flags & 0x02) != 0;
        h.in_use = (mft->Flags & 0x01) != 0;
        hits.push_back(std::move(h));
        return false;
    });
}

bool mft_find_name(Vol& v, const std::wstring& name, std::vector<MftNameHit>& hits,
                   bool stop_at_first, uint64_t max_records) {
    hits.clear();
    uint64_t limit = max_records ? max_records : v.mft_record_count;
    if (limit == 0) limit = v.mft_record_count;
    HO_LOG("[*] MFT find \"%ls\" (scanning up to %llu records)...\n", name.c_str(),
           (unsigned long long)limit);
    for (uint64_t r = 0; r < limit; ++r) {
        std::vector<uint8_t> rec;
        if (!read_mft_record(v, r, rec)) continue;
        size_t before = hits.size();
        collect_names_from_record(rec.data(), (uint32_t)rec.size(), r, hits, &name,
                                  nullptr);
        if (stop_at_first && hits.size() > before) {
            HO_LOG("[+] found at recno %llu\n", (unsigned long long)r);
            return true;
        }
        if ((r & 0x3FFF) == 0 && r)
            HO_VLOG("[*] scanned %llu...\n", (unsigned long long)r);
    }
    HO_LOG("[+] find done: %zu hit(s)\n", hits.size());
    return !hits.empty();
}

bool mft_list(Vol& v, std::vector<MftNameHit>& out, uint64_t max_records,
              const std::wstring& name_substr, bool include_deleted) {
    out.clear();
    uint64_t limit = max_records ? max_records : v.mft_record_count;
    HO_LOG("[*] MFT list (max %llu records, deleted=%d)...\n",
           (unsigned long long)limit, include_deleted ? 1 : 0);
    for (uint64_t r = 0; r < limit; ++r) {
        std::vector<uint8_t> rec;
        if (!read_mft_record(v, r, rec)) continue;
        MftRecord* mft = (MftRecord*)rec.data();
        bool in_use = (mft->Flags & 0x01) != 0;
        if (!in_use && !include_deleted) continue;
        const std::wstring* sub =
            name_substr.empty() ? nullptr : &name_substr;
        collect_names_from_record(rec.data(), (uint32_t)rec.size(), r, out, nullptr,
                                  sub);
    }
    HO_LOG("[+] listed %zu name entries\n", out.size());
    return true;
}

bool mft_list_deleted(Vol& v, std::vector<MftNameHit>& out, uint64_t max_records) {
    out.clear();
    uint64_t limit = max_records ? max_records : v.mft_record_count;
    HO_LOG("[*] MFT deleted scan (max %llu)...\n", (unsigned long long)limit);
    for (uint64_t r = 0; r < limit; ++r) {
        std::vector<uint8_t> rec;
        if (!read_mft_record(v, r, rec)) continue;
        MftRecord* mft = (MftRecord*)rec.data();
        if (mft->Flags & 0x01) continue; // skip in-use
        size_t before = out.size();
        collect_names_from_record(rec.data(), (uint32_t)rec.size(), r, out, nullptr,
                                  nullptr);
        // mark deleted
        for (size_t i = before; i < out.size(); ++i) out[i].in_use = false;
    }
    HO_LOG("[+] deleted name entries: %zu\n", out.size());
    return true;
}

bool bitmap_stats(Vol& v, uint64_t& free_clusters, uint64_t& total_bits) {
    free_clusters = 0;
    total_bits = 0;
    std::vector<uint8_t> bits;
    uint64_t rec = 6;
    {
        std::vector<uint8_t> data;
        if (!extract_file(v, rec, data)) {
            HO_ERR("[-] $Bitmap extract failed (MFT#6)\n");
            return false;
        }
        bits = std::move(data);
    }
    total_bits = (uint64_t)bits.size() * 8;
    if (v.total_clusters && v.total_clusters < total_bits)
        total_bits = v.total_clusters;
    for (uint64_t i = 0; i < total_bits; ++i) {
        uint8_t b = bits[(size_t)(i / 8)];
        if (((b >> (i % 8)) & 1) == 0) free_clusters++;
    }
    HO_LOG("[+] $Bitmap: %llu clusters tracked, %llu free (%.1f%%)\n",
           (unsigned long long)total_bits, (unsigned long long)free_clusters,
           total_bits ? (100.0 * (double)free_clusters / (double)total_bits) : 0.0);
    return true;
}

bool carve_regf(Vol& v, std::vector<CarveHit>& hits, uint64_t max_hits, bool free_only,
                uint64_t max_clusters) {
    hits.clear();
    std::vector<uint8_t> bits;
    uint64_t rec = 6;
    std::vector<uint8_t> data;
    if (!extract_file(v, rec, data)) {
        HO_ERR("[-] carve: cannot load $Bitmap\n");
        return false;
    }
    bits = std::move(data);

    uint64_t total = v.total_clusters ? v.total_clusters : (uint64_t)bits.size() * 8;
    if (total > (uint64_t)bits.size() * 8) total = (uint64_t)bits.size() * 8;

    // Cap work: default scan up to 2M clusters (~8GB at 4K) or user max
    uint64_t cap = max_clusters ? max_clusters : 2000000ULL;
    if (cap > total) cap = total;

    HO_LOG("[*] carve regf: clusters 0..%llu free_only=%d max_hits=%llu\n",
           (unsigned long long)cap, free_only ? 1 : 0, (unsigned long long)max_hits);

    uint8_t sec[512];
    uint64_t examined = 0;
    for (uint64_t c = 0; c < cap && hits.size() < max_hits; ++c) {
        bool allocated = false;
        if (c / 8 < bits.size()) {
            allocated = ((bits[(size_t)(c / 8)] >> (c % 8)) & 1) != 0;
        } else
            continue;
        if (free_only && allocated) continue;
        if (!free_only && !allocated) {
            // when scanning all, still check both
        }
        uint64_t off = c * (uint64_t)v.bytes_per_cluster;
        if (!read_at(v, off, 512, sec)) continue;
        examined++;
        if (memcmp(sec, "regf", 4) == 0) {
            CarveHit h;
            h.byte_offset = off;
            h.cluster = c;
            h.free_cluster = !allocated;
            memcpy(h.magic, "regf", 4);
            h.magic[4] = 0;
            hits.push_back(h);
            HO_LOG("[+] regf @ cluster %llu off=%llu free=%d\n",
                   (unsigned long long)c, (unsigned long long)off,
                   h.free_cluster ? 1 : 0);
        }
        if ((c & 0xFFFF) == 0 && c)
            HO_VLOG("[*] carve progress cluster %llu hits %zu\n",
                    (unsigned long long)c, hits.size());
    }
    HO_LOG("[+] carve done: %zu hit(s), examined~%llu candidate clusters\n",
           hits.size(), (unsigned long long)examined);
    return true;
}

bool extract_usn_j(Vol& v, const std::wstring& out_path, uint64_t max_bytes) {
    uint64_t rec = resolve_path(v, L"\\$Extend\\$UsnJrnl");
    if (!rec) {
        HO_ERR("[-] $UsnJrnl not found\n");
        return false;
    }
    if (!max_bytes) max_bytes = 64ull << 20;
    HO_LOG("[*] extracting $UsnJrnl:$J (cap %llu bytes — full journal can be tens of GB)\n",
           (unsigned long long)max_bytes);
    return extract_file_to_path(v, rec, out_path, L"$J", max_bytes);
}

bool extract_logfile(Vol& v, const std::wstring& out_path, uint64_t max_bytes) {
    uint64_t rec = resolve_path(v, L"\\$LogFile");
    if (!rec) rec = 2; // standard MFT number
    if (!max_bytes) max_bytes = 64ull << 20;
    HO_LOG("[*] extracting $LogFile (cap %llu bytes)\n", (unsigned long long)max_bytes);
    return extract_file_to_path(v, rec, out_path, L"", max_bytes);
}

bool extract_secure(Vol& v, const std::wstring& out_path) {
    uint64_t rec = resolve_path(v, L"\\$Secure");
    if (!rec) rec = 9;
    HO_LOG("[*] extracting $Secure (SDS may be large)\n");
    return extract_file_to_path(v, rec, out_path, L"$SDS", 0);
}
