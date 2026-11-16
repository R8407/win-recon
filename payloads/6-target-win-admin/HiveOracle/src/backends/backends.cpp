// HiveOracle backends: volume/image/partition + named-pipe chain + OPSEC

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <string.h>
#include <vector>
#include <string>
#include "hiveoracle/backends.h"

#pragma comment(lib, "advapi32.lib")

uint32_t g_ho_delay_ms = 0;
uint32_t g_ho_max_read_chunk = 0; // 0 → 1 MiB

static void opsec_throttle() {
    if (g_ho_delay_ms) Sleep(g_ho_delay_ms);
}

static uint32_t chunk_cap() {
    return g_ho_max_read_chunk ? g_ho_max_read_chunk : (1u << 20);
}

// ---------------------------------------------------------------------------
// Low-level disk read (absolute from start of handle)
// ---------------------------------------------------------------------------

// Raw device reads must be sector-aligned (offset + size). Caller must ensure that.
static bool raw_read(HANDLE h, uint64_t off, uint32_t size, uint8_t* buf) {
    uint32_t left = size;
    uint8_t* p = buf;
    uint64_t cur = off;
    uint32_t cap = chunk_cap();
    // keep chunks sector-aligned
    if (cap < 512) cap = 512;
    cap &= ~511u;
    while (left) {
        opsec_throttle();
        uint32_t n = left > cap ? cap : left;
        LARGE_INTEGER li;
        li.QuadPart = (LONGLONG)cur;
        if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN)) return false;
        DWORD got = 0;
        if (!ReadFile(h, p, n, &got, NULL) || got != n) return false;
        p += n;
        cur += n;
        left -= n;
    }
    return true;
}

bool volume_file_open(VolumeFileCtx& ctx, const wchar_t* path) {
    return volume_file_open_part(ctx, path, -1);
}

static bool open_handle(const wchar_t* path, HANDLE* out) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        // retry without FILE_ATTRIBUTE for devices
        h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        NULL, OPEN_EXISTING, 0, NULL);
    }
    if (h == INVALID_HANDLE_VALUE) {
        fwprintf(stderr, L"[-] CreateFileW(%ls): %lu\n", path, GetLastError());
        return false;
    }
    *out = h;
    return true;
}

static bool looks_ntfs_boot(const uint8_t* sec) {
    return memcmp(sec + 3, "NTFS    ", 8) == 0;
}

static std::string guid_str(const uint8_t g[16]) {
    // GPT type GUID is mixed endian
    char buf[64];
    sprintf_s(buf, sizeof(buf),
              "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
              g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6], g[8], g[9], g[10],
              g[11], g[12], g[13], g[14], g[15]);
    return buf;
}

// Microsoft basic data partition type
static const uint8_t kGuidBasicData[16] = {
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
    0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7};
static const uint8_t kGuidEfiSystem[16] = {
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
    0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B};

static bool guid_eq(const uint8_t* a, const uint8_t* b) {
    return memcmp(a, b, 16) == 0;
}

bool disk_list_partitions(const wchar_t* path, std::vector<PartInfo>& parts) {
    parts.clear();
    HANDLE h = INVALID_HANDLE_VALUE;
    if (!open_handle(path, &h)) return false;

    uint8_t mbr[512];
    if (!raw_read(h, 0, 512, mbr)) {
        CloseHandle(h);
        return false;
    }

    bool gpt = false;
    // Protective MBR: type 0xEE in first partition entry
    if (mbr[0x1FE] == 0x55 && mbr[0x1FF] == 0xAA) {
        uint8_t ptype = mbr[0x1BE + 4];
        if (ptype == 0xEE) gpt = true;
    }

    if (gpt) {
        uint8_t hdr[512];
        if (!raw_read(h, 512, 512, hdr) || memcmp(hdr, "EFI PART", 8) != 0) {
            fprintf(stderr, "[-] GPT protective MBR but no EFI PART header\n");
            CloseHandle(h);
            return false;
        }
        uint32_t ent_size = *(uint32_t*)(hdr + 84);
        uint32_t num_ents = *(uint32_t*)(hdr + 80);
        uint64_t ent_lba = *(uint64_t*)(hdr + 72);
        if (ent_size < 128 || ent_size > 512 || num_ents == 0 || num_ents > 128) {
            fprintf(stderr, "[-] GPT entry table looks invalid\n");
            CloseHandle(h);
            return false;
        }
        uint32_t table_bytes = num_ents * ent_size;
        std::vector<uint8_t> table(table_bytes);
        if (!raw_read(h, ent_lba * 512, table_bytes, table.data())) {
            CloseHandle(h);
            return false;
        }
        uint32_t idx = 0;
        for (uint32_t i = 0; i < num_ents; ++i) {
            uint8_t* e = table.data() + i * ent_size;
            bool empty = true;
            for (int k = 0; k < 16; ++k)
                if (e[k]) empty = false;
            if (empty) continue;
            PartInfo p;
            p.index = idx++;
            p.gpt = true;
            p.sector_size = 512;
            p.start_lba = *(uint64_t*)(e + 32);
            uint64_t end_lba = *(uint64_t*)(e + 40);
            p.size_lba = (end_lba >= p.start_lba) ? (end_lba - p.start_lba + 1) : 0;
            p.type = guid_str(e);
            if (guid_eq(e, kGuidBasicData)) p.type = "BasicData";
            else if (guid_eq(e, kGuidEfiSystem)) p.type = "EFI-System";
            // Probe NTFS
            uint8_t boot[512];
            if (raw_read(h, p.start_lba * 512, 512, boot) && looks_ntfs_boot(boot)) {
                p.likely_ntfs = true;
                p.type += "/NTFS";
            }
            parts.push_back(p);
        }
    } else {
        // Classic MBR
        if (mbr[0x1FE] != 0x55 || mbr[0x1FF] != 0xAA) {
            // Maybe whole image is NTFS volume
            if (looks_ntfs_boot(mbr)) {
                PartInfo p;
                p.index = 0;
                p.start_lba = 0;
                p.size_lba = 0;
                p.sector_size = 512;
                p.type = "whole-image-NTFS";
                p.likely_ntfs = true;
                p.gpt = false;
                parts.push_back(p);
                CloseHandle(h);
                return true;
            }
            fprintf(stderr, "[-] not MBR/GPT and not NTFS boot\n");
            CloseHandle(h);
            return false;
        }
        uint32_t idx = 0;
        for (int i = 0; i < 4; ++i) {
            uint8_t* e = mbr + 0x1BE + i * 16;
            uint8_t type = e[4];
            if (type == 0) continue;
            PartInfo p;
            p.index = idx++;
            p.gpt = false;
            p.sector_size = 512;
            p.start_lba = *(uint32_t*)(e + 8);
            p.size_lba = *(uint32_t*)(e + 12);
            char tbuf[32];
            sprintf_s(tbuf, "MBR-0x%02X", type);
            p.type = tbuf;
            uint8_t boot[512];
            if (raw_read(h, (uint64_t)p.start_lba * 512, 512, boot) &&
                looks_ntfs_boot(boot)) {
                p.likely_ntfs = true;
                p.type += "/NTFS";
            }
            parts.push_back(p);
        }
    }

    CloseHandle(h);
    return true;
}

bool volume_file_open_part(VolumeFileCtx& ctx, const wchar_t* path, int part_index) {
    ctx.h = INVALID_HANDLE_VALUE;
    ctx.base_offset = 0;
    if (!open_handle(path, &ctx.h)) return false;

    if (part_index < 0) {
        // If path is a disk with partitions, user should pass --part.
        // If first sector is NTFS, base 0 is correct (\\.\C: or volume image).
        return true;
    }

    std::vector<PartInfo> parts;
    // Need re-list using same path — close and list then reopen to avoid dual handle issues
    HANDLE keep = ctx.h;
    ctx.h = INVALID_HANDLE_VALUE;
    CloseHandle(keep);

    if (!disk_list_partitions(path, parts)) return false;
    if ((size_t)part_index >= parts.size()) {
        fprintf(stderr, "[-] partition index %d out of range (%zu parts)\n", part_index,
                parts.size());
        return false;
    }
    if (!open_handle(path, &ctx.h)) return false;
    const PartInfo& p = parts[(size_t)part_index];
    ctx.base_offset = p.start_lba * (uint64_t)p.sector_size;
    fwprintf(stderr,
             L"[+] using partition %u @ LBA %llu (base off=%llu) type=%hs ntfs=%d\n",
             p.index, (unsigned long long)p.start_lba,
             (unsigned long long)ctx.base_offset, p.type.c_str(),
             p.likely_ntfs ? 1 : 0);
    return true;
}

void volume_file_close(VolumeFileCtx& ctx) {
    if (ctx.h && ctx.h != INVALID_HANDLE_VALUE) {
        CloseHandle(ctx.h);
        ctx.h = INVALID_HANDLE_VALUE;
    }
    ctx.base_offset = 0;
}

bool volume_file_read(uint64_t offset, uint32_t size, uint8_t* buf, void* ctx) {
    VolumeFileCtx* c = (VolumeFileCtx*)ctx;
    if (!c || c->h == INVALID_HANDLE_VALUE || !buf || size == 0) return false;

    // \\.\Volume and PhysicalDrive require sector-aligned ReadFile.
    // Engine may request arbitrary byte ranges — expand, read, copy slice.
    const uint32_t sector = 512;
    uint64_t abs = c->base_offset + offset;
    uint64_t aoff = abs & ~((uint64_t)sector - 1);
    uint32_t pre = (uint32_t)(abs - aoff);
    uint64_t end = abs + (uint64_t)size;
    uint64_t aend = (end + sector - 1) & ~((uint64_t)sector - 1);
    uint64_t asz64 = aend - aoff;
    if (asz64 == 0 || asz64 > 0x40000000ULL) return false; // sanity 1GB cap per call
    uint32_t asz = (uint32_t)asz64;

    if (pre == 0 && asz == size) {
        return raw_read(c->h, abs, size, buf);
    }

    std::vector<uint8_t> tmp(asz);
    if (!raw_read(c->h, aoff, asz, tmp.data())) return false;
    memcpy(buf, tmp.data() + pre, size);
    return true;
}

// ---------------------------------------------------------------------------
// Pipe helpers
// ---------------------------------------------------------------------------

static bool write_all_pipe(HANDLE h, const void* p, DWORD n) {
    const uint8_t* b = (const uint8_t*)p;
    DWORD left = n;
    while (left) {
        DWORD w = 0;
        if (!WriteFile(h, b, left, &w, NULL) || w == 0) return false;
        b += w;
        left -= w;
    }
    return true;
}

static bool read_all_pipe(HANDLE h, void* p, DWORD n) {
    uint8_t* b = (uint8_t*)p;
    DWORD left = n;
    while (left) {
        opsec_throttle();
        DWORD g = 0;
        if (!ReadFile(h, b, left, &g, NULL) || g == 0) return false;
        b += g;
        left -= g;
    }
    return true;
}

#pragma pack(push, 1)
struct ReqHdr {
    uint32_t magic;
    uint64_t offset;
    uint32_t size;
};
struct RespHdr {
    uint32_t status;
    uint32_t size;
};
#pragma pack(pop)

static std::wstring current_user_sddl() {
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return L"";
    DWORD need = 0;
    GetTokenInformation(tok, TokenUser, NULL, 0, &need);
    std::vector<uint8_t> buf(need);
    if (!GetTokenInformation(tok, TokenUser, buf.data(), need, &need)) {
        CloseHandle(tok);
        return L"";
    }
    CloseHandle(tok);
    TOKEN_USER* tu = (TOKEN_USER*)buf.data();
    LPWSTR ssid = NULL;
    if (!ConvertSidToStringSidW(tu->User.Sid, &ssid)) return L"";
    std::wstring sddl = L"D:(A;;GA;;;";
    sddl += ssid;
    sddl += L")(A;;GA;;;SY)";
    LocalFree(ssid);
    return sddl;
}

static HANDLE create_pipe() {
    std::wstring sddl = current_user_sddl();
    if (sddl.empty()) {
        fprintf(stderr, "[-] could not build user-only SDDL\n");
        return INVALID_HANDLE_VALUE;
    }
    if (g_ho_log >= 1) fwprintf(stderr, L"[+] Pipe DACL: %ls\n", sddl.c_str());

    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &sd, NULL)) {
        fprintf(stderr, "[-] SDDL convert failed: %lu\n", GetLastError());
        return INVALID_HANDLE_VALUE;
    }
    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    HANDLE p = CreateNamedPipeW(HO_PIPE_NAME, PIPE_ACCESS_DUPLEX,
                                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, &sa);
    LocalFree(sd);
    if (p == INVALID_HANDLE_VALUE)
        fprintf(stderr, "[-] CreateNamedPipe failed: %lu\n", GetLastError());
    return p;
}

bool pipe_server_run(const wchar_t* volume, bool persistent) {
    VolumeFileCtx vctx;
    if (!volume_file_open(vctx, volume)) return false;
    fwprintf(stderr, L"[+] Server: opened %ls (base=%llu)\n", volume,
             (unsigned long long)vctx.base_offset);
    fwprintf(stderr, L"[+] Pipe  : %ls\n", HO_PIPE_NAME);
    fwprintf(stderr, L"[+] Mode  : %ls\n\n",
             persistent ? L"persistent" : L"one-shot");

    do {
        HANDLE pipe = create_pipe();
        if (pipe == INVALID_HANDLE_VALUE) {
            volume_file_close(vctx);
            return false;
        }
        if (!ConnectNamedPipe(pipe, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) {
            fprintf(stderr, "[-] ConnectNamedPipe: %lu\n", GetLastError());
            CloseHandle(pipe);
            if (!persistent) break;
            continue;
        }
        fprintf(stderr, "[+] Client connected.\n");

        for (;;) {
            ReqHdr req;
            if (!read_all_pipe(pipe, &req, sizeof(req))) {
                fprintf(stderr, "[+] Client gone.\n\n");
                break;
            }
            if (req.magic != HO_MAGIC_REQ) {
                fprintf(stderr, "[-] Bad magic 0x%08x\n", req.magic);
                break;
            }
            if (req.size == 0 || req.size > (16u * 1024u * 1024u)) {
                RespHdr r = {ERROR_INVALID_PARAMETER, 0};
                write_all_pipe(pipe, &r, sizeof(r));
                continue;
            }

            std::vector<uint8_t> buf(req.size);
            DWORD status = 0;
            if (!volume_file_read(req.offset, req.size, buf.data(), &vctx))
                status = GetLastError() ? GetLastError() : ERROR_READ_FAULT;

            RespHdr r;
            r.status = status;
            r.size = (status == 0) ? req.size : 0;
            if (!write_all_pipe(pipe, &r, sizeof(r))) break;
            if (status == 0) {
                if (!write_all_pipe(pipe, buf.data(), req.size)) break;
            }
            if (g_ho_log >= 1)
                fprintf(stderr, "    served off=%llu size=%u status=%lu\n",
                        (unsigned long long)req.offset, req.size, status);
        }
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    } while (persistent);

    volume_file_close(vctx);
    fprintf(stderr, "[+] Server exiting.\n");
    return true;
}

bool pipe_client_connect(HANDLE* out_pipe) {
    HANDLE pipe = INVALID_HANDLE_VALUE;
    for (int tries = 0; tries < 20; ++tries) {
        pipe = CreateFileW(HO_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                           OPEN_EXISTING, 0, NULL);
        if (pipe != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_PIPE_BUSY) {
            fprintf(stderr, "[-] CreateFileW(pipe): %lu\n", GetLastError());
            return false;
        }
        WaitNamedPipeW(HO_PIPE_NAME, 1000);
    }
    if (pipe == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[-] could not open pipe\n");
        return false;
    }
    DWORD mode = PIPE_READMODE_BYTE;
    SetNamedPipeHandleState(pipe, &mode, NULL, NULL);
    fprintf(stderr, "[+] Pipe connected (%ls)\n", HO_PIPE_NAME);
    *out_pipe = pipe;
    return true;
}

void pipe_client_close(HANDLE pipe) {
    if (pipe && pipe != INVALID_HANDLE_VALUE) CloseHandle(pipe);
}

bool pipe_client_read(uint64_t offset, uint32_t size, uint8_t* buf, void* ctx) {
    PipeClientCtx* c = (PipeClientCtx*)ctx;
    ReqHdr req;
    req.magic = HO_MAGIC_REQ;
    req.offset = offset;
    req.size = size;
    if (!write_all_pipe(c->pipe, &req, sizeof(req))) {
        fprintf(stderr, "[-] pipe write: %lu\n", GetLastError());
        return false;
    }
    RespHdr r;
    if (!read_all_pipe(c->pipe, &r, sizeof(r))) {
        fprintf(stderr, "[-] pipe read hdr: %lu\n", GetLastError());
        return false;
    }
    if (r.status != 0) {
        fprintf(stderr, "[-] server status %u\n", r.status);
        return false;
    }
    if (r.size != size) {
        fprintf(stderr, "[-] size mismatch %u != %u\n", r.size, size);
        return false;
    }
    if (!read_all_pipe(c->pipe, buf, size)) {
        fprintf(stderr, "[-] pipe read body: %lu\n", GetLastError());
        return false;
    }
    return true;
}
