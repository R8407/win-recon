# HiveOracle — architecture

## 1. Design principles

1. **Single privileged capability:** read volume bytes. Everything else is unprivileged parse.  
2. **One I/O abstraction:** `read_fn_t(offset, size, buf, ctx)`.  
3. **No target-path open** for extraction (optional live `fc` is lab-only).  
4. **Collection first, crypto second:** pack hives; decrypt offline (secretsdump / etc.).  
5. **Default UX = one elevated process.** Chain is optional research plumbing.  
6. **Fail closed** on compression / EFS with clear errors.

---

## 2. Operator modes

### 2.1 Direct (default — privileged only)

```text
┌──────────────────────────────────────────────────────────┐
│  HiveOracle.exe  (admin / SYSTEM)                        │
│    CLI → engine → volume_file_read                       │
│              ↑                                           │
│    \\.\C:  |  PhysicalDrive+part  |  image.raw+part      │
│              ↓                                           │
│         out\SAM, SYSTEM, carve hits, USN cap, …          │
└──────────────────────────────────────────────────────────┘
```

This is the normal red-team / lab path. **No server, no client, no pipe.**  
`VolumeFileCtx.base_offset` holds partition start when using `--part`.

### 2.2 Chain (optional — arb-read demo)

```text
[std user]  parser (Vol.read = pipe_client_read)
                │
                │  named pipe HiveOracle_read
                ▼
[admin/SYSTEM]  volume_file_read  (or real vendor primitive)
```

Use when demonstrating *std-user drives NTFS parse over a SYSTEM byte oracle*, or when swapping `pipe_client_read` for a real EoP primitive.

---

## 3. Logical layers

```text
┌──────────────────────────────────────────────────────────────┐
│  CLI: info | file | pack | mft | ls | chain                  │
├──────────────────────────────────────────────────────────────┤
│  Ops: path resolve, packs, MFT recon, dir list, manifests    │
├──────────────────────────────────────────────────────────────┤
│  Engine: BPB, MFT, ATTR_LIST, $I30 index, $DATA / ADS, runs  │
├──────────────────────────────────────────────────────────────┤
│  Backend: volume_file | pipe_client | primitive_stub         │
└──────────────────────────────────────────────────────────────┘
```

---

## 4. Source tree

```text
include/hiveoracle/
  ntfs_parser.h  backends.h  version.h
src/
  engine/ntfs_parser.cpp
  backends/backends.cpp  primitive_stub.cpp
  cli/main.cpp
tools/build.bat
```

---

## 5. Engine API (summary)

```cpp
bool     init_volume(Vol& v);
uint64_t resolve_path(Vol& v, const std::wstring& path);
bool     extract_file_to_path(Vol& v, uint64_t recno, const std::wstring& out,
                              const std::wstring& stream_name /* empty = default */);
bool     list_directory(Vol& v, uint64_t dir_recno, std::vector<MftNameHit>& kids);
bool     rebuild_path(Vol& v, uint64_t recno, std::wstring& path_out);
bool     mft_find_name(...);
bool     mft_list(...);
```

---

## 6. Backends

| Backend | Role |
|---------|------|
| `volume_file_*` | `CreateFileW` on `\\.\C:`, VSS `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`, etc. |
| `pipe_*` | Lab chain protocol `READ` + offset + size |
| `primitive_stub` | Template for vendor bug → `read_fn_t` |

---

## 7. Packs

| Pack | Contents |
|------|----------|
| `local` | SAM + SYSTEM + SECURITY + JSON/text manifest |
| `ntds` | `ntds.dit` + SYSTEM (DC paths) |
| `collect` | Best-effort DPAPI Protect trees + common browser DB paths |

---

## 8. Relationship to other tools

```text
Memory path              Disk path
───────────              ─────────
Mimikatz sekurlsa   vs   HiveOracle pack/file
LSASS                    Volume read + NTFS

Offline crypto:
secretsdump / samdump  ←── HiveOracle outputs
```

---

## 9. Error codes (CLI)

| Code | Meaning |
|------|---------|
| 0 | OK |
| 1 | Usage |
| 2 | Backend / pipe open failed |
| 3 | `init_volume` failed |
| 4 | Path / name not found |
| 5 | Extract failed |
| 6 | Output I/O failed |
