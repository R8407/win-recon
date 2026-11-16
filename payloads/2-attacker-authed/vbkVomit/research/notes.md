# VBK format notes

Reverse engineering notes from building vbkvomit — reading a Veeam `.vbk` backup
without Veeam, wine, NBD, or a ramdisk.

## The idea

A Veeam full backup of a DC is the whole system disk in a box. Inside is an NTFS
volume containing `ntds.dit` and the `SAM`/`SECURITY`/`SYSTEM` hives — everything
`secretsdump` needs. Read the VBK, walk the NTFS MFT, reassemble those files, hand
them to secretsdump.

## VBK layout

```
0x0000        header / property blob
0x1000        superblock  → pointer table @0xa0: [ptr u64][size u32][crc u32]
0x81000       superblock backup copy
~0x109000     descriptor banks for the first ~476 blocks
0x189000      first data block (0f 00 00 f8 | crc | decompressed_size | LZ4 payload)
...           data blocks, packed contiguously, piecewise-linear vs. volume LBA
~end          metadata regions: descriptor banks for the rest of the blocks
```

Data blocks are 1 MB each. Descriptor (60 bytes): `+5` file_offset (u64), `+13`
stored_size (u32), `+36` exact LZ4 compressed length + 12.

## Block ordering: the problem

Veeam stores FIB blocks in *piecewise-linear* runs — a stretch in volume order, then
a jump, then another stretch. Early code guessed block positions by interpolating
between known anchors. Interpolating across a run boundary lands on a completely
unrelated block.

That's what was corrupting SAM and NTDS: the first fragment looked right, but later
fragments lived in a different run. SAM looked valid for 4 KB then turned to garbage;
NTDS had the right header but every `getNextRow()` threw errors.

## Block ordering: the fix

1. **Snap to the nearest anchor, never interpolate across two.** Within one run,
   `fib_index = lba + constant`. Apply the nearest anchor's offset only.

2. **Verify content, don't trust position.** For each NTFS run, spiral outward from
   the positional guess until the bytes check out, then accept. If nothing nearby
   matches, sweep the whole file rather than silently accept junk.

Content checks:
- **ntds.dit (ESE):** every 8 KB page has an XOR checksum: `checksum_lo XOR xor(page dwords from +8) == pgno-1` where `pgno = file_offset/8192`. Skip pages 0/1 (DB headers) and all-zero pages (unused).
- **Registry hives:** `regf` at offset 0; each `hbin` records its own distance from the hive start.

## Block directory: skip the full scan

Scanning 10 GB for `0f 00 00 f8` takes ~100 s over SMB. Veeam already wrote down
where every block is.

The superblock at `0x1000` holds a pointer table (at `0xa0`) to metadata regions
near the end of the file. Each region contains 60-byte descriptor banks; blocks
are packed back-to-back so `offset[i] + stored_size[i] == offset[i+1]`. Read the
superblock → follow the pointers → parse the banks → full block list. ~5 MB of
reads instead of 10 GB; a cold run drops from ~100 s to ~2 s.

Falls back to a full file scan if the metadata doesn't parse cleanly.

## LZ4 decoding

The C `lz4.block` library decodes in ~3 ms vs. ~120 ms pure Python (~40×). The C
decoder needs the exact compressed length; the block descriptor's `+36` field stores
`compressed_length + 12`, so we read it directly and skip the token-walk. Falls back
to pure Python without `lz4` installed.

## v9/CBT format

Veeam Agent for Windows 2.x/3.x (VBR 9.x–10.x) in changed-block-tracking mode uses
the same outer container but the disk image inside differs.

### VBR may be sparse

CBT mode skips "pre-cluster volume metadata". If the VBR block is missing/zero, NTFS
libraries can't open the volume (no BPB).

**Fix:** probe for `$MFT` at known Windows positions without using the VBR:

| Cluster size | LCN candidates |
|---|---|
| 4096 | 786432, 262144, 393216 (large NVMe placements) |
| 4096 | 4, 2, 6 (classic small-disk) |
| 8192 / 2048 | 786432, 4 |

Validate by checking the candidate starts with `FILE` and has update-sequence count
2 or 3. Everything else (cluster size, bytes-per-sector) comes from the MFT record.

### INDX blocks may be sparse

Directory index allocation (`$I30:$INDEX_ALLOCATION`) isn't always stored in CBT
backups. Standard path traversal hits a sparse block mid-walk; dissect raises
`BrokenIndexError`.

**Fix:** bypass directory trees entirely; scan `$MFT` directly:
1. Read MFT record 0 → get the complete run list.
2. Iterate every record in every extent, applying update-sequence fix-ups.
3. Match by `$FILE_NAME` (prefer Win32 namespace over 8.3/POSIX).
4. Validate before accepting: `regf` for hives; non-zero first 64 bytes for ntds.dit.

### GPT partitioning

v9 DC backups are typically GPT (Windows Server 2012+). Check LBA 1 for `EFI PART`;
parse the partition entry array (type GUID `EBD0A0A2-...`, start LBA at entry `+32`).
Fall back to VBR scan if neither MBR nor GPT matches.

### Incrementals

CBT backups store only changed blocks (typically 2–10% of total). Files not in the
changed set read back as zeros. Detection: `stored_blocks / total_blocks < 5%` means
almost certainly incremental — bail early, the full backup is the only reliable source.

### _RobustNTFS

Even with a readable VBR, `$Secure`/`$UsnJrnl` may have sparse allocation-index
blocks. dissect raises `BrokenIndexError` during `NTFS.__init__()` before the MFT
finishes loading.

**Fix:** subclass `NTFS`, catch `BrokenIndexError` in `__init__`, continue. The MFT
loads before those files are hit so path lookups still work.

## Decision tree (fast mode)

```
open VBK
└── for each disk image
    ├── partition scan (MBR → GPT → VBM hints → VBR sweep)
    └── for each NTFS partition
        ├── _RobustNTFS path lookup
        │   ├── OK → extract files
        │   └── BrokenIndexError or not found → MFT scan
        └── MFT scan (_mft_scan_v9)
            ├── VBR valid → mft_start = partition_offset + mft_lcn × cluster_size
            └── VBR sparse → probe LCN 786432/262144/4/... at cs 4096/8192/2048
                ├── found FILE record → use that mft_start
                └── not found → probably incremental, no useful blocks stored
```

## Dead ends (don't retry)

**Prefetching the search window.** The MFT block search reads a contiguous region
in a scattered pattern, which sounds like an I/O problem. It's not — it's CPU-bound
on decompression. Warming the cache added ~26 s of wasted reads; the fix was faster
decompression (C lz4), not prefetching.

**LBA→hash recipe.** Every descriptor carries a 16-byte content hash; there's a
sorted B-tree index in the metadata for hash→block lookup. To skip block searching
entirely you'd need an LBA→hash "recipe" map and we couldn't find where it lives.
Without it the B-tree alone doesn't help.
