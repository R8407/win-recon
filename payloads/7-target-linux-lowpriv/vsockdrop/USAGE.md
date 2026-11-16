# vsockdrop CVE-2026-53365 — syntax quickref

Priv: 🟢 low · Kernel 6.7 → 7.0.10 (fixed in 7.0.11). See `README.md` for root-cause writeup and tested distros.

Already built on host (`make` → `./exploit` + helpers).

```sh
./exploit                  # see --help / README for options
./rootsh                   # helper
```

If distributing to a target with older glibc, rebuild static-musl:
```sh
musl-gcc -O2 -static exploit.c -o exploit-static
```
