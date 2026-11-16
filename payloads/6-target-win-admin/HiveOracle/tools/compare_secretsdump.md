# Optional: parity check vs Impacket secretsdump

After `grab local` (on an authorized lab host):

```bat
HiveOracle.exe grab local --volume \\.\C: --out out\grab
HiveOracle.exe secrets dump --system out\grab\SYSTEM --sam out\grab\SAM --out out\grab\ho.txt --show-hashes
```

```bash
secretsdump.py -sam out/grab/SAM -system out/grab/SYSTEM LOCAL > sd.txt
```

Compare NTLM columns for the same RIDs. Mismatches → file a bug with OS build (not production dumps).

Then:

```bat
HiveOracle.exe wipe --dir out\grab
```
