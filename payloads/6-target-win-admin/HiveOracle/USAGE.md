# HiveOracle — syntax quickref

Priv:
- 🔴 admin / SYSTEM for live-volume modes
- 🔵 no priv for offline modes (operate on hives already pulled)

See `README.md` + `docs/` for the command table (which subcommand needs elevation).

Build:
```sh
# Windows + VS2022:  tools\build.bat   → HiveOracle.exe (static /MT)
./build-kali.sh                        # mingw-w64 — may need advapi32/bcrypt linker tweaks
```

Run:
```cmd
HiveOracle.exe --help
HiveOracle.exe <subcommand> --help
```
