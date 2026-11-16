# AxHunter — syntax quickref

Priv: 🟢 low · Target has one of 5 games installed (xhunter1.sys or xhunter2.sys). See `README.md` for workspace layout + CVE mapping.

```sh
rustup target add x86_64-pc-windows-gnu
sudo apt install -y mingw-w64
cargo build --release --target x86_64-pc-windows-gnu
# → target/x86_64-pc-windows-gnu/release/AxHunter_v{1,2}.exe
```

```cmd
AxHunter_v1.exe --help     :: unified CLI shared by v1 and v2
```
