# wordlists/

Empty by design — this directory is a **staging folder you fill**. Nothing in the toolkit writes to it; no exploit reproduces its contents.

`modules/common.sh` default paths point at Kali's system locations, not this folder:

```
WR_WORDLIST  = /usr/share/wordlists/rockyou.txt
WR_USERLIST  = /usr/share/wordlists/seclists/Usernames/xato-net-10-million-usernames.txt
```

## When to use this folder

- **Portable rsync-to-Kali kit** — if you want the toolkit to carry its own wordlists so you don't depend on `/usr/share/*` being there.
- **CachyOS host (no Kali `seclists` package)** — mirror what Kali ships into here, then point `--wl` / `--ul` at these local paths.

## Fetch the staples

```sh
./bin/fetch-wordlists.sh          # pulls rockyou + xato + common seclists subsets into wordlists/
```

## Override at run time

```sh
./winrecon.sh -t T --wl ./wordlists/rockyou.txt --ul ./wordlists/xato-10m.txt kerberos
```
