# lazysec

*Security for developers who'd rather be building.*

See what is happening on your servers in real time, understand it in plain words, and block it.

> **Early work.** The worker watches, and blocks in the firewall if you turn that on. The interface runs from this folder; a download comes later.

## The worker

`lazysec-worker` runs on a Linux server. It reads logs (now Nginx, also in Docker containers, and SSH), finds attacks with the rules from [lazysec-modules](https://github.com/lazysec-com/lazysec-modules), remembers them in a small database and answers over an HTTP API.

- It runs as its own user without root rights. It can read logs and change the firewall, nothing else. Only the optional [add-on for Nginx](docs/nginx.md) may change more.
- The API listens on the server itself and on its Tailscale address. It cannot be opened to the internet.
- Every request needs a key. Keys have a name and a right: only read, also block and unblock, or change everything.
- Secrets in web addresses (the part after `?`) are never stored. Logs never leave the server; only the address of an attacker is looked up in DNS, to recognise search engines, and at AbuseIPDB if you give it a key. Once an hour it asks GitHub for a newer version, unless updates are off.

### Install

On Ubuntu 22.04 or newer, or Debian 12 or newer:

```
sudo /bin/bash -c "$(curl -fsSL https://github.com/lazysec-com/lazysec/releases/latest/download/install-worker.sh)"
```

It checks the signature, shows which logs it found and what it will add, and asks before it changes anything. At the end it shows your first API key, and if the server is on Tailscale also the text with address and key that the interface asks for. For scripts: add ` -- --yes`, and if you want `--blocking off`, `--updates off` or `--nginx-log on`.

`sudo lazysec-worker remove` removes everything again.

### Updates

A new version is installed by itself one day after it came out, so a bad one can still be withdrawn. Only newer versions with a valid signature are accepted, and if one does not run, the previous one comes back.

```
sudo lazysec-worker update                  # now
sudo lazysec-worker update --auto off       # never by itself; "early" does not wait, "on" is the normal way
```

### Use the API

Open `http.rest` in your editor, or:

```
curl -H "Authorization: Bearer $LAZYSEC_KEY" http://SERVER:9119/v1/decisions       # what would be blocked
curl -N -H "Authorization: Bearer $LAZYSEC_KEY" http://SERVER:9119/v1/events/live  # as it happens
```

`/v1/openapi.json` describes all of it, for Swagger and similar tools.

### Modules

A module knows one kind of log and its attacks. At the first start, the worker switches on the ones it finds a use for. If the server gets something new later, its module is only suggested. Switch them in the interface, or:

```
sudo lazysec-worker modules                       # what is on, and what this server could use
sudo lazysec-worker module on nginx               # or off
```

Official modules get their own signed updates, in the same way as the worker.

You can add one of your own, only on the server itself. It is tested with its samples first, starts switched off, and only watches until you change its rules:

```
sudo lazysec-worker module add ./my-module        # a folder with module.toml, rules.toml and samples.toml
sudo lazysec-worker module remove my-module
```

### Docker

To also read the logs of your containers, on the server:

```
sudo lazysec-worker docker on                     # or off
```

Whoever may use Docker's socket can do anything on a server, so the worker never gets it. A second small service, `lazysec-docker`, does: it can only list running containers and pass on their logs, is not root, and has no network. It cannot be turned on through the API.

A module finds its containers by the name of their image, such as `nginx`. For an image of your own, name the module in a label: `lazysec.module: nginx`. With `none`, a container is never read.

- Only give this label to containers you trust: a container can write any address into its log, and so get it blocked.
- Behind a proxy, a container sees the address of the proxy. That is never blocked, but attackers are then only found if the proxy's own log is read, or if Nginx in the container knows the real address (`real_ip_header`).

### What it finds

Each rule counts towards one or more limits, which you can change in the interface. There, **Try** shows who another limit would have blocked in the last 7 days, before you save it.

| Who | Blocked after |
|---|---|
| Clear attacks, such as `/.env` | 5 in 10 minutes, or 40 in a day for slow ones |
| Tries to run code | 3 in 10 minutes |
| Different pages that do not exist | 15 in 10 minutes; 10 if asked for by the server's IP; 30 for long addresses |
| Password guesses over SSH | See the Limits tab; 40 in a day for slow ones |
| Several addresses of one network (`/24`, or IPv6 `/48`) that reach a limit together | All that attacked. For a day, each other address there that attacks is blocked at once |

Requests by the server's IP are only recognised if the Nginx log says which website was asked for, see below.

**Suspects** attacked a website and then got normal answers from it, for example they sent a form or opened several pages. Nobody is blocked for that alone: check them in the interface.

### All requests

The Monitor shows what is suspicious, and for the last hour up to 30 days also every other request: what passed, missing pages that no rule caught, and errors. You can search, sort and count them by address, website, page, rule or answer.

- Ordinary requests are not stored by lazysec. The worker reads them from your log files when you ask, also from those that were put away (`access.log.1`, `.2.gz`). So you can look back as far as your server keeps them, often 14 days.
- It never shows the part after `?`, and replaces long codes in an address with `*`.
- After 20 seconds of reading it stops and says how far it got.
- From containers, only suspicious requests can be searched.

**Not an attack?** turns a rule off for one website, and lets the visitor in again. It needs the website in the log:

### Nginx logs

Nginx's usual log does not say which website was asked for. The installation offers to add it, or later:

```
sudo lazysec-worker nginx-log on                  # shows what changes and asks; "off" undoes it
```

Your access logs then also get the port, the time a request took, and which program behind Nginx answered with which status. These stand at the end of each line, so most programs that read the usual format go on working. Nginx checks the new settings first; if it refuses them, everything stays as it was. The files as they were are kept in `/var/lib/lazysec-update/nginx-before`.

A log with a format of its own, and Nginx in a container, are not changed. Add this yourself, directly after `"$http_user_agent"` or `"$http_x_forwarded_for"`:

```
host="$host" port=$server_port time=$request_time upstream="$upstream_addr" upstream_status="$upstream_status" id=$request_id
```

### Blocking

Without it, you see what it would block. If you are not sure yet, answer no during the installation, look at `/v1/decisions` for a few days, then put `blocking = true` in `/etc/lazysec/config.toml` and restart it. It needs `nftables` (`sudo apt install nftables`).

- An attacker is blocked on every port, also those of Docker containers: for 24 hours, and a day longer each time they return, up to 7. By hand, also forever. For IPv6 the whole `/64` is blocked.
- Never blocked: the server itself, internal and Tailscale addresses, and the allowed list. Not blocked automatically: who logged in over SSH in the last 7 days, Cloudflare's servers, and search engines that prove who they are.
- It has its own firewall table, `inet lazysec`, and never touches other rules. Blocks stay while the worker is stopped or updated.

On the server, also when the worker is not running:

```
sudo lazysec-worker blocks                        # who is blocked
sudo lazysec-worker check 203.0.113.9             # what is known about it, here and at AbuseIPDB (one request)
sudo lazysec-worker unblock 203.0.113.9           # or --all
sudo lazysec-worker allow 203.0.113.9 office      # never block
sudo lazysec-worker allow home.example.com home   # never block the address of this name, looked up every 5 minutes
```

### Private ports

Under your server, **Ports** shows what the internet can reach and which service it belongs to. Make a port private, and only Tailscale and addresses you choose still reach it. It opens again after 10 minutes unless you confirm it. Read [how it works](docs/ports.md).

### Refuse attacks in Nginx, and private websites

An optional add-on can also change the settings of Nginx. It refuses clear attacks such as `/.env` at the first request, by the same rules as above, and can make websites private, so that only addresses you choose can open them. It is a separate program, and you can only add it on the server:

```
sudo lazysec-worker addon add nginx               # shows what changes and asks; "remove" undoes it
```

Rules that are set to **Block** are then refused at once where that is possible. Private websites are in the interface under your server, **Websites**. Read [what it does and changes](docs/nginx.md), [how add-ons work](docs/add-ons.md), or [how to build one](addons/README.md).

### AbuseIPDB

[AbuseIPDB](https://www.abuseipdb.com) is a public service where servers report attackers. It is off until you give the worker your own key, in the interface or on the server:

```
sudo lazysec-worker abuseipdb key                 # asks for the key; "off" removes it
```

- A visitor that attacks once is looked up there. From 25% it is blocked at once; who only asks for missing pages, from 75%. At most 200 requests a day, which you can change.
- Blocked attackers are **reported, which is public**: only the address and fixed words such as ".env files", once a day, never for SSH or shared VPN addresses. You can turn this off, and take a report back.
- The 10,000 worst addresses are blocked, renewed every day. Left out are your allowed addresses, who logged in over SSH, shared VPNs, Cloudflare and search engines. The server itself can still reach them.
- Nothing is blocked, and the list is not loaded, while the worker only watches.

### Settings

`/etc/lazysec/config.toml`, all optional. Restart after a change: `sudo systemctl restart lazysec-worker`.

```toml
blocking = true           # false if left out: only watch
name = "web-1"            # shown to the interface
port = 9119
tailscale = true          # false: only on the server itself
modules = ["nginx", "ssh"]  # only these; they can then not be switched elsewhere
keep_days = 30
updates = "on"            # "off", or "early": do not wait a day
```

## Development

This needs [Bun](https://bun.sh) 1.5 and [lazysec-modules](https://github.com/lazysec-com/lazysec-modules) next to this folder; `modules.commit` says which version of it a release contains.

```
bun run check       # types
bun run test        # parts and API
bun run modules     # the samples of all modules
bash tests/system/run.sh debian:12   # the built worker with real systemd, Nginx, SSH, firewall and updates, in containers (needs Docker)
bash tests/release.sh                # the release script, with a stand-in for GitHub; modules-release.sh does the same for the modules
./release.sh                         # the owner only: proposes the next version, and publishes it
bash build-worker.sh                 # dist/: unpack it on a server, then: sudo ./lazysec-worker/lazysec-worker install
```

Commits begin with a label, from which `release.sh` proposes the version: `feat:` for something new (0.6.0 → 0.7.0), `fix:` for a repair (0.6.1), and `docs:`, `test:`, `chore:` and so on for the rest (also 0.6.1). `feat!:`, or `BREAKING CHANGE:` in the text, is for what no longer works as before.

## The interface

A web page that runs on your own computer and talks to your workers over Tailscale. Your servers' keys stay in one file, encrypted with your password; the browser never gets them.

```
./start.sh                           # opens http://localhost:9120
```

`./start.sh --dev` follows changes in the code: the open page reloads itself.

On each server, make a key and paste the text it prints:

```
sudo lazysec-worker key add mac --block    # or --read, or --write for full access
```

| Key | May |
|---|---|
| `--read` | Only look |
| `--block` | Also block and unblock |
| `--write` | Also switch modules, change rules, limits and allowed addresses, make websites and ports private or public, and start an update |

To open it from your other devices over Tailscale, which already encrypts:

```
./start.sh --bind tailscale          # or your Tailscale address; then open http://100.64.0.1:9120
```

Public addresses are refused. Choose the first password on the computer itself.

To install it on a phone like an app, you also need a name that points to the Tailscale address of this computer, and a certificate for it:

```
./start.sh --name lazysec.example.com --cert fullchain.pem --key privkey.pem
```

Then open `https://lazysec.example.com:9120` on the phone, and choose "Add to Home Screen".

Apache 2.0. The components in `web/libs/ui` come from spartan-ng (MIT). Please report security problems privately, not in an issue.
