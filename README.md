# lazysec

*Security for developers who'd rather be building.*

See what is happening on your servers in real time, understand it in plain words, and block it.

> **Early work.** There is only the worker so far, and it **only watches**: it shows what it would block. The interface, blocking and one-command install come next.

## The worker

`lazysec-worker` runs on a Linux server. It reads logs (now Nginx and SSH), finds attacks with the rules from [lazysec-modules](https://github.com/lazysec-com/lazysec-modules), remembers them in a small database and answers over an HTTP API.

- It runs as its own user without root rights, and can only read logs.
- The API listens on the server itself and on its Tailscale address. It cannot be opened to the internet.
- Every request needs a key. Keys have a name and may only read, or also change things.
- Secrets in web addresses (the part after `?`) are never stored, and nothing leaves the server.

### Try it

Needs Ubuntu 22.04 or newer, or Debian 12 or newer. On your computer, with [Bun](https://bun.sh) 1.5 and both repositories next to each other:

```
bun install --frozen-lockfile
bash build-worker.sh linux-x64        # or linux-arm64
scp -r dist/lazysec-worker-linux-x64 install ../lazysec-modules SERVER:lazysec-try/
```

On the server:

```
cd lazysec-try
sudo bash install/from-files.sh ./lazysec-worker-linux-x64 ./lazysec-modules
sudo lazysec-worker key add laptop --write
```

`sudo bash install/from-files.sh remove` removes everything again.

### Use the API

Open `http.rest` in your editor, or:

```
curl -H "Authorization: Bearer $LAZYSEC_KEY" http://SERVER:9119/v1/decisions       # what would be blocked
curl -N -H "Authorization: Bearer $LAZYSEC_KEY" http://SERVER:9119/v1/events/live  # as it happens
```

`/v1/openapi.json` describes all of it, for Swagger and similar tools.

### Settings

`/etc/lazysec/config.toml`, all optional. Restart after a change: `sudo systemctl restart lazysec-worker`.

```toml
name = "web-1"            # shown to the interface
port = 9119
tailscale = true          # false: only on the server itself
modules = ["nginx", "ssh"]  # all installed ones if left out
keep_days = 30
```

## Development

```
bun run check       # types
bun run test        # parts and API
bun run modules     # the samples of all modules
bash tests/system/run.sh debian:12   # the built worker with real systemd, Nginx and SSH, in a container (needs Docker)
```

Apache 2.0. Please report security problems privately, not in an issue.
