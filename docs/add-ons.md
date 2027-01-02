# Add-ons

The worker only reads logs and changes its own part of the firewall. An **add-on** is a second, separate program that may change one more part of your server. You get one only if you add it yourself.

| Add-on | What it does |
|---|---|
| [`nginx`](nginx.md) | Refuses clear attacks at the first request, and makes websites private |

An add-on is not a module. A module describes attacks and is only text. An add-on is a program, and can change something.

## Add, look, remove

On the server:

```
sudo lazysec-worker addon list
sudo lazysec-worker addon add nginx
sudo lazysec-worker addon remove nginx
```

`add` does this, in this order:

1. Looks if the add-on fits this server, for example if Nginx runs here.
2. Downloads it, in the same version as your worker, and checks its signature.
3. Shows which files will change and what it will do, and asks. Until you say yes, nothing is changed.
4. Turns it on. It begins to work at once. If it does not work, it is taken away again.

`remove` first takes back what the add-on changed, then deletes it. If that is not possible, it says why and leaves everything as it is. Before it asks, it lists what will be open afterwards.

In scripts, add `--yes`.

The interface shows under **Servers → your server → Modules** which add-ons a server has or could have, with the command to copy. It cannot add or remove one.

## Updates

An add-on always has the version of its worker. Both come from the same signed release and are updated together:

- If one of the files is missing or its signature is wrong, neither is updated.
- If the new worker does not run, both stay as they were.
- If only the new add-on does not work, its former version comes back and goes on working with the new worker.

What an add-on set up stays active during an update.

## Why this is safe

- **Only from us.** The worker installs an add-on only with a valid signature of the lazysec release key. There is no way to add one from elsewhere.
- **Only by you, on the server.** No API key can add, remove or replace one, not even one with full access.
- **It does not wait for messages.** It has no port and no permanently running process. systemd starts it, it does its work within seconds, and stops.
- **It does not trust the worker.** The worker can only leave a list of wishes. The add-on checks every value and decides itself what it writes.
- **You can look.** `systemctl cat lazysec-nginx` shows its limits, `journalctl -u lazysec-nginx` what it did.

An add-on runs as root, because it changes files that belong to root. If you do not want that, leave it out: everything else in lazysec works without it.

For how it is built, see [addons/README.md](../addons/README.md).
