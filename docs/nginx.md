# The add-on `nginx`

It does two things, which you can use apart. Both are off after you add it.

- **Refuse clear attacks:** a request such as `/.env` gets "403" at once, from any address. Without it, Nginx answers an attacker until it is blocked in the firewall.
- **Private websites:** only addresses that you choose can open them. Everybody else gets "403".

Nginx does the refusing itself. If lazysec stops, private websites stay private.

```
sudo lazysec-worker addon add nginx
```

It needs Nginx 1.18 or newer on the server itself, as the systemd service `nginx`. Nginx in a container cannot be changed from here. [How add-ons work](add-ons.md)

## Refuse clear attacks

In the interface: **Servers → your server → Websites**.

1. Press **Last 7 days**. It shows which requests would have been refused, and if any of them got a normal answer. If one of those is not an attack, leave its rule out.
2. Press **Turn on**.

Refused are only requests whose address alone shows the attack:

| Rule | Example |
|---|---|
| `web-env` | `/.env` |
| `web-git` | `/.git/config` |
| `web-secrets` | Keys and passwords |
| `web-system-files` | `/?x=../../etc/passwd` |
| `web-code` | Tries to run code |
| `web-devices` | Pages of routers and server hardware |

- Tricks such as `/%2eenv`, `//.env` and `/a/../.env` are refused too. An address that is encoded twice, such as `/%252eenv`, is not: Nginx looks for a file with exactly that name.
- Each rule can be left out, under **Which attacks**. A rule that you turned off or set to "only watch" under **Rules** is not refused either.
- **Not an attack?** in the Monitor turns a rule off for one website. That also counts here.
- Rules from modules of your own are never refused here.
- A refused request is still in the log, and still counts towards a block.

## Private websites

1. **Choose who may open them.** Under **Never blocked**, press **Allow private websites** next to an address. Being on that list is not enough by itself. A host name works too: its address is looked up every 5 minutes.
2. **Make a website private** under **Websites**.

Or on the server:

```
sudo lazysec-worker allow 203.0.113.9 office --private
sudo lazysec-worker allow home.example.com home --private
sudo lazysec-worker sites                               # which are private
sudo lazysec-worker site private team.example.com       # or public
```

- All names of a website belong together: `example.com` and `www.example.com` in one `server { }` are private together. Websites are listed by their first name.
- Certificates can still be renewed: `/.well-known/acme-challenge/` stays open for the files of Let's Encrypt.
- **New websites** can begin as private: tick the box below the list. Then a website is private from the moment Nginx first knows it.
- If a website has its own `allow` and `deny`, they stay and count as well.
- The server's own address is not allowed by itself. If a program on the server opens one of its private websites by name, allow that address too.

It refuses to make a website private if:

- **Nobody could open it**, because no address is chosen yet.
- **Most visitors come through a proxy**, such as Cloudflare. Nginx then sees only the proxy's address. If you set `real_ip_header` correctly, this does not apply. The list of requests needs the website in the log for this check: `sudo lazysec-worker nginx-log on`.
- **A control panel writes the settings of Nginx**: cPanel, Plesk, Hestia, CyberPanel, DirectAdmin, aaPanel, CloudPanel or ISPConfig. It could remove the protection at any time. Refusing attacks works there.
- **Its file can be changed by others than root.**
- **Nginx has no `geo` part**, as in the package `nginx-light` of Ubuntu 22.04. `sudo apt install nginx-core` helps.

## What it changes

Two files of its own, which only root can read:

| File | Contains |
|---|---|
| `/etc/nginx/lazysec/http.conf` | What counts as an attack, which websites are private, and who may open them |
| `/etc/nginx/lazysec/server.conf` | One line that refuses |

And one line in files that you already have:

| Where | Line |
|---|---|
| In `http { }`, usually in `nginx.conf` | `include /etc/nginx/lazysec/http.conf;` |
| In each `server { }`, at the beginning | `include /etc/nginx/lazysec/server.conf;` |

Nothing else in your files is touched: no other line, no comment, no owner, no rights. Nginx can only refuse inside a `server { }`, so each website needs the line.

For a private website with refusing turned on, `http.conf` looks like this, shortened:

```
map $server_name $lazysec_closed {
    default 0;
    "team.example.com" 1;
}
geo $lazysec_friend {
    default 0;
    203.0.113.9 1;
}
map $uri $lazysec_a0 {
    default 0;
    "~*..." 1;
}
```

and `server.conf` like this:

```
if ($lazysec_refuse) { return 403 $lazysec_nothing; }
```

`$lazysec_nothing` is empty on purpose. With it, Nginx answers at once and does not use an `error_page` of the website, which could show something.

### How each change is made

1. The files as they are now are saved in `/var/lib/lazysec-nginx/before`.
2. The new ones are written.
3. Nginx checks them: `nginx -t`.
4. Nginx is reloaded.
5. It looks if Nginx really started new processes. Nginx can accept new settings and quietly go on with the old ones, for example if a port is taken.

If step 3, 4 or 5 fails, the files become what they were, and the interface says why.

A reload also activates other changes that you saved but did not load yet. So it is only done when you choose something, when there are new rules, or when the line is missing from a website that is already in use. A new website alone causes no reload.

### It keeps looking

When something in `/etc/nginx` changes, and every 5 minutes, it looks if each website still has the line. If it is missing, it puts it back, and the interface says for which website and when. Until then, that website was open if somebody reloaded Nginx in between.

### Its folders

| Folder | Contains |
|---|---|
| `/usr/local/lib/lazysec/addons/nginx/` | The program |
| `/etc/systemd/system/lazysec-nginx.*` | When it starts, and what it may do |
| `/var/lib/lazysec-nginx/` | What is in force, the result of the last run, and the files before the last change |

## If something is wrong

| Question | Answer |
|---|---|
| What did it do? | `journalctl -u lazysec-nginx -n 50` |
| Run it now | `sudo systemctl start lazysec-nginx` |
| I cannot open my private website | `sudo lazysec-worker sites` shows how many addresses may. Look for yours in the log of the website, then allow it with `--private` |
| I cannot use the interface | It does not go through Nginx, so a private website never locks you out of it. On the server, all commands above work too |
| A normal visitor gets 403 | In the Monitor, press **Not an attack?** next to the request |
| "finds a mistake in …" | The settings of Nginx were already broken. `sudo nginx -t` shows where. Repair it, then it continues by itself |
| Undo everything | `sudo lazysec-worker addon remove nginx` |

**By hand, without lazysec:** delete the lines that `grep -rn lazysec /etc/nginx` finds in your own files, then `/etc/nginx/lazysec`, and run `sudo nginx -t && sudo systemctl reload nginx`. Stop the add-on first, or it puts the lines back: `sudo systemctl disable --now lazysec-nginx.path lazysec-nginx.timer`.

`addon remove` makes every private website public, and lists them before it asks.

## What it cannot do

- **It protects only what goes through Nginx.** A program that listens on its own public port stays open there.
- **An address is not a person.** Everybody in the same office, or behind the same shared address, can open a private website. Use a login as well for anything important.
- **Who has a key with full access can make a website public**, and so could somebody who took over the worker. They cannot write anything else into Nginx: see [how it is separated](../addons/README.md#how-it-is-separated).
