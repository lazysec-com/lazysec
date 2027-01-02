# Add-ons, for developers

An add-on is a separate program that may change one part of a server which the worker may not. This page explains how one is loaded, how it is separated from the worker, and how to write another. For users: [docs/add-ons.md](../docs/add-ons.md).

| | Module | Add-on |
|---|---|---|
| Contains | Patterns, only data | A program |
| Runs as | Part of the worker, without root rights | root, only for a moment |
| Can change the server | No | Its own part |
| Comes from | This project, or the owner of the server | Only this project |
| Turned on | In the interface | By a command on the server |

First ask if a module is enough. An add-on is only for something that needs rights the worker must not have.

## The parts

```
addons/nginx/
  addon.json              what it is, what it needs, and its units
  src/main.ts             the program
  src/find.ts             finds the websites; changes nothing
  src/text.ts             the only place where text for Nginx is made
  lazysec-nginx.service   when it runs, and what it may do
  lazysec-nginx.path      starts it when the worker asks, or files change
  lazysec-nginx.timer     starts it every 5 minutes
  test/
```

In the worker:

| File | Does |
|---|---|
| `packages/worker/src/addons.ts` | The list of add-ons; downloads, switches and removes them. The same for all |
| `packages/worker/src/setup.ts` | The commands `addon add` and `addon remove`, and updates |
| `packages/worker/src/websites.ts` | What the owner wants from `nginx`, and what it answered |
| `packages/worker/src/nginx-exchange.ts` | The format of both files, and their checks. Used by both programs |

The worker contains the description of each add-on (`addon.json`), but none of its code.

## How it is loaded

It is never loaded into the worker. It is a program of its own, and systemd starts it.

**Build.** `build-worker.sh` compiles each `addons/NAME/src/main.ts` into its own program and packs it with `addon.json` and its units:

```
dist/lazysec-addon-nginx-linux-x64.tar.gz
dist/lazysec-addon-nginx-linux-arm64.tar.gz
```

They are part of the same release as the worker, with the same version. Their checksums stand in the same signed `release.txt`.

**Add.** `sudo lazysec-worker addon add nginx`:

1. Looks up the name in its own fixed list, and if the server has what `needs` says.
2. Reads the newest release and checks its signature. Its version must be that of the worker.
3. Downloads the package, compares its checksum before unpacking, and runs `version`, `fits` and `preview`.
4. After a yes, copies the units to `/etc/systemd/system`, and points `current` to the version.
5. Runs it once. It must write a result with its own version. Only then its units are enabled.

```
/usr/local/lib/lazysec/
  current -> 0.9.0                     the worker
  addons/nginx/current -> 0.9.0        the add-on
  addons/nginx/0.9.0/lazysec-addon-nginx
```

**Update.** The worker's updater downloads the worker and all its add-ons before it changes anything. It switches the worker first, then each add-on. One that does not work goes back to the version before. So both must understand the files of the version just before them.

**Remove.** Its units are stopped, then `remove` takes back its changes. Only if that succeeded, it is deleted.

## How it is separated

```
 interface ── API, key with full access ──> worker (user lazysec, no root rights)
                                              │  ▲
              /var/lib/lazysec/nginx-wishes.json │  │ /var/lib/lazysec-nginx/state.json
              /var/lib/lazysec/nginx-asked       ▼  │
                                            add-on (root, started by systemd)
                                              │
                                              ▼
                                            /etc/nginx
```

1. The worker writes what the owner wants into `nginx-wishes.json`, then creates the empty file `nginx-asked`.
2. `lazysec-nginx.path` sees that file, and systemd starts the service.
3. The add-on deletes `nginx-asked` **first**. Whoever asks while it works starts it once more.
4. It reads the wishes, checks them, does its work, writes `state.json`, and stops.
5. The worker compares `done` in the result with the `number` of its wishes, and answers the interface.

So nothing with root rights listens: no port, no socket, no permanent process.

**Who may write what**

| File | Written by | Read by |
|---|---|---|
| `/var/lib/lazysec/nginx-wishes.json` | worker | add-on, which does not trust it |
| `/var/lib/lazysec-nginx/state.json` | add-on | worker, which passes on only known fields |
| `/var/lib/lazysec-nginx/known.json` | add-on | add-on only: what is in force |
| `/etc/nginx/lazysec/` | add-on | Nginx |

**What a worker that was taken over can do:** choose which of the signed rules are refused, who may open private websites, and which websites are private. It has no way to send a path, a command, or text for Nginx:

- The wishes contain only website names, addresses, names of rules, and yes or no. One wrong value, and none of them is used.
- They are read without following a link, without waiting for a pipe, and up to 1 MB.
- Error messages never repeat what was read. Otherwise a link to a secret file could show it.
- A rule must be in the signed modules that root installed. The add-on reads its pattern there, not from the wishes.
- A network larger than `/8`, or `/32` for IPv6, is not accepted as a friend.
- What is missing stays as it is. A private website opens only if the wishes say `public` for it. So a worker that lost its database opens nothing.

**What systemd forbids it:** see `lazysec-nginx.service`. Most of the system is read-only for it, and it has only the rights that `nginx -t` needs. It is still root and may write to `/etc/nginx`, so its code must stay small and easy to check.

## What every add-on must do

The worker calls the program with one word. It ends with 0 if it went well, and otherwise says why in one line.

| Command | Must |
|---|---|
| `version` | Print its version |
| `fits` | Say why it cannot work here, or nothing. Changes nothing |
| `preview` | Show what will change. Changes nothing |
| `run` | Do its work and write its result. Called by its service |
| `opens` | List what will be open to everybody once it is gone, one per line |
| `remove` | Take back everything it changed, or change nothing and say why |

Its result has at least `version`, `at` (time), `state` (`ok` or `problem`) and `text`. More fields are its own.

## Rules

1. **Only signed.** Never add a way to install an add-on from a file, an address or another key.
2. **Only on the server.** No action of the API may add, remove or replace one.
3. **No permanent process with root rights.** Use a oneshot service with a path and a timer.
4. **Believe nothing** from the worker. Check type, length and range again, even if the worker did.
5. **Write every line yourself.** Never pass on a path, a command or a piece of settings.
6. **Programs get a list of arguments,** never a shell.
7. **Show first, then ask.** `add` says exactly what will change and what will behave differently.
8. **All or nothing.** Save what was there, check the new, go back if anything fails, and say why.
9. **When in doubt, stay closed.** Missing or damaged information never opens anything.
10. **Give everything back.** After `remove`, each file is as it was, to the letter.
11. **Work without the worker.** What was set up stays in force while it is stopped.

## Write another one

1. Agree on it in an issue first: what it changes, and why a module is not enough.
2. Create `addons/NAME/` with `addon.json`, `src/main.ts` and its units. Units are called `lazysec-NAME.*`.

   | Field | Means |
   |---|---|
   | `name` | Small letters only, same as the folder |
   | `title`, `description` | Shown in the interface |
   | `needs` | A `file` and a `service` that must exist, and the `text` shown if they do not |
   | `units` | All its units. Exactly one is a `.service` |
   | `asked` | The file in `/var/lib/lazysec` that starts it |
   | `state` | Its result |

3. Add it to `ADDONS` in `packages/worker/src/addons.ts`. The commands, downloads, updates and the list in the interface then work.
4. Define the wishes and their checks in a file like `nginx-exchange.ts`. Add fixed actions to `packages/api`, only for a key with full access.
5. Add its packages to the list of files in `release.sh` and `tests/release.sh`.
6. Write its page in `docs/`: what it does, exactly what it changes, how to undo it by hand, and what it cannot do.

## Tests

```
bun test addons                                   # its parts
bash tests/system/run.sh debian:12 addon          # the real thing, in a container
```

Never try an add-on on a real server or on your own computer first. `tests/system/addon.sh` uses real systemd, real Nginx and real signatures, and shows what each add-on needs a test for:

- A wrong signature, a missing package, and no yes: nothing changes.
- Each way a change can fail, with the former state back every time.
- Hostile wishes: a link, a pipe, far too much, and wrong values.
- A worker without its database, and one that is stopped.
- An update that works, one without the add-on, and one with a broken add-on.
- `remove` gives back every file, including owner and rights.
