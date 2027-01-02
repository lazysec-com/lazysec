# Private ports

Some programs on a server should not be open to the whole internet: a control panel, a database, the control port of Kubernetes. lazysec can close such a port for strangers. You find it under your server, **Ports**.

A private port can be reached:

- through Tailscale,
- from addresses that may open what is private: under **Never blocked**, press **Allow what is private** next to an address or a host name. Being on that list is not enough by itself,
- from the server itself, and from its inner networks, such as those of containers.

Everybody else gets no answer, over IPv4 and IPv6, TCP and UDP. This also works on a server that only watches, and for ports that Docker publishes.

## Close a port

1. Open **Ports** and press **Make private**. A port that is not in the list can be typed in below it.
2. Check that everything you need still works.
3. Press **Keep private** within 10 minutes. Otherwise the port opens again by itself, so a mistake cannot lock you out. The firewall counts this time itself, also if the worker stops.

On the server:

```
sudo lazysec-worker ports                        # what the internet can reach
sudo lazysec-worker allow 203.0.113.9 office --private
sudo lazysec-worker ports private 10000
sudo lazysec-worker ports confirm
sudo lazysec-worker ports public 10000
```

## Good to know

- **“Public” means that lazysec does not close it.** Another firewall, on the server or at your provider, still can.
- **These stay open:** 80 and 443, because websites are made private [in Nginx](nginx.md); DHCP; and the ports of Tailscale and WireGuard.
- **SSH can be made private too.** First make sure that you get in through Tailscale or from an address with the mark. Connections from elsewhere stop working at once.
- Only network interfaces that lead to the internet are closed: those with a default route or a public address.
- After a restart of the server, the ports are closed as soon as the worker has started. For a few seconds before that they can be open, so keep a password on everything.
- An address is not a person. Everybody behind the same address gets in.

## How it works

The worker has a firewall table of its own, `inet lazysec_ports`. It never changes the rules of other programs. Every 15 seconds it checks that the table is as it should be. If the worker stops, the table stays. To see it: `sudo nft list table inet lazysec_ports`.

The list shows the service behind each port. The worker learns that from `ss --cgroup`, without the right to look into other programs.

## If something does not work

| Problem | What to do |
|---|---|
| I cannot reach a private port | Use Tailscale, or allow your address with the mark. An address that changes: allow its host name |
| I locked myself out | Wait 10 minutes if you have not confirmed it. Otherwise use the console of your provider: `sudo lazysec-worker ports public 22` |
| The worker does not run, and I want all ports open | `sudo nft delete table inet lazysec_ports` |
| `PROBLEM: the private ports are not closed now` | `journalctl -u lazysec-worker` says why |
