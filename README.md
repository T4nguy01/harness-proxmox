# Proxmox for Harness Maxxing

See your Proxmox VE servers on one page: machines, backups, storage, alerts. Add your own servers from the page, with no file to edit. It is a page for [Harness Maxxing](https://harness-maxxing.com), in English and French, light and dark.

![Proxmox page](docs/cover.png)

## What it does

- **Several servers**, each a single node or a cluster. A server that is down does not block the others.
- **Overview**: running machines, free memory, machines without a scheduled backup, alerts sorted by severity.
- **Machines, Backups, Storage, Activity, System** tabs. A value the token cannot read is shown as "not readable", never as "none".
- **Guided setup**: the page gives the commands to create a token, tests the connection step by step (address, certificate, token, permissions) and says what is wrong.
- **Optional control**, off by default (see below).
- **Dashboard card** (folder `proxmox-carte`, optional, installed by hand): sums up the last reading.

| Overview | Machines |
|---|---|
| ![Overview](docs/overview-light.png) | ![Machines](docs/machines-dark.png) |

## Requirements

- Harness Maxxing with page extensions. Python standard library only, nothing to install.
- Proxmox VE, tested on 8.4 and 9.3, reachable from the Harness server (port 8006 by default).
- One API token per server.

## Install

Install it from the Community page: this adds the page (folder `proxmox`), not the dashboard card. By hand:

`<workspace>` is your Harness workspace folder, the one that holds `tasks.json`.

```bash
git clone https://github.com/T4nguy01/harness-proxmox /tmp/harness-proxmox
cp -r /tmp/harness-proxmox/proxmox <workspace>/extensions/proxmox
cp -r /tmp/harness-proxmox/proxmox-carte <workspace>/extensions/proxmox-carte   # optional card
```

Then open **Settings → Pages → Rescan**. Keep the folder names: the card reads the state of the page.

## Add a server

1. In the shell of your Proxmox server, create a read-only token (the page shows these commands too):

   ```bash
   pveum user add harness@pve
   pveum acl modify / --users harness@pve --roles PVEAuditor
   pveum user token add harness@pve read --privsep 0
   ```

2. Open the Proxmox page, choose **Add a server**, and type its name, address, port and token.
3. Check the certificate. It is always verified. Either your server has a certificate signed by a known authority, or you accept its own certificate by its SHA-256 fingerprint, after comparing it with the one shown on the server:

   ```bash
   openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -fingerprint -sha256
   ```

   If you installed your own certificate, use `pveproxy-ssl.pem` in the same folder.

You can edit, test or remove a server at any time. Removing it from the page changes nothing on Proxmox: its tokens stay valid there until you delete them (see Remove).

A token is tied to the address of its server. If you change the address or the port, the page asks for the tokens again, so that an old token is never sent to a new address. They are kept only when the server is identified by the same accepted certificate fingerprint before and after.

If you run the commands again, "already exists" is harmless. To get a new secret, remove the old token first: `pveum user token remove harness@pve read`.

## Control (optional)

A server is read-only until you add a second token **and** turn control on for that server. The page gives the commands for two levels: *essential* (everyday actions) and *full*. You turn control on in the **Servers** tab, by typing the name of the server. To change level later, use `pveum role modify HarnessControl --privs "..."`.

With control on, the page can run 41 actions:

- **Machines**: start, shut down, restart, force stop, reset, pause, suspend to disk, resume, clone, move to another host, turn into a template, edit settings, disks and drive image, create, delete.
- **Backups and snapshots**: create, restore, protect, delete; schedule, edit, pause, run now.
- **Server**: start or stop all machines, restart or power off the server, act on a service, look for updates (nothing is installed), download an image from an address you give, download a container template, stop a running task.

Nothing runs without you. Each action first shows what it will do and waits for your confirmation. The server side prepares the action, checks the values and the permissions, and gives a single-use ticket that expires: a click cannot skip that step. The most serious actions also ask you to type the name (or number) of the machine, or the name of the server. They include deleting, replacing or rolling back, moving a disk, turning off the protection of a machine or a backup, and pausing or narrowing a backup schedule. Each one is written to a log on your server.

**Some actions cannot be undone**: deleting a machine, a backup or a snapshot, going back to a snapshot, replacing a machine with a backup. Have a backup outside the server.

## Data and privacy

- Requests go from your Harness server to the Proxmox servers you add, over HTTPS. Nothing is sent anywhere else: no analytics, no third party.
- Tokens are stored in **Settings → Keys** (`PVE_TOKEN_<ID>`, `PVE_CONTROL_<ID>`). They are never sent back to the browser, written in the log or kept in the extension folder. The token is sent only after the certificate is verified.
- Servers, last reading and action log are kept in the state folder of the extension, on your server.
- Changing the address or the certificate of a server turns its control off.
- Listing backup files needs a right that a PVEAuditor token does not have (`VM.Backup` or `Datastore.Allocate`). Without it the page says so instead of showing an empty list.

## Limits

- The write actions were tested on a simulated Proxmox, not on real machines. Start with a machine you can lose.
- Clusters were tested on a simulation too.
- With a PVEAuditor token, Proxmox may hide some values (pending updates, USB devices, guest agent). The page says so.
- Data is read when the page is open and older than 5 minutes; disks, network and certificates every 30 minutes. The card makes no request: it shows the last reading of the page.
- 20 servers at most. The screen and terminal buttons open the Proxmox interface, where you sign in yourself.

## Remove

1. Remove your servers on the page, or delete the `PVE_TOKEN_*` and `PVE_CONTROL_*` keys in **Settings → Keys**.
2. Delete `<workspace>/extensions/proxmox` and `proxmox-carte`, then rescan. The state folder is `/var/lib/claude-maxxing/extensions/proxmox` on a server install, or `extensions/proxmox` inside the state folder of your installation (by default `~/.harness-maxxing/state`).
3. On Proxmox, delete the accounts, which cancels their tokens: `pveum user delete harness@pve`. If you turned control on, also run `pveum user delete harness-control@pve` and `pveum role delete HarnessControl`.

## Development

```bash
python3 -I tests/test_control.py
python3 -I tests/test_collect.py
python3 -I tests/test_card.py
python3 -I tests/bench.py 8899    # page with two simulated servers; add "empty" for a first start
```

MIT license, see [LICENSE](LICENSE).
