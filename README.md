# Mikrotik Command Center

A self-contained NOC console for a MikroTik network: a **RouterOS 7** router and a **SwOS** switch.

- **Live telemetry**: throughput, CPU, memory, temperature, every interface, and every port of every switch.
- **A topology map**: the router, your switches (chained ones too) and access points, each device on the port it's plugged into, with each link's live rate and state.
- **A live traffic map**: who on your LAN is talking to whom on the Internet, at what rate, animated as it happens.
- **Device-to-device traffic**: which devices inside your network talk to each other (backups to the NAS, casting, printing, IoT to Home Assistant), and an honest account of what the router can and can't see.
- **Threat detection**: port scans, brute force, router login guessing, floods, worm-like spreading, blocklisted addresses, unusual uploads, new devices, link failures.
- **Device identification**: what each device is (an iPhone, a Brother printer, a Wyze camera, an ESP32 smart plug), with the evidence, so a new device is recognisable the moment it joins.
- **Interactive responses**: block an address, quarantine a host, drop its connections, disable a port. Each one is shown as the exact router change, applied only when you confirm, logged, and undoable.
- **Plex, and whether anyone else can reach it**: active streams, who's connected to it right now (and from where), and the router-side checks (port forward, DDNS, Back to Home VPN) that tell you why remote access broke before Plex itself even answers.

It's one Python program with no dependencies (standard library only) and a plain-JavaScript web console. There are no CDNs, no cloud and no accounts. It never makes outbound calls except to your own router and switch, and to two databases you can choose to download from Setup.

```
python mcc.py --demo     # try it now: a simulated router, switch and network with scripted incidents
python mcc.py            # the real thing: then connect your router from Setup
```

The console opens at <http://127.0.0.1:8840/>. It needs Python 3.8+ and a current Chrome, Edge, Firefox or Safari.

---

## Running it on a Debian VM (a service)

On Debian 12/13 or Ubuntu, as a user with sudo:

```
git clone -b main https://github.com/yaazer/Mikrotik-Command-Center-Project.git
cd Mikrotik-Command-Center-Project
sudo ./deploy/install-debian.sh
```

It prints the console URL, `http://<vm-ip>:8840/?token=…`. Open it from your desktop; the token sets a cookie, so bookmark the URL once.

| What | Where |
|---|---|
| Program | `/opt/mcc`: root-owned, read-only to the service |
| Data | `/var/lib/mcc`: config, threats, actions, ignore rules, geolocation DB |
| Settings | `/etc/mcc/mcc.env` (root-only): bind address, port, access token, optional passwords |
| Service | `systemctl status mcc` · `journalctl -u mcc -f` · runs as the unprivileged user `mcc`, sandboxed by systemd |
| Update | `git pull && sudo ./deploy/install-debian.sh`: code replaced, data and settings kept |

**Ports to allow** if the VM has a firewall: 8840/tcp (console) from your desktop, and 2055/udp (flows) and 5514/udp (syslog) from the router. The installer opens these automatically when `ufw` is active.

**Reconnecting after a reboot.** MCC keeps passwords in memory only, so after a restart you'd enter them again in Setup. To have the service reconnect on its own:
1. Connect once from Setup; that saves the address and user.
2. Put the password in `/etc/mcc/mcc.env` (`MCC_ROUTER_PASSWORD=…`, `MCC_SWITCH_PASSWORD=…`, `MCC_QBT_PASSWORD=…`). The file is root-only. `MCC_SWITCH_PASSWORD` is used for every switch; if your switches have different passwords, set `MCC_SWITCH_PASSWORD_SW2=…` (by the id Setup shows) for that one.
3. Run `systemctl restart mcc`.

MCC itself still never writes a password. Use a dedicated, limited RouterOS user for this. A wrong password is tried once, not retried, so the account doesn't get locked.

**Moving from a PC to the VM.**
- **Data:** copy the PC's `data` folder next to `mcc.py` before running the installer, and the first install imports it (threat history, ignore rules, known devices, geolocation database).
- **Telemetry:** in the VM's console open **Setup › Telemetry** and approve the plan again. That points flow export and syslog at the VM, and offers (unticked) to remove the router's old flow export to the PC.
- **The PC:** stop the copy running there.

## The demo

`--demo` starts a simulated RB5009 and two SwOS switches: a CRS309 on the router, and an office CSS610 behind the CRS309 (with a PC and a VoIP phone), all on a small LAN:
- a NAS, a workstation, a TV, a gaming PC, cameras, a homelab with an SSH port forward;
- an IoT VLAN (a smart plug and a thermostat talking to Home Assistant), and devices using each other: backups to the NAS, Plex, casting, printing, a camera recorded by Home Assistant. The router's switch chip forwards between its ports in hardware, as an RB5009's does, so the LAN page shows that traffic only after you approve the two LAN items in Setup;
- a repeating script of incidents: SSH brute force, router login guessing, a port scan, a camera that starts spreading like a worm, a beacon to a blocklisted server, a new device (in turn: an ESP32 smart plug, a Galaxy phone, an iPhone with a private address, a Wyze camera), a link flap, a large upload, and an IRC connection.

The simulated router behaves like the real one:
- **Your responses take effect:** a blocked attacker stops, a quarantined host goes quiet, a disabled port drops.
- **Telemetry only flows after you approve it:** the router sends flow and syslog data only once you've approved the setup plan.

`--speed 3` runs the incident script faster. Demo data goes to `data/demo/` and is wiped on each run.

## Connecting your network

### 1. Give MCC its own RouterOS user (recommended)

```
/user group add name=mcc policy=read,write,test,api,rest-api,!local,!telnet,!ssh,!ftp,!reboot,!policy,!password,!sniff,!sensitive,!romon
/user add name=mcc group=mcc password="<long random>" address=<this PC's IP>/32
/ip service set www-ssl disabled=no
```

The REST API needs the `www-ssl` service (HTTPS, with a certificate) or `www` (HTTP; use it only on a LAN you trust). Locking the user to this PC's address limits the damage if the password leaks.

### 2. Connect from Setup

Enter the router's address, user and password.
- **Credentials stay in memory only.** They are never written to disk, so after a restart you enter the password again.
- **The certificate is pinned on first connect** (trust on first use). From then on, MCC refuses to talk to the router if its certificate changes. Compare the fingerprint with `/certificate print` on the router.

Switches are optional. Add each one in **Setup › Switches** with its address and user. (SwOS's default user is `admin` with an empty password.)

### 3. Approve telemetry (optional, recommended)

Even with no router changes, MCC works from the REST API alone:
- live per-connection traffic from the connection table;
- the router's in-memory log, for login failures;
- interfaces, health and devices.

**Setup › Review the router changes MCC needs** reads the router and shows the exact commands for four telemetry additions, and two more for seeing traffic between devices. Each is shown as a terminal command and as the REST call:

| Item | What it adds | Why |
|---|---|---|
| Traffic Flow export | `/ip traffic-flow set enabled=yes …` + a target pointing at this PC (IPFIX, UDP 2055) | Full per-flow accounting; catches scans of closed ports |
| Syslog to MCC | a `remote` logging action + rules for `firewall`, `critical`, `interface` (UDP 5514) | Real-time scan, login and link events |
| Log inbound attempts | two non-blocking `action=log` filter rules (`MCC-IN`, `MCC-FWD`), rate-limited | See every attempt from the Internet, whatever your later rules do |
| Drop rules | raw `drop` for `mcc-blocked`, forward `drop` for `mcc-quarantine` | Makes MCC's lists work; both start empty |
| See traffic between devices on the same network *(optional, unticked)* | `/interface bridge settings set use-ip-firewall=yes` | Device-to-device traffic within one network reaches connection tracking; see [the LAN page](#device-to-device-the-lan-page) for the cost |
| Also see what the switch chip forwards in hardware *(optional, unticked)* | `/interface bridge port set [find interface=…] hw=no` for each hardware-offloaded port | The only way to see traffic between ports the switch chip forwards itself; costs CPU at high LAN rates |

Choose the items you want and approve. MCC applies the plan you looked at, never a fresh one, and refuses a plan older than 10 minutes. Everything it adds carries an `mcc:` comment or the `mcc` name.

**Plan removal of everything MCC added** works the same way: it shows the exact removals and runs only after you approve.

## How responses work

1. **A threat suggests responses.** For example, *Block 203.0.113.9 for 24 h*. You can also start one from any host (click it on the map or in a table) or from the command palette (`Ctrl+K`, then type an IP).
2. **MCC prepares a proposal.** It reads the router and shows exactly what will change, for example:
   ```
   /ip firewall address-list add list=mcc-blocked address=203.0.113.9 timeout=1d comment="mcc: Port scan … (A0007)"
   ```
   It also shows any one-time prerequisites and warnings. **Nothing has changed yet.**
3. **Confirm** runs those calls in order. **Don't do it** discards the proposal.
4. **Undo** is available on the result screen and in **Actions**. A dropped connection can't be restored; the proposal tells you that up front.

Every proposal, confirmation, failure, undo and dismissal is appended to `data/actions.jsonl`.

### Safety rails

MCC refuses to block or quarantine:
- the router's own addresses;
- your Internet gateway;
- the machine MCC runs on;
- anything in **Settings › Never block** (put your VPN, DNS servers and so on there).

Disabling the WAN interface warns that the whole network goes offline. Disabling the interface MCC reaches the router through requires an extra acknowledgement.

Blocks and quarantines also drop the address's open connections. Without that, connections that are already fast-tracked would keep going.

### Detection rules

| Rule | Fires when (defaults, all adjustable in Settings) | Suggested response |
|---|---|---|
| Port scan | one outside address probes ≥ 15 ports in 60 s | block |
| Network sweep | one address probes ≥ 10 of your hosts on one port | block |
| Service brute force | ≥ 20 new connections to SSH/RDP/Winbox/SMB/… in 60 s | block (or quarantine a LAN source) |
| Router login failures | ≥ 5 failed router logins in 5 min | block |
| Flood | ≥ 5000 pps in a flow, or ≥ 300 logged packets/min | block |
| Blocklisted address | traffic to/from `data/blocklist.txt` | block, quarantine the LAN host, drop connections |
| Host fan-out | a LAN host contacts ≥ 150 Internet addresses/min | quarantine, drop connections |
| Worm-like spreading | ≥ 30 destinations/min on 23/25/445/2323/3389 | quarantine |
| Suspicious outbound port | a LAN host connects out on 23, 4444, 6667, 9001, … | block peer / quarantine |
| Unusual upload | ≥ 50 Mb/s and ≥ 4× the host's normal rate, for 2 min | drop connections / quarantine |
| VPN leak | a firewall rule logged with the `VPN-LEAK` prefix (your VPN kill switch) catches a device; prefixes in Settings | drop connections / quarantine |
| VPN leak (got through) | a device on the VPN page's *Must use the VPN* list leaves by another interface | drop connections / quarantine |
| VPN tunnel down | a tunnel interface stops running, or WireGuard has no handshake for 5 min | — |
| New device | a MAC never seen before (the first run is the baseline); the alert says what the device appears to be, and sharpens that as its traffic arrives | quarantine, or mark known |
| Link down | a router or switch port that was up loses link | — |
| Router CPU / temperature | ≥ 90 % for 30 s / ≥ 75 °C | — |

**VPN leaks.** Give your kill-switch rule a log prefix, and every hit becomes a *VPN leak* threat for the device it caught, with the interface it tried to use:

```
/ip firewall filter set [find comment="Kill-switch: .42 must never use Bell"] log=yes log-prefix=VPN-LEAK
```

MCC sees the hit through syslog (approve *Syslog to MCC* in Setup) or the router's own log. Other prefixes can be added in **Settings › Detection thresholds › VPN leak log prefixes**.

A threat is keyed by rule and subject, so a ten-minute scan is one threat whose count and evidence grow, not a thousand alerts.

A threat's status moves through `open`, `acknowledged`, `mitigated`, `quiet` (no activity for 10 min) and `resolved`.

If a mitigated threat shows activity again **after a two-minute grace period**, it reopens marked *came back after mitigation*. The grace period covers flow records that describe traffic from before the block, which arrive up to a minute late.

### Acknowledging and ignoring

- **Acknowledge** means "I've seen it". The threat stays in the Active list and keeps counting, but it no longer raises the threat level.
- **Ignore…** is for a *confirmed false positive*. You choose how far the ignore reaches:
  - **just this alert**: the same rule and the same case, for example *this host on port 6667*;
  - **this rule for this address or network**: any port, any target;
  - **every rule for this address**: only for hosts you fully trust.

  You also choose how long (24 hours, 7 days, 30 days or forever) and give a reason.
- **After you ignore something:** matching events still increment the rule's *silenced* counter, but they raise no threat, toast or threat level, and don't mark the host on the map.
- **Threats › Ignore list:** shows every rule with its reason, what it has silenced and its expiry. Rules can also be added there by hand. *Remove* makes MCC alert again the next time it happens.
- **Storage:** rules are kept in `data/ignore.json`. Every addition, removal and expiry is appended to `data/ignore.log.jsonl`.
- **Ignoring never changes the router.**

**Group by level and bulk actions.** New-device alerts (currently the only low-severity rule) tend to pile up when you set up a batch of devices at once. Tick **Group by level** on the Threats page to bundle threats under one header per severity. The **low** group's header gets its own **Acknowledge**, **Resolve** and **Ignore…** buttons that act on every eligible threat in it at once — nothing high, medium or critical is ever touched by a bulk action, even if a threat's severity climbs between the page rendering and the click. A new-device alert fires once per MAC, ever (it's remembered in `data/devices.json`), so it never recurs and bulk **Resolve** is normally all you need. Bulk **Ignore** instead creates one ordinary *just this alert* ignore rule per threat, listed in Threats › Ignore list like any other — reach for it only for a rule that can actually recur, since each rule is permanent by default and a batch of them adds up.

**Blocklist:** put a list you trust in `data/blocklist.txt`, one IP or CIDR per line, with `#` or `;` comments. Spamhaus DROP and FireHOL level1 both work. The file is re-read whenever it changes.

## The Advisor: what to improve

Threats tell you what is happening. **Advisor** tells you what to change so it matters less, and what would make the network run better. MCC reads the router's configuration and its own measurements every few minutes, and lists *findings*: a security weakness or a traffic problem, with the evidence, why it matters, and either a fix MCC can apply or exact steps to do it yourself.

Nothing is applied for you. A fix goes through the same path as every other response: MCC shows the exact commands, you confirm, it is logged in Actions, and **Undo** puts the old values back. Findings you don't want can be snoozed for 30 days or set aside ("Not for me") and brought back from the same page.

| Finding | Why | Fix |
|---|---|---|
| UPnP is on | Any device can open Internet-facing ports on its own | Turn it off |
| Telnet, FTP, plain API or plain web (`www`) is on | They send the router password in clear text | Turn the service off |
| SSH without strong crypto | Older, weaker ciphers are still offered | Require strong crypto |
| A RouterOS update is waiting | Updates fix known holes | Steps only: MCC doesn't install updates |
| Nothing drops Internet traffic on the router's input chain | Every service on the router can be tried from outside | Steps only (a wrong input rule locks you out, and REST has no safe mode); meanwhile *limit* Winbox/SSH/HTTPS to your own networks |
| FastTrack is off and the CPU is busy | Every packet goes the long way through the firewall | Turn FastTrack on (the proposal says what it hides from queues and from MCC's own traffic view) |
| A port is dropping packets, flapping, or settled at 10 Mbps / half duplex | Almost always the cable | Steps only |
| One device is using most of a busy line | Everything else slows while it runs | Who and how much, with a button to open the device |
| No smart queue on the Internet link | A full line makes calls and pages stall (bufferbloat) | SQM: an fq-codel queue held just under your line speed |

**Rules MCC keeps:**
- **It never cuts its own access.** The service MCC is connected through (HTTP or HTTPS) is explained, not offered for shutdown: reconnect over HTTPS first, then the plain one can go.
- **Settings it changes are remembered.** At the moment you confirm, MCC records the old value (and re-checks that the router still has the value it showed you; if someone changed it meanwhile, nothing is applied). Undo restores it. A setting can't carry an `mcc:` tag, so for those, Undo is the way back.
- **What it creates is tagged** (`mcc:` comments, queue types named `mcc-…`), so Setup › *Remove everything MCC added* finds it.
- **Fixes know about each other.** FastTrack skips queues, so SQM can't work while FastTrack is on: the SQM proposal turns it off in the same list of changes and says what that costs; Undo turns it back on.
- **SQM asks for your line speed** (pre-filled from Settings, or marked as an estimate from recent traffic) and shapes to a percentage of it, 95% by default.

Link problems (errors, flapping) are judged on what is *new* since the last check, so a port with an old error count doesn't nag; the finding stays for 30 minutes after the last new error. A threat card for a brute-force, scan, sweep or router-login detection gets a **Harden against this…** button that jumps to the matching finding.

**Is my Internet healthy?** pings from the router itself: your gateway, two Internet addresses, and a name lookup, then says where the problem is: the cable or modem, your ISP, DNS, or a link that is up but struggling. It changes nothing. It needs the `test` policy on MCC's RouterOS user (included in the group command above; add it to an existing one with `/user group set mcc policy=+test`).

## Where traffic goes: the globe

The Overview's live traffic panel switches between **Globe** and **Flow map**. The Traffic page shows both, plus a table by country.

On the globe:
- **Arcs:** each located Internet peer is joined to your router's location by a great-circle arc.
- **Particles** flow along each arc at the live rate: toward home for downloads, away for uploads, red for threats. Dashed arcs are blocked peers.
- **Merged places:** peers at the same place are merged; click one to list them, or to open the host when there's only one.
- **Controls:** drag to spin, scroll to zoom, double-click (or ⌂) to centre on home.

Locations come from a **local** MaxMind-format (`.mmdb`) database. Your traffic's addresses are never sent anywhere.
- **Download from Setup:** **Setup › Geolocation** can download the free **DB-IP Lite** database (CC BY 4.0, no account). MCC contacts `download.db-ip.com` only when you click that button.
  - **Country Lite** (≈4 MB) places peers at the middle of their country.
  - **City Lite** (≈60 MB) places them at the city.

  DB-IP updates both monthly; download again to refresh.
- **Bring your own:** any other `.mmdb` works too (MaxMind GeoLite2, IPinfo). Drop it in `data/geo/` or give its path.
- **Home** (where arcs start) is found by looking up the router's public address. If you're behind CGNAT, or want it exact, set latitude and longitude in Setup.

The globe's coastlines and land come from Natural Earth (public domain), bundled in `mcc/web/world.js` (43 KB). To regenerate it, run `tools/build_world.py`.

## Traffic types

Every conversation is classified into one of these types:
- video & music streaming;
- BitTorrent/P2P;
- gaming;
- voice & video calls;
- social & messaging;
- cloud storage & backup;
- software updates;
- smart home/IoT;
- VPN & remote access;
- email;
- web;
- DNS & time;
- other.

**Where you see them:**
- **Colour by type:** the globe and the flow map colour links, places and particles by type. The **Type / Direction** switch on each live panel changes that back to download/upload colours.
- **Focus a type:** click a type in the legend or the **Traffic types** panel. It's highlighted everywhere, and the Conversations table shows only that type.
- **Per row:** Conversations gets a Type column (hover it to see why a row was classified that way), host and peer rows get a type dot, and the host drawer breaks a host's traffic down by type.

**How a type is decided** (`mcc/classify.py`):
1. **The name your device looked up**, from the router's DNS cache. MCC follows the cache's CNAME chains, so an address MCC only sees as `d1.cloudfront.net` still counts as Netflix if your device looked up `www.netflix.com` to get there. For example, `*.nflxvideo.net` and `*.googlevideo.com` are streaming, and `*.steamcontent.com` is gaming. A name must be the listed domain or a subdomain of it, so a lookalike such as `netflix.com.evil.example` doesn't count.
2. **Well-known ports:**
   - 6881–6999 and 51413: BitTorrent;
   - 3074: Xbox Live;
   - 8801: Zoom;
   - 993: IMAPS;
   - 51820: WireGuard;
   - and so on.
3. **A pattern:** a LAN host talking to many unnamed peers on random high ports is running P2P. BitTorrent picks random ports, so ports alone miss most of it.
4. **Fallback:** anything else on 80/443 is web, and the rest is "other".

This is an informed guess from names and ports, not deep packet inspection. A CDN that serves several services shows as whatever its name says, and encrypted traffic to an unrecognised name is "web". Each type keeps the same colour in every theme.

## Device to device: the LAN page

The **LAN** page shows traffic between devices inside your network: who serves what to whom.

- **The map:** servers on the left (they answer connections: a NAS, a printer, Home Assistant), clients on the right (they open them), the LAN between them. Particles flow toward the clients for what servers send them, and toward the servers for uploads.
- **Services on the LAN:** SMB, NFS, Plex, Cast, AirPlay, RTSP camera streams, printing, MQTT, Home Assistant and so on, with how many servers and clients use each.
- **Devices talking on the LAN:** each device's role (server, client or both), what it serves and uses, how many devices it talks to, and its rates.
- **Conversations:** every client → server pair, its service and type, and its path: *same network*, or *routed* between two of your networks (for example `vlan20-iot → bridge`).
- **Where it flows:** the share within one network versus routed between networks, and your networks.
- **LAN ports: what MCC can see:** each router port, the devices behind it (from the bridge host table), whether the switch chip forwards it in hardware, and how much of its traffic MCC could put a conversation to. The rest is traffic MCC can't see; the **Not attributed** figure at the top adds it up.

Open a device (click it on the map or in a list) and the map narrows to its conversations. Esc shows everything again.

### What the router can see

Where traffic is switched decides whether the router ever sees it:

| Traffic | Visible? |
|---|---|
| **Routed between your networks** (VLANs, subnets) | Always: it passes the router's firewall and connection tracking. |
| **Within one network, through the router's bridge** | Only after **See traffic between devices on the same network** (`use-ip-firewall=yes`). Otherwise the bridge forwards it without the firewall seeing it. |
| **Within one network, between ports the switch chip forwards itself** (hardware offload, `hw=yes`) | Only after **Also see what the switch chip forwards in hardware** too. Until then RouterOS only counts it. |
| **Inside another switch or Wi-Fi access point** | Never: it doesn't reach the router. The switch's own port rates show it, and the LAN ports table shows the share MCC can't attribute. |

**What the two Setup items cost.** Both are unticked in the plan; it shows their exact commands and their cost.
- **`use-ip-firewall=yes`:**
  - **CPU:** bridged traffic loses the bridge fast path and FastTrack, and runs through the firewall.
  - **Your filter rules:** your forward-chain rules then apply between devices on the same network too, and MCC's quarantine then cuts a device off from the LAN as well as the Internet.
- **Hardware offload off:** every packet between those ports goes through the CPU. A multi-gigabit transfer, such as a NAS backup, can saturate it and slow the network.
- **Undoing them:** **Plan removal of everything MCC added** puts back both settings MCC changed.

Without either item, the page still shows routed traffic, every port's rate, and which devices are behind each port.

## VPN tunnels

The **VPN** page shows everything going through your VPN tunnel(s), and nothing else.
- **Tunnels:** each one's status (up, down, or *no handshake* for a silent WireGuard peer), server address and location, tunnel address, last handshake and live rates. The VPN tab shows **!** whenever a tunnel is down, whatever page you're on.
- **Through the tunnel:** a flow map of only the VPN traffic, devices → tunnel → destinations, coloured by type. Below it are the tunnel's throughput over time, and its share of all Internet traffic.
- **Devices on the VPN:** each device's traffic through the tunnel and outside it, the share that goes through it, and a status: *all through VPN*, *split tunnel* or *leaking*.
- **Conversations through the VPN**, and **Outside the tunnel**: what those same devices send around it.
- **VPN alerts:** tunnel drops and leaks.

**How MCC tells which way a connection went:** a connection leaving through a tunnel is translated to the tunnel's own address, and the router's connection table records that address. So MCC needs no knowledge of your routing rules or mangle marks.
- **Which interfaces count:** by default, every WireGuard, OpenVPN, L2TP, SSTP, PPTP, GRE, IPIP, EoIP, VXLAN or ZeroTier interface. Name others in **VPN settings**.
- **Not a WAN:** a VPN's own default route, in its own routing table, no longer makes the tunnel count as a WAN. Its traffic is already counted, encrypted, on the real uplink.

**Alerts:**
- **VPN tunnel down:** high when the interface stops running, medium when WireGuard has had no handshake for 5 minutes (adjustable). It resolves itself when the tunnel is back.
- **VPN leak, got through (critical):** a device on the **Must use the VPN** list was seen leaving by another interface. Tick **Require** on its row, or list it in VPN settings. This complements your kill-switch rule's `VPN-LEAK` log hits, which are attempts the rule blocked.

**Limits:**
- **Live connection table only:** the path comes from the live connection table, not from flow records.
- **Policy-based IPsec:** this has no tunnel interface, so it isn't shown.
- **No NAT on the tunnel:** a site-to-site tunnel without NAT is recognised only for addresses inside the tunnel's own subnet.

**Torrent downloads:** the same VPN page can show qBittorrent's active torrents — connect it below the list (its WebUI address, user and password; the password stays in memory only, same as the router). Each row shows progress, down/up speed, ETA and ratio, with a Pause/Resume button; "Pause shown"/"Resume shown" act on whatever the "seeding & completed too" toggle currently has visible. MCC talks to qBittorrent's WebUI API directly (v4.x's `pause`/`resume` or 5.0's `stop`/`start`, detected automatically) and never touches your router for this. Reconnect it after a restart the same way as the router, or set `MCC_QBT_PASSWORD` (plus `MCC_QBT_HOST` if it hasn't been connected from the console yet).

## Singling out a device, and pinning

**Single out a device:** click it on the flow map (or a place on the globe, or a row in any list).
- The flow map shows only that device and every device it talks to, with its traffic paths running through the router.
- The globe shows only where its traffic goes. It stops orbiting and snaps to a view of all its connection points and your home location.
  - **Worldwide traffic:** if they span more than one side of the globe (a torrent swarm, say), it faces the side with the most of them.
  - **Holds still:** it re-frames only when a new connection lands outside the view.
  - **Your view wins:** drag or zoom and it leaves the view to you. Show all returns to your earlier zoom, and orbiting resumes.
- The drawer shows everything MCC knows about it: rates, traffic types, location, the device record, threats, actions, and its **traffic paths**. Each path lists who it talks to, where they are, the type and services, connections and rates.
- Click a path to single out that device instead. Press Esc, click **Show all**, or click empty space or the router to see everything again.

**Pin a device:** use **Pin** in its drawer, the pin in the strip over the map, or the pin that appears when you hover a row in Traffic, Overview or Devices.
- A pinned device is always on the flow map, at the top of its column with a pin marker, even when it's quiet ("pinned · idle").
- It comes first in every list: LAN hosts, Internet peers, top talkers, Devices. Its conversations come first too.
- Pins are kept by MCC in `data/pins.json`, so every browser sees the same ones. A LAN device is remembered by its MAC as well, so its pin follows it when DHCP gives it a new address.

## What's on your network: identifying devices

Every device in **Devices** has an **Identified as** column: MCC's best guess at what it is, how sure it is (one to three bars), and what it runs. Hover the guess for the main reasons; open the device for all of them. The filter matches guesses too, so `camera` or `printer` finds them.

A guess is built from every clue MCC can see. Each clue adds weight to a kind (phone, printer, camera, smart-home device and so on), a brand, an OS and a model, and the best-supported answer wins:

| Clue | What it says | Example |
|---|---|---|
| **MAC vendor** | who made the network chip, from the IEEE registry | `00:1B:A9` is Brother: a printer. `3C:22:FB` is Apple: one of several things. |
| **Private MAC** | a randomized address (the "locally administered" bit is set): the device is hiding its hardware address | phones, tablets and laptops do this per Wi-Fi network by default |
| **Host name** | the name it sends with DHCP, or the name you gave it on the router | `Janes-iPhone`, `DESKTOP-4F1K2LQ` (Windows), `BRW0080927AFBCE` (Brother), `ESP_3A1F2C` (ESP32) |
| **DHCP vendor class** | option 60, when your RouterOS version shows it on the lease | `MSFT 5.0` is Windows, `android-dhcp-14` Android 14, `udhcp` embedded Linux |
| **Neighbor discovery** | switches, access points and IP phones announce their model over LLDP, CDP or MNDP (`/ip neighbor`) | `MikroTik CRS309-1G-8S+, SwOS 2.17`, `Ubiquiti U6-Lite` |
| **Wi-Fi** | it's in the router's Wi-Fi or CAPsMAN registration table | |
| **Names it looks up** | services only one kind of device uses | `captive.apple.com` (Apple), `connectivitycheck.gstatic.com` (Android), `msftconnecttest.com` (Windows), `*.lgtvsdp.com` (LG TV), Tuya, Ring, Sonos, Wyze, Hue, ecobee… |
| **Services it offers** | what other devices connect to it for | printing on 9100 or 631, RTSP video on 554, Google Cast on 8009, SSH or a web server forwarded from the Internet |

**New devices.** The *New device* alert names what the device appears to be: for example *New device: Galaxy-S24 (Samsung Galaxy phone)*, or *private (randomized) MAC · looks like a phone (low confidence)*. As the device's traffic arrives, the guess sharpens and the alert follows ("now identified as Apple iPhone"). Its card lists why.

**The vendor registry.**
- **Offline from the start:** MCC ships a snapshot of all three IEEE registries (MA-L, MA-M and MA-S, about 54,000 prefixes, 470 KB) and always uses the longest prefix that matches.
- **Refreshing it:** the IEEE adds new prefixes every week. **Setup › Device identification › Update from the IEEE** downloads about 5 MB from `standards-oui.ieee.org`, only when you click. The refreshed copy goes to `data/oui/` and takes precedence over the snapshot. `tools/build_oui.py` rebuilds the shipped snapshot.

**Looking up any MAC.** Paste a MAC into `Ctrl+K`, or use **Setup › Device identification**, to see its vendor and MCC's guess.

**When the guess is wrong.** Open the device (click it in Devices, or on the map) and look under **What it is**:
- **Other candidates:** **Not right? Change what it is** lists what else the clues point at, most likely first. Each has its own Low, Medium or High confidence and the clue behind it. Click one to use it.
- **Say what it is yourself:** pick any kind from the list and, if you like, give it a name ("Kitchen tablet"). Your answer counts as High confidence and wins over every clue.
- **It sticks:** the override is kept by MAC in `data/identity_overrides.json`, so it follows the device to a new address and survives restarts.
- **Undo:** an overridden device shows what MCC had guessed. **Use MCC's guess** puts it back. The same editor appears when you look up a MAC with `Ctrl+K`.

**What it doesn't do.**
- **No probing:** MCC never scans, pings or probes a device to identify it. Everything comes from the router or from traffic that was already flowing.
- **Traffic clues are remembered:** they're kept per MAC in `data/fingerprints.json` for 30 days, so a device that only phones home now and then is still recognised.
- **It's a guess:** a private MAC with no host name and no telling traffic stays *Private-address device* until it says more.

## Arranging the console

Every panel on every page is resizable:
- **Width:** drag a panel's right edge. Widths snap to a 12-column grid, and the panel beside it gives or takes the space, so rows stay full.
- **Height:** drag the bottom edge, or the corner for both. Charts, the globe and the flow map redraw to fit.
- **Drawer:** the host detail drawer resizes from its left edge.
- **Reset:** double-click a handle to reset that panel. The layout button in the header resets the whole page (also in `Ctrl+K`).

Layouts are saved in your browser, per page. On a phone, panels stack full-width.

### Theme Studio

The palette button in the header (or `Ctrl+K`, then type a theme name) opens the Theme Studio. It's the same one as in the VCF Automation Import tool, and changes apply live.

- **Themes:** NOC (the default cyan and amber), Aurora, Nebula, Solar Flare, Phosphor, Graphite, Glacier (light) and Daylight (light).
  - Palettes are generated in OKLCH from a few hues, so every theme stays legible.
  - Severity colours (critical, high, medium, low, ok) keep their meaning in every theme.
  - Download and upload take each theme's two main hues.
- **Hue shift** rotates a whole theme. **Glow** sets the aurora behind the panels and the glow around them; 0 turns the aurora off.
- **Reactive ambience:** the aurora tints with the threat level, hazard red under attack and amber when elevated.
- **Motion:**
  - **Full**: everything moves.
  - **Calm**: thinner traffic particles and a slower globe. This is the default when your OS asks for reduced motion.
  - **Off**: no particles, spin, pulses or aurora. The data is still drawn.
- **Rendering:**
  - **Lite** drops the aurora, frosted glass and glow, and draws the map and globe at normal resolution. It's much faster on a VM or remote desktop without GPU acceleration.
  - **Auto** detects that from the browser, or from slow frames.
- **Density:** **Compact** tightens tables, panels, logs and the threat feed.

Choices are saved per browser.

## Switches (RouterOS or SwOS)

Add as many switches as you have in **Setup › Switches**. Each is listed with its state and what it runs, and has its own **Connect**, **Disconnect**, **Edit** (name, and its uplink for the topology map), **Probe** and **Remove**.
- **Polling:** each switch is polled on its own, so one that is slow or unreachable never holds up the others.
- **Alerts:** a port losing link raises an alert that names the switch.
- **Where they show:** the Overview and Interfaces pages show every switch's ports. The header chip covers them all.

CRS switches can boot either RouterOS or SwOS. In Setup, the switch type defaults to **Auto-detect**. It works this out from how the switch refuses an unauthenticated request: RouterOS's REST API answers with JSON, and SwOS asks for a digest login. Either way, MCC **only reads the switch**.

- **RouterOS:** MCC uses the same REST API as the router: per-port counters, link state, link rate (`/interface/ethernet/monitor`), model, version and temperature. For the topology map it also reads the bridge host table (which MAC is on which port) and the switch's neighbors.
  - Enable the `www` or `www-ssl` service.
  - A user with `read` and `rest-api` policies is enough.
- **SwOS:** SwOS has no API, so MCC reads the status files the switch's own web page loads (`link.b`, `stats.b`, `sys.b`, and `!dhost.b`, the learnt MAC table, for the topology map) over HTTP digest auth.
  - Those files are undocumented, and their field names vary a little between SwOS releases.
  - If a column reads "—", **Probe** (Setup › Switches) shows the raw data, and that switch's `fields` in `switches` in `data/config.json` can remap a field.

If you force a type that doesn't match the switch, MCC says so rather than showing an empty port list.

To act on a switch port, disable the router port facing it, or quarantine the hosts behind it.

## Topology

The **Topology** page draws the network top-down: the Internet, the router, your switches and access points, and every device on the port it's plugged into.

**Reading the map:**
- **Infrastructure** is a tree. Each node's devices are stacked under it, so a busy switch stays narrow.
- **Each link** shows the parent's port → the child's port (`sfp5 → SFP1`), the link speed and the live rate.
  - **Thickness** follows the rate, and particles flow along busy links (Theme Studio › Motion stops them).
  - **Amber or orange** means the link is over 50% or 80% of its speed.
  - **Red and dashed** means it's down. A switch MCC can't reach is marked too.
- **Click a switch, the router or an access point** for its details: what it plugs into, how MCC placed it, its ports, and what's plugged into it. **Click a device** to open it.
- **Infrastructure only** hides the devices. Drag to pan, scroll to zoom, and double-click (or the target button) to fit.
- **Links** under the map lists every link with its ports, speed, state and rates.

**How MCC works out where things are.** It never probes or scans the network for this. It reads:

| Source | What it gives |
|---|---|
| The router's neighbor table (LLDP, CDP, MNDP) | Which router port a switch or access point is on, and the switch's own port facing it. |
| The router's bridge host table | Which router port each device is behind. |
| Each switch's learnt MAC table | Which of its ports each device, and each other switch, is behind. A switch that sees another switch on one of its ports (not its uplink) is that switch's parent, which is how chained switches are found. |
| **Setup › Switches › Edit › Plugs into** | A switch's uplink set by hand. This always wins. |

**Where MCC can't tell, it says so:**
- **Unknown switch / AP:** several devices on one router port with nothing known between them hang off a placeholder of that name.
- **Guesses:** devices behind an access point (from LLDP), or behind a switch whose MAC table MCC can't read, are drawn with dashed links.
- **Notes:** the page explains anything it couldn't place.

## Security of MCC itself

- **Binding:** the console binds to `127.0.0.1` by default. With `--bind 0.0.0.0`, it generates an access token at startup and prints a URL containing it; the token is then required, held in an `HttpOnly`, `SameSite=Strict` cookie.
- **Request checks:**
  - The Host header must name MCC, which defeats DNS rebinding.
  - Every state-changing request needs an `X-MCC` header and a same-origin `Origin`.
  - A strict Content-Security-Policy allows no inline scripts.
- **Telemetry senders:** the flow and syslog listeners accept packets only from the router. Anything else is counted and shown in Setup with an *Accept from* button, so another LAN host can't feed MCC fake events to steer you into blocking someone.
- **Credentials:** they stay in memory only. `data/config.json` never contains a password.

## Files

```
mcc.py               entry point (--demo, --bind, --port, --speed, --data)
mcc/routeros.py      RouterOS 7 REST client, certificate pinning, CLI rendering
mcc/swos.py          read-only SwOS reader (ports, system, MAC table)
mcc/rosswitch.py     read-only reader for switches running RouterOS, and OS auto-detection
mcc/topology.py      the network's shape: router -> switches / access points -> devices, from neighbors and MAC tables
mcc/collectors.py    IPFIX / NetFlow v9 / v5 and syslog listeners + RouterOS log parsing
mcc/traffic.py       traffic model (connection table + flows -> hosts, peers, conversations; LAN device to device)
mcc/detect.py        threat rules, blocklist
mcc/actions.py       propose / confirm / undo engine with safety rails and audit log
mcc/setup_plan.py    telemetry setup and removal plans
mcc/advisor.py       findings (security + traffic), the fixes behind them, and the connectivity check
mcc/hub.py           pollers, collectors, history, live event fan-out
mcc/server.py        HTTP API, server-sent events, static console
mcc/web/             the console (no frameworks); theme.js = Theme Studio, layout.js = resizable panels
mcc/pins.py          pinned devices (follow a LAN device's MAC)
mcc/names.py         remembered device / DNS names (survive restarts and DNS-cache expiry)
mcc/identify.py      what a device is: clues from MAC, names, DHCP, neighbors and traffic -> best guess
mcc/oui.py           IEEE MAC vendor registry (stdlib), opt-in refresh; mcc/oui.tsv.gz is the shipped snapshot
mcc/geo.py           .mmdb reader (stdlib), locator, home location, opt-in DB-IP download
mcc/geodata.py       country label points (Natural Earth) for country-level databases
mcc/sim.py           simulated router, switch and network (demo + tests)
data/                config.json, actions.jsonl, threats.jsonl, devices.json, setup_state.json, advisor.json + advisor.log.jsonl, blocklist.txt,
                     ignore.json + ignore.log.jsonl, pins.json, names.json, fingerprints.json, geo/*.mmdb,
                     oui/oui.tsv.gz (a refreshed vendor registry)
```

## Tests

```
python tests/run_tests.py          # unit + integration against the simulator (~70 s)
python tools/ui_check.py           # drives the real console in headless Chrome/Edge
SHOTS=out python tools/ui_check.py # ...and saves screenshots
```

## Known limits

- **IPv6:** blocking and quarantine work for IPv6 addresses, but the traffic view and flow detection are IPv4-first.
- **Geolocation is approximate:** IP geolocation places a server at its registered or data-centre location, not exactly where the content comes from. Anycast services (Cloudflare, Google DNS) show one location for many places. Country-level databases put every peer at the middle of its country.
- **Device-to-device traffic:**
  - **Where the router sees it:** only traffic that passes the router's firewall is seen as conversations (see [the LAN page](#device-to-device-the-lan-page)). Traffic inside another switch or access point shows only as port rates.
  - **Not scanned for threats:** detection rules look at Internet traffic; LAN conversations aren't scanned for lateral movement yet.
- **Identification is a best guess:**
  - **Private MACs:** a device with a private (randomized) MAC has no vendor by design.
  - **What MCC can't see:** it isn't on your LAN's wire, so it can't read mDNS, SSDP or the DHCP request fingerprint.
  - **Traffic it never sees:** devices that talk only to each other on the same bridge are seen by the router only through ARP and DHCP.
- **Names need the router:** device and host names come from the router's DHCP leases, ARP comments and DNS cache. After a restart MCC uses the names it remembers (`data/names.json`) until you reconnect the router in Setup, or set `MCC_ROUTER_PASSWORD` so it reconnects by itself. Devices it has never seen show as addresses until then.
- **Flow lag:** flow records arrive in batches, so the live map's rates come from the connection table.
- **Validation:** the SwOS field mapping is best effort (see above). Developed against RouterOS 7.x REST and SwOS 2.x behaviour, using the bundled simulator.
