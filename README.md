# purdungeon

Drop whatever you already have about a network on the window, in any mix, and see the OT network inside it: every device, the network it sits in, its likely role, who it talks to, and which of those conversations deserve a closer look.
The network comes first; the Purdue model is a view you switch on when it is time to map what you found for a report or a customer.
What you build is a project: one file that reopens exactly as you left it and can be sent to someone else.
Packet captures, nmap, Nessus and masscan results, ARP tables and CSV inventories all stitch into one network; or point it at an interface and watch the network draw itself.
Industrial networks are mapped by listening, not scanning, because an active probe can knock over a controller; purdungeon turns a passive capture from a span port into a reviewable topology in seconds, and folds in the scans and lists that already exist without ever sending a packet itself.
Every claim is traced back to the packets or the file that made it.
It is a modern, open-source take on [GrassMarlin](https://github.com/nsacyber/GRASSMARLIN): a Rust analysis core under a small Tauri and Vue desktop app, fully offline, nothing leaves the process.

![purdungeon showing three stitched sample captures as a Purdue-layered topology](docs/images/screenshot.png)

## What it does

1. **Reads captures.** pcap and pcapng (microsecond and nanosecond timestamps, snaplen-truncated, multi-section and cut-off files included) from Ethernet, VLAN-tagged, Linux cooked (`tcpdump -i any`), raw-IP and loopback captures.
   IPv4, IPv6, ARP and IPv6 neighbour discovery are decoded; LLDP and CDP are recognised; Modbus TCP is parsed down to function codes, unit IDs and coil/register accesses; other protocols are named by port.
   Every frame it cannot decode is counted by reason and shown in the header rather than silently dropped.
2. **Collects evidence.** What devices say about themselves over DHCP, NetBIOS, mDNS, LLMNR, SNMP, LLDP and CDP is kept as rows of device, kind, value, source protocol, confidence and count.
   Names, MAC addresses and switches that only ever announce themselves come from here.
3. **Infers roles.** Every host gets a role (PLC, SCADA/master, HMI, engineering workstation, historian, network gear, server, workstation) and a Purdue level, from its traffic first and its evidence second, each as a best guess with a confidence and a quoted reason.
   Where traffic says nothing, an inventory's stated role and level come first, then what the device says about itself, then what a scan found: a device type, a place on traced routes, a control protocol it listens on.
   Both are overridable in the UI.
4. **Draws the network first, the Purdue view when you ask.** By default every network is a bubble holding its devices.
   A network is a link, not an address range: a dual-stack network is one bubble, named by its IPv4 range with its IPv6 prefix beside it, and link-local addresses belong to their devices instead of forming a network of their own.
   Its size is the range you name yourself in the project settings (which also marks its devices as inside the site, public addresses included), else what a file, a router advertisement or the netmask of the interface a live capture runs on states, else the /24 or /64 the address falls in.
   Everything outside the site is one Outside symbol, with one line to it from the device that leads there: the router, by its address where the capture shows that and by its MAC alone where it only ever forwards.
   Click it to see every address behind it and who talks to them, or open it up into a bubble of every address; the choice is kept with the project.
   Drag the bubbles and the devices in them wherever they make sense to you; a calm, damped physics keeps them from overlapping, makes room when a bubble grows, and comes to rest.
   Click a bubble's title to give the network a name and one of seven colours, right where it is; the same can be done from its line in the legend and in the project settings, and it works while a capture runs.
   The colours are olive, lime, green, cyan, violet, purple and pink: none of the hues that already mean something on the canvas.
   A device that belongs to more than one network, or that was seen forwarding for another (a router, a firewall, the way out), floats between the bubbles it joins, with a leg to each: solid where it has an address, dashed where it only leads.
   Nothing is coloured by level there, and nothing about levels is flagged.
   Switch to the Purdue levels view and the same devices sit in bands by level, process at the bottom and enterprise at the top, with the IT/OT boundary marked, node colour as the level, and conversations that skip a level or cross the control/IT boundary in the alert colour.
   In both, the shape and glyph are the role, link colour is the protocol family and link width is volume.
   A link is a straight line; it bows only as far as it takes to pass a device that sits in its way, or to part from another link that leaves the same device on top of it.
   Each view keeps its own arrangement, exactly as you left it, and the project remembers which view that was.
   On a trackpad two fingers pan and a pinch zooms; a mouse wheel zooms.
   The arrow keys pan, `+` and `-` zoom and `0` fits the network in view, whatever the trackpad or mouse sends.
5. **Surfaces findings.** A list of what a consultant checks first: cross-zone conduits, who writes to controllers, external addresses on OT segments, scan-like behaviour, cleartext control protocols.
   Each finding highlights its devices and conversations on the canvas.
6. **Explains on click.** Any device or link opens a panel with identity, classification, the evidence behind both, per-register read/write activity, function-code breakdown and polling cadence.
7. **Stitches everything into one network.** Drop any mix of files, or a whole folder; each gets its own row and progress bar and says plainly what it is, or that it is not something purdungeon reads.
   What a file is comes from its content, not its name, so nmap XML saved as `.txt` is still nmap XML.
   See [what it reads](#what-it-reads) for the formats.
8. **Knows listening from talking.** A scan proves a port is open, not that anyone uses it, so a scan never draws a conversation.
   Open ports are listed on the device; a device only scans have seen is drawn as an outline that fills in the moment a capture sees it talk; and routes from `nmap --traceroute` or Nessus appear as their own dotted links, with a toggle, never mixed with traffic.
9. **Makes one device of one device.** The same device seen by several sources is matched MAC first, then by address, then by name: a switch heard only in CDP gains its address when a scan finds its MAC, and an interface that moved to a new lease is still one device, with both addresses.
   A device's IPv4 address, its link-local address and its global IPv6 addresses are one device as well, joined by what the device itself said on the link: ARP, neighbour discovery, DHCP, and the range its router announced.
   Two IPv4 addresses behind one MAC stay two devices, because that is also what a router answering for others looks like.
   Every fact keeps the tool and file that stated it, visible in the device panel.
10. **Asks only what it cannot work out.** When the files disagree in a way that changes the map (one address with two different interfaces, a file that looks like another site or another year, a scan that traced routes without saying where it ran from), it applies a sensible default, says so, and offers the alternative.
    Nothing waits on an answer, and an answer holds for whatever is added later.
11. **Captures live.** Pick an interface on the Capture tab (libpcap; Npcap on Windows), optionally with a BPF filter, and watch frames arrive in a Wireshark-sized packet list: source, destination, protocol, length and info, with Modbus function codes and register ranges decoded, running counters and the kernel's own drop counts, a quick text filter, and the decoded fields of any packet you click.
    The topology updates as devices and conversations appear, without losing your pan, zoom, positions or time window, and the capture can be saved as a pcap when you stop.
    A live capture stitches into whatever is already loaded, the same as a dropped file.
    The packet list only ever grows: rows on screen stay put while new ones arrive, it follows the newest until you scroll up, and nothing reloads on a tick.
12. **Keeps it as a project.** Every session is a project, and every change is saved as you make it: there is no save button to forget.
    Until you give it a place it is kept among the unsaved sessions on the start screen (the newest five); "Save as project" puts it in one `.purdungeon` file wherever you like.
    That file holds the network, the list of files it came from, your answers, overrides, arrangement and settings, so it opens the same on another machine, on Windows, Linux or macOS, with none of the original files in reach.
    Send it to someone and they see what you see.
    It does not hold the original files, which keeps it small; it does record their names and where they were.
13. **Lists the files, and lets you work with them.** The Files tab of the sidebar shows everything the network was put together from: what each file is, when it was taken, what it holds, how large it was, and a capture in progress with a red dot and LIVE.
    Sort the list, drag the rows into an order of your own (kept with the project), rename a file, and grey it out or hide it: what only that file knows is greyed or hidden on the canvas with it, while the file stays in the project.
    Take any file out again, captures included: its packets, and the devices and conversations nothing else saw, go with it.
14. **Marks and highlights.** Grey out or hide a single device from its panel; the sidebar lists what is greyed and hidden, one click from coming back.
    A highlight is a named set of devices and connections with a note ("who can write to the PLCs"): make one, click what belongs in it, and showing it later dims everything else and brings it into view.
    Cmd-click, Ctrl-click or Shift-click selects several devices and connections at once, and a bar offers to add them all to a highlight, grey them out or hide them.
    Highlights are kept with the project, in an order of your own, so a handful of them is a walk-through of the evidence.
15. **Has settings of its own, and a panel for the feel of the canvas.** App settings (the project menu, the start screen, or Cmd+, and Ctrl+,) belong to the person and the computer, not to a project: how scrolling is read (worked out from the input, always as a trackpad, or always as a mouse wheel), how fast the view pans and zooms, and whether things animate.
    The physics panel floats on the canvas with a slider for every number of the bubble layout (spacing, gaps, damping, pulls), applied as it is moved, with Shake to watch the layout settle again, a reset for each number and for all, and Copy values to hand a feel you like to whoever maintains the defaults.
    The same panel has an input readout: the last scroll and pinch events exactly as the webview handed them over, and how each was read, to copy out when a trackpad does not behave.
16. **Shows what scans know, on the device.** A scanned device carries the number of its open ports on a quiet plate beside its label, and a dot on its shoulder when a vulnerability scan rated something on it critical or high.
    Its panel lists each open port with service, product, version, how sure the scanner was, which tool and file said so, and the output of the scripts run against it; and with the identity, every OS guess with its accuracy, device type, uptime, distance, and when and how it was scanned.
    What Nessus found is there most severe first, with counts by severity, informational items and compliance checks folded away, and each finding opening to its synopsis, CVEs, CVSS, exploit availability, solution and output.
    The Findings tab sums it up in a few lines (critical and high vulnerabilities, exploits available, unsupported software), each lighting up its devices; never one line per plugin.

## What it reads

Detection is by content: the extension only settles a tie the content leaves open.
A file that is not understood says what it looks like and what would be read instead.

| Source | Formats | What it contributes |
|--------|---------|---------------------|
| Packet captures | pcap, pcapng; a live interface | Devices, conversations, identity evidence, Modbus detail. The only source of traffic. |
| nmap | XML (`-oX`), normal (`-oN`, or a saved terminal session), grepable (`-oG`) | Addresses, MACs and vendors, hostnames, open ports with service detection, every OS guess with its accuracy, device type, uptime and distance, traced routes, where the scan ran from, and the output of every NSE script, on the port or the device it ran against (`s7-info`, `enip-info`, `modbus-discover`, `bacnet-info`, `nbstat`, `smb-os-discovery`, `snmp-sysdescr`, ...). |
| Nessus | `.nessus` (v2), CSV export | Addresses, MACs, names, OS and device type, open ports, SNMP system details, traced routes, the scanner's address, whether it logged in. Every item of the report as a finding on its device: severity, plugin, port, CVEs, CVSS, whether an exploit exists, synopsis, description, solution and the plugin's output; compliance checks with their result. |
| masscan | XML, JSON, list (`-oL`), grepable | Open ports, and what a banner names. |
| ARP and neighbour tables | `arp -a` (Windows, macOS, Linux), `arp -n`, `ip neigh`, Cisco `show ip arp`, and other tables with one address and one MAC per line | Address to MAC, first hand, and the machine the table was taken on. |
| Asset inventories | CSV, semicolon or tab separated, with or without a header row | Names, addresses, MACs, vendor, model, serial, firmware, location, and the role and Purdue level the owner assigns, which outrank what purdungeon would guess. |

The three files `nmap -oA` writes are one scan: whichever arrive, in whatever order, the richest one is kept (XML over normal over grepable) and the others are recognised as the same run.
The same file dropped twice is one source, and so are a `.nessus` report and the CSV export of the same scan.
Text that has been through a chat or a report still reads: grepable output whose tabs became spaces, normal output indented as a whole.
A file that an older purdungeon read is read again when it is dropped again, so a project gains what newer versions take from it.
Text outputs carry the scanner's local time without a zone and are read as UTC; the XML outputs carry real timestamps.

## Install

Prebuilt installers are attached to each [release](https://github.com/napahlm/purdungeon/releases) (macOS `.dmg`, Windows `.msi`, Linux `.AppImage` and `.deb`).
The binaries are unsigned, so macOS asks you to allow the app in System Settings on first launch.

To build from source you need [Rust](https://rustup.rs/) (stable), [Node.js](https://nodejs.org/) 20+ and [pnpm](https://pnpm.io/).
Windows additionally needs WebView2 (pre-installed on Windows 10 and 11) and the Visual Studio Build Tools with the C++ workload; Linux needs `libwebkit2gtk-4.1-dev` and friends (see the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/)).

```bash
pnpm install
pnpm dev            # desktop app with hot reload (needs port 1420 free)
pnpm build          # release binary and installers under target/release/bundle
```

On first run, click **open the sample captures** on the start screen, or pass files or folders on the command line:

```bash
./target/debug/purdungeon examples/icsnpp-profinet-mixed.pcap
./target/debug/purdungeon ~/engagements/plant-a/
```

purdungeon also registers as an opener for `.pcap`, `.pcapng`, `.cap`, `.nmap`, `.gnmap` and `.nessus` files, and on macOS offers itself under "Open With" for `.xml`, `.json`, `.csv` and `.txt` without ever becoming their default.

The three captures in [`examples/`](examples/README.md) are small public ICS traces from CISA's ICSNPP project.

### Capturing live

Live capture needs the same rights Wireshark needs:

- **macOS**: read access to `/dev/bpf*`. Install ChmodBPF (it ships with Wireshark and adds you to the `access_bpf` group), or run purdungeon with `sudo`.
- **Linux**: `sudo setcap cap_net_raw,cap_net_admin=eip /path/to/purdungeon`, or run it as root.
- **Windows**: install [Npcap](https://npcap.com/). It is not bundled (its licence does not allow redistribution); without it the Capture tab says so and the rest of the app works as before.

libpcap is loaded when capture is first used, never linked: building from source needs nothing for it on any platform, and the app starts, imports files and explains what to install on a machine without it.
macOS ships libpcap, most Linux distributions install it with tcpdump or Wireshark (Debian and Ubuntu call the package `libpcap0.8`), and on Windows it is Npcap.

## Architecture

The analysis is a headless Rust crate with no UI dependencies.
The desktop app is a thin Tauri shell that exposes the crate over IPC, and a Vue frontend that only ever draws what the shell hands it.
That split keeps the hot path (parsing a 200 MB capture) in Rust on a worker thread, keeps the UI responsive, and leaves the core reusable from a CLI or a test harness.

```
pcap / pcapng / live interface        nmap, Nessus, masscan, ARP tables, inventories
     |                                      |
     v                                      v
crates/core  (Rust, purdungeon-core)
  formats/    the registry of everything readable, the detector that tells files apart by content, and the
              pure readers that turn a scan result or table into a neutral survey of devices
  ingest/     pcap-parser + etherparse: link-type normalisation, frame classification, VLAN, cooked captures;
              the Ingester folds frames into the session from any source and checkpoints what changed;
              survey folds a scan or table in: identity (MAC, address, name), provenance, never a conversation
  protocols/  pure decoders, bytes in and facts out: Modbus, ARP, NDP, LLDP, CDP, DHCP, DNS/mDNS/LLMNR, NetBIOS, SNMP
  store/      one SQLite file per session: hosts, connections, packets, evidence, modbus_events, findings,
              node_positions; sources (every file and live run), host_sources (who saw what), services (open
              ports), route_hops, host_addresses; identity (merging and splitting devices)
  analysis/   identity resolution, protocol naming, role and Purdue inference, findings, questions
  live/       writer (batches of live frames, analysis re-run when something changed), spool (every frame as a pcap),
              summary (one list row per packet), ring (the last 200k rows), driver (libpcap, behind the `capture` feature)
     |
     |  Session { open, add, live_writer, hosts, connections, host_detail, findings, sources, route_links,
     |            questions, answer_question, ... }
     v
src-tauri  (Rust, Tauri 2)
  commands/import.rs   inspects dropped files and folders, runs an import on the blocking pool,
                       emits import-progress and import-stage events
  commands/query.rs    async read commands over the session, so a slow query never freezes the window;
                       answers to questions
  commands/open.rs     files from the command line, OS "Open with", and the bundled samples
  commands/capture.rs  interfaces, start/stop, packet pages, packet detail, save as pcap; emits capture-tick
  commands/preferences.rs  the app's own settings, kept in its config folder
     |
     |  invoke() / listen()
     v
src  (TypeScript, Vue 3 + Pinia + Konva + Tailwind)
  composables/useTauri.ts        the IPC surface, the import queue (one worker, one row per file), the live refresh
  composables/useLiveCapture.ts  capture-tick -> at most one topology refresh a second
  stores/                        app (session, views, jobs, frame accounting), topology (graph, layout, filters,
                                 search, routes, questions), timeline, capture (status, packet list state)
  canvas/                        Konva renderers for nodes, links and traced routes, palette from the CSS design tokens
  components/                    canvas, panels, findings, questions, filters, timeline, loading, capture/ (the Capture tab)
```

A few decisions worth knowing:

- **Everything is a row.** Hosts, conversations, evidence and findings live in a per-session SQLite database, written once at the end of a parse. Every number in the UI is a query, and every claim in a report can be traced to the packets behind it.
- **A project is that database, as one file.** The session works on a copy in the temp folder; a save writes a compact copy beside the project file and renames it over the old one.
  So the file on disk is always one whole save or the one before it, nothing holds it open and no journal sits beside it, which is what makes it safe in a synced folder, on a network share or on a stick.
  The file is marked with its own `application_id` and a schema version: it is recognised by content like every other input, and one from a newer purdungeon is refused with a message instead of being misread.
- **Old projects open in new versions.** The project file carries a schema version; opening an older one migrates the working copy step by step (`store/schema.rs`), and the file itself is rewritten in the new layout only by the next save.
  A fixture saved by version 1 is opened in the tests to keep that true.
- **Hiding is about the picture.** Greying out or hiding a file or a device never changes what the project knows.
  The core works out how each device, conversation and traced route is drawn (its own mark, and the files it is known from: something only hidden files know is hidden) and the canvas draws what it is told.
- **A router is known by what it forwards.** Everything from beyond a router arrives in frames carrying the router's MAC, so a device that owns a MAC first hand, while others are known by that MAC only from the frames they came in, leads to those devices' networks; a hop on a traced route leads to where the next hop sits.
  That is what places a router between its networks even when only one of its interfaces was ever seen.
  A device's own IPv6 addresses arrive with its MAC too, so forwarding is only claimed for a device that fronts an IPv4 address, or IPv6 addresses from more than one prefix: short of that the picture stays incomplete rather than inventing a router.
  The rule does not depend on where the capture was taken: each address is placed behind whichever device's MAC it arrived with.
  The tests pin a capture taken at a workstation, one that sees a whole network the way a span port does, and one on a tap between two routers.
  A router can stay silent for a long while and still forward everything, so a live capture also reads the capturing machine's own neighbour table for the interface when it starts (the system's ARP table; nothing is sent for it) and uses it only to name a MAC the capture itself sees: the way out is one device from the first packet it forwards.
  A device nothing else gave a role, that other addresses are reached through, is network gear.
  A router that never says a word of its own in a capture (no ARP, no packet from its own address) is still there: everything from beyond it arrives with its MAC.
  It is given a device by that MAC, on the link it was seen forwarding on, and that same device takes the address the moment the router shows it, keeping its place on the canvas and what was marked on it.
  A MAC that only carries its own neighbours (a wireless repeater, virtual machines sharing a card) or one device's IPv4 and IPv6 addresses is not taken for a router.
- **A network is a link, not a range.** The ranges one interface has addresses in are one broadcast domain, so a dual-stack network is one network that goes by its IPv4 range with its IPv6 prefix beside it, and a router advertisement's on-link prefix is as good a statement of a range as a scan's netmask.
  The link-local range is nobody's network: a device known only by a link-local address sits on the link its capture was taken on.
- **The layout is a small simulation, separate from the drawing.** Bubbles, the devices in them and the devices between them are laid out by a pure module (`src/canvas/bubbles/`) that knows nothing of Konva or Vue and is tested on its own: nothing overlaps at rest, the same input gives the same layout, and a saved arrangement loads at rest.
- **Every packet names its capture.** Packets and Modbus events carry the source they came from, and a conversation's counts are the sum of its packets, so taking a capture out recounts exactly what the others saw.
  The tests pin that removing the capture added last leaves the session identical, row ids included, to one that never had it.
  What is not undone: two records a file caused to be joined into one device stay joined.
- **The network is worked out, the levels are a lens.** Each device's network is stored with it (declared by the user, stated by a file, or assumed from the address, in that order), so the default view needs no Purdue mapping at all.
- **Every fact names its source.** Each capture, live run and imported file is a row in `sources`, and every sighting, piece of evidence, open port and traced hop points at the one that stated it.
  That is what lets the device panel say which tool and file a name came from, and what lets a file be taken out of the session again with everything only it contributed.
- **Listening is not talking.** Scans write to `services`, `route_hops` and the scan tables, never to `connections`.
  The golden tests pin that importing a scan leaves the conversation count where it was.
- **A report's text is kept once.** A vulnerability report repeats each plugin's long text for every device it applies to.
  The reader stays a stream; a plugin's texts are stored once per file (`scan_plugins`), each device's occurrence separately (`scan_findings`) with its output capped at 8 KiB and the real size remembered, and the panel fetches the texts only when a finding is opened.
  A synthetic report of 500 devices by 100 items (196 MB) imports in a third of a second into a 39 MB project, and a test holds it to that.
- **A device is an interface, found MAC first.** A MAC ties addresses together only when it was stated first hand: by a scan or an ARP table that asked the segment, or in a capture by ARP, neighbour discovery, DHCP, a link-local source address or an address in a range known to be on the captured link (announced by its router, or the capturing interface's own network).
  The MAC a frame merely arrived with never does, because beyond a router every frame carries the router's MAC.
  A live capture also knows the addresses of the interface it listens on, so the capturing machine is one device from the first packet, and the interface's netmask, so the captured network has its real size instead of an assumed /24.
  A MAC that answers for several addresses in one file (proxy ARP, a NAT gateway) and the virtual MACs of VRRP, HSRP and GLBP are never an identity.
- **Questions are derived, answers are kept.** Like findings, the list of open questions is rebuilt by every analysis run; what the user answered is stored on its own and re-applied to whatever arrives later.
- **Frame accounting reconciles.** `frames_read == packet_count + skipped` always holds, and the header shows what was skipped and why.
- **Roles are guesses, labelled as such.** Traffic outranks self-description, self-description outranks fingerprints, and each role quotes its reason. Overrides are stored, never inferred away.
- **Colour means one thing.** In the Purdue view node colour is the level (in the network view every node is the one neutral colour), link colour is the protocol family, and amber and coral are reserved for findings and cross-zone traffic. `src/style.css` is the single source of colour; the canvas reads the same tokens at runtime.
- **Preferences are the computer's, settings are the project's.** What belongs to the person at this machine (how scrolling is read, speeds, motion, the feel of the bubble layout) is a `preferences.json` in the app's own config folder, written whole and renamed into place, and read forgivingly: a value it cannot use is the default and the rest is kept.
  What belongs to the project travels in the project file.
- **Trackpads differ by platform, and the app says what it gets.** One wheel event means a two-finger pan, a pinch or a turn of a mouse wheel, and nothing in it says which, so it is read from the numbers (`src/canvas/wheel.ts`) or as the settings say.
  On Windows the webview only hands a touchpad pinch to the page when its zoom control is on, so a Windows-only config turns that on and a guard keeps the page itself from zooming.
  Chromium locks a trackpad scroll to one axis when it starts along it; the canvas opts out with `scroll-axis-lock: none`, which only engines that know the property honour.
  The physics panel's input readout shows the events as they arrive, because the only way to know what a touchpad sends is to look.
- **A line bows for a reason.** How far each link bows is worked out for the whole picture by a pure module (`src/canvas/bows.ts`): the bow nearest to none that runs through no device, kept on the side it already has while devices drift, and where nothing clears a crowded bubble, the one that keeps furthest from what it passes.
  What is in a line's way changes when any device moves, so the lines whose bow changed are redrawn, not only those of the device that moved.
- **The canvas is reconciled, not rebuilt.** Filter, search and timeline changes touch only the delta of the Konva scene, so scrubbing stays smooth on large captures.
  A live capture merges into the graph the same way: nodes and edges keep their objects, new devices land beside their neighbours, and nothing re-fits the view.
- **Live frames take the file path.** An interface feeds the same ingester a file does, in short transactions committed every half second, with roles and findings re-derived when a batch brought something they depend on.
  A file import is one long transaction with the indexes dropped, which is what makes a 200 MB capture fast; the golden tests pin that the two routes produce the same session.

## Development

| Command | What it does |
|---------|-------------|
| `pnpm dev` | Desktop app in dev mode (hot reload for the frontend, cargo rebuild for Rust) |
| `pnpm build` | Release binary and installers |
| `just ci` | Everything CI runs: lint, test, licence check |
| `just test` | Every test: the Rust ones, golden files included, and the frontend's |
| `just lint` | eslint on the frontend; clippy (pedantic, warnings are errors) on the workspace |
| `pnpm test` | The frontend's tests |
| `just deny` | Check the dependency tree against the licence policy in `deny.toml` |
| `just fetch-corpus` | Download the large public captures listed in `crates/core/tests/corpus/manifest.toml` |
| `just golden-update` | Rewrite the golden snapshots after an intended behaviour change |

`cargo test -p purdungeon-core` runs unit tests, end-to-end imports of synthetic captures that exercise every frame type the reader handles, golden-file tests, and the live-ingest tests, which stream the same synthetic captures through the live writer in batches and compare the result with a one-shot import.
`tests/sources.rs` does the same for everything that is not a capture: one made-up plant under `tests/fixtures/plant/`, described the way each tool would describe it, with a golden snapshot per format and tests for stitching, identity and each kind of question.
Every fixture is synthetic; no real scan output is committed.
`cargo test -p purdungeon-core --features capture` adds the libpcap driver's error paths, which need no capture rights.
The driver tests that open an interface (a silent one must stop promptly; a loopback datagram must arrive whole and on time) are ignored by default; `sudo -E cargo test -p purdungeon-core --features capture --test live -- --ignored` runs them.
A golden test imports a fixed capture, summarises what the core made of it (frame accounting, devices, conversations by protocol, VLANs, evidence) and compares that summary with a committed JSON snapshot under `crates/core/tests/golden/`.
The committed captures are the ones in `examples/`, checked by sha256; larger ones are fetch-only and checked with `just golden-corpus` once downloaded.
When a change intentionally alters what the core reports, `just golden-update` rewrites the snapshots; the diff is the behaviour change, review it as such.

`tests/projects.rs` covers projects: one reopens as it was (from another folder, read-only, after more files were added), a cut-short or foreign file says so, a removed capture leaves exactly what the others saw, the order of files is kept, and devices follow declared networks.
`pnpm test` runs the frontend's tests (vitest): the bubble layout, the wheel and pinch classification, the canvas scene, the sidebar, saved highlights, and a packet list that must keep its rows across capture ticks.
`cargo test -p purdungeon` tests the shell's own part: a change reaches the project file without being asked, a place that cannot be written is reported, unsaved sessions are kept and pruned, and forgetting a saved project never touches its file.

To see what the core makes of a set of files without the desktop app, the `dump` example prints, as JSON, the outcome of each step and the whole session after it.
A step is a file, or `remove:NAME`, `reorder:NAME,NAME`, `settings:JSON`, `save:PATH`, `open:PATH` or `answer:KEY=CHOICE`:

```bash
cargo run -p purdungeon-core --example dump -- capture.pcap scan.xml inventory.csv remove:scan.xml save:plant.purdungeon
```

CI runs on Linux, Windows and macOS: fmt, clippy, the core tests (on Linux also the privileged driver tests, as root), cargo-deny, eslint and a frontend type-check and build.
The desktop shell is built and its tests run on all three.
On Windows it is also built on a runner without Npcap, checked to import neither `wpcap.dll` nor the enclave runtime `vertdll.dll`, and started.

## License

MIT, see [LICENSE](LICENSE).
The sample captures in `examples/` are BSD-3-Clause, see [`examples/NOTICE-ICSNPP.txt`](examples/NOTICE-ICSNPP.txt).
