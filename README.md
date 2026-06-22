<div align="center">

<img src="src/blackcrow.png" width="120" alt="Black Crow Recon">

# Black Crow Recon

**See who's watching. Take it back.** — free, local counter‑surveillance for Windows.

[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg)](LICENSE)
![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011-0a0a0a.svg)

</div>

---

Black Crow Recon is a local security and privacy toolkit for Windows 10/11. It inspects suspicious files, finds pre‑installed spyware and telemetry, watches your live network connections, maps every device on your Wi‑Fi, and explains the jargon in plain language.

**Everything runs on your machine.** No accounts, no cloud uploads, no telemetry. Files are *read, never executed*. Every action is reversible and you decide what — if anything — to change.

## Modules

- **File Scanner** — static triage of suspicious files: hashing, PE inspection, behavior/capability mapping, deobfuscation, packer/dropper detection, and matching against a 1,000,000+ known‑bad threat database. An optional Deep Scan emulates the file in a sandboxed virtual CPU (it never runs on your real system).
- **Spyware & Telemetry Scanner** — finds pre‑installed telemetry services, trackers, bloatware, and scheduled data collectors hiding in Windows and your apps.
- **Network Sniffer** — watches live connections for trackers and command‑and‑control (C2) endpoints, with code‑signature and reputation checks on every process.
- **Device Map** — discovers every device on your network, fingerprints it, and flags anything that shouldn't be there.
- **OPSEC Guide** — a plain‑English playbook of privacy tools and habits.
- **Security Dictionary** — 1,300+ security and privacy terms explained simply.

## Download

Grab the latest Windows installer from the [**Releases**](../../releases) page.

The app is currently unsigned, so Windows SmartScreen may show a blue *"Windows protected your PC"* notice on first run — click **More info → Run anyway**. You can verify the source right here in this repository.

## Build from source

```bash
npm install
npm start          # run in development
npm run build      # build the Windows installer (dist/)
```

Requires Node.js. The build uses electron‑builder.

## Privacy

Black Crow Recon makes **no** network calls on its own. The only outbound traffic is:

- **Threat‑intel updates** (opt‑in, user‑triggered) — public block‑lists from [abuse.ch](https://abuse.ch). Your files and hashes are never uploaded.
- **VirusTotal lookups** (opt‑in, per click) — sends only a file's hash, never the file.

The built‑in browser uses encrypted DNS (DNS‑over‑HTTPS) by default.

## Credits

- **[PE‑sieve](https://github.com/hasherezade/pe-sieve)** by hasherezade (BSD‑2‑Clause) — live process‑memory scanning.
- **[cryptocurrency‑icons](https://github.com/spothq/cryptocurrency-icons)** (MIT) — coin logos.
- Threat intelligence from **[abuse.ch](https://abuse.ch)** — MalwareBazaar, URLhaus, ThreatFox, and Feodo Tracker.

## License

[MIT](LICENSE) © Black Crow Recon

---

<div align="center">
<a href="https://blackcrow.lol">blackcrow.lol</a> · contact@blackcrow.lol
</div>
