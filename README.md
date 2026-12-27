<h1 align="center">🦉 OGPSSpoofChk</h1>

<p align="center"><b>GPS / GNSS Spoofing Detector</b><br/>
NMEA · PCAP · Teleport · Clock Rollback · C/N0 · Geometry · Grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OWireless-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OWireless"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Go 1.22+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OGPSSpoofChk/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only GNSS logs and captures you own or are
> authorised to review. OGPSSpoofChk reads logs offline; it never transmits.
> Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OGPSSpoofChk is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OGPSSpoofChk is an offline **GPS / GNSS spoofing detector** written in Go. It reads
NMEA 0183 logs (or a pcap / pcapng carrying NMEA over UDP / TCP) and looks for the
tell-tale signatures of a spoofed receiver: impossible speed and position teleports,
clock rollback, sudden altitude jumps, suspiciously uniform C/N0 (signal strength
that is too flat across satellites), too-perfect geometry, and NMEA checksum
failures. It grades the track and reports every finding with MITRE ATT&CK context. It
is **offline only** — it reads logs and never transmits. Reports export as `txt`,
Markdown, JSON, CSV or SARIF.

---

## 💭 Why I built this

GPS is trusted blindly by almost everything that moves — phones, drones, vehicles,
timing systems — and spoofing it is cheap. The giveaway is in the NMEA stream: a
receiver that "teleports", a clock that steps backwards, or signal strengths that are
unnaturally identical across every satellite. I wanted a tool that takes a recorded
track, checks it against the physics a real receiver has to obey, and tells me
whether the fix can be trusted — offline, after the fact, from a log I already have.
That is OGPSSpoofChk.

— Khaled.s.Haddad

---

## ✨ Features

- **Spoofing signatures** — impossible speed / position teleport, clock rollback,
  altitude jumps, uniform C/N0, too-perfect geometry and NMEA checksum failures
- **Tunable thresholds** — `--max-speed KMH` and `--max-alt-jump M` override the
  teleport-speed and altitude-jump limits, to fit aircraft, drones or slow ground tracks
- **Input** — NMEA 0183 text logs, or pcap / pcapng carrying NMEA over UDP / TCP
- **Statistical analysis** — per-metric means, variances, z-scores, moving averages,
  histograms and sparklines over the track
- **Signal insight** — C/N0 and SNR quality, dBm conversions and RSSI bars
- **Geo export** — write the track as KML or GeoJSON
- **Posture grading** from A+ to F with MITRE ATT&CK context
- **Reports** as `txt`, `md`, `json`, `csv` or `sarif`
- **Batch mode** — `--batch DIR` analyses every log in a folder into one aggregate
  posture table, with optional per-file reports via `--output DIR`
- **CI severity gate** — `--fail-on critical|high|medium|low` exits non-zero when any
  finding reaches that severity
- **Interactive menu** with an in-app help / legal page, a demo and a self-test
- Standard library only — no third-party modules, a single static binary

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OGPSSpoofChk` from the
[v2.0.0 release](https://github.com/owlsecx/OGPSSpoofChk/releases/tag/v2.0.0):

```bash
chmod +x OGPSSpoofChk
./OGPSSpoofChk
```

**From source:**

```bash
git clone https://github.com/owlsecx/OGPSSpoofChk.git
cd OGPSSpoofChk
go build -o OGPSSpoofChk .
./OGPSSpoofChk
# or install it into your Go bin directory:
go install github.com/owlsecx/OGPSSpoofChk@latest
```

---

## 🚀 Usage

Run `OGPSSpoofChk` with no arguments for the interactive menu, or drive it from the
command line. It reads logs offline and never transmits:

```bash
# capture a live track, then analyse it
gpspipe -r -n 2000 > track.nmea
OGPSSpoofChk --input track.nmea

# analyse an NMEA log and write JSON
OGPSSpoofChk --input drive.nmea --format json --output gnss.json

# analyse NMEA carried in a pcap, with a label for the report
OGPSSpoofChk --input gpsd-udp.pcapng --target "bus-17"

# write a SARIF report for CI
OGPSSpoofChk --input track.nmea --format sarif --output gnss.sarif

# see it work on a synthetic spoofed track
OGPSSpoofChk --demo --format md

# loosen the teleport-speed limit for an aircraft track (km/h)
OGPSSpoofChk --input flight.nmea --max-speed 1200

# relax the altitude-jump limit for a drone (metres)
OGPSSpoofChk --input drone.nmea --max-alt-jump 400

# analyse every log in a directory into one posture table
OGPSSpoofChk --batch ./tracks

# CI gate: exit non-zero if any finding is HIGH or worse
OGPSSpoofChk --input track.nmea --fail-on high
```

Run `OGPSSpoofChk --help` for every flag, and `--howto` for the legal / usage guide.

---

## 🗂️ Project layout

```
main.go        command-line entry point, flag handling and usage
ui.go          terminal colours, banner, prompts, menu and tables
report.go      finding model, A+..F grading and txt/md/json/csv/sarif export
bits.go        bit / byte readers for binary parsing
crypto.go      hashing, HMAC, CMAC, CRC and AES helpers
util.go        entropy, MAC formatting, hex dump and small helpers
stats.go       statistics, histograms, sparklines and signal (C/N0, RSSI) math
capture.go     pcap / pcapng loading and TLV walking
dot11.go       802.11 frame parsing and vendor / cipher lookups
nmea.go        NMEA 0183 parsing, GNSS log model and timing
geo.go         KML / GeoJSON export and distance math
analyze.go     spoofing analysis and GNSS finding generation
tui.go         interactive menu, how-to screen and report display
help.go        in-app help pages
selftest.go    synthetic dataset and built-in self-tests
```

---

## 🔍 Transparency

OGPSSpoofChk is fully open source: the complete code is in this repository, so you
can read exactly what it does. **No telemetry, no analytics, no licence check-in, and
no transmission.** It uses only the Go standard library, reads the NMEA logs and
captures you give it, and writes a report (or a KML / GeoJSON track) only when you
ask — it never opens a radio or a socket. Verify it yourself — read `nmea.go` and
`analyze.go`.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OGPSSpoofChk/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
