package main

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// ============================ HOW TO USE SCREEN ============================
//
// Domain code must define these package-level variables:
//   howtoWarning string      — the LEGAL & ETHICAL WARNING text
//   howtoSteps   []string    — numbered HOW TO USE steps
//   howtoNav     []string    — NAVIGATION key descriptions
//   howtoReq     []string    — REQUIREMENTS list
//   howtoNotes   []string    — feature / protocol notes
// and a func analyze(src string, demo bool) *Report.

func showHowto() {
	clear()
	banner()
	fmt.Println()
	fmt.Println("  " + col("╔══════════════════════════════════════════════════════════════╗", DR))
	fmt.Println("  " + col("║  ", DR) + col("HOW TO USE — "+APPNAME, CY+B) + col(strings.Repeat(" ", max(0, 48-len(APPNAME)))+"║", DR))
	fmt.Println("  " + col("╚══════════════════════════════════════════════════════════════╝", DR))

	sectionHead("LEGAL & ETHICAL WARNING")
	for _, l := range wrapText(howtoWarning, 66) {
		fmt.Println("  " + col(l, YLW))
	}

	sectionHead("HOW TO USE")
	for i, s := range howtoSteps {
		fmt.Printf("   %s %s\n", col(fmt.Sprintf("%2d.", i+1), CY+B), col(s, W))
	}

	sectionHead("REQUIREMENTS")
	for _, s := range howtoReq {
		fmt.Println("   " + col("- ", DR) + col(s, GY))
	}

	sectionHead("FEATURE / PROTOCOL NOTES")
	for _, s := range howtoNotes {
		for _, l := range wrapText(s, 64) {
			fmt.Println("   " + col(l, W))
		}
	}
	fmt.Println()
	line(64)
	fmt.Println("  " + col("MITRE ATT&CK : ", DIM) + col(MITREID, R))
	fmt.Println("  " + col("Export formats: txt · md · json · csv · sarif", GY))
}

// printHowto renders the same content for the --howto CLI flag (no screen clear).
func printHowto() {
	savedNo := noColor
	_ = savedNo
	fmt.Println(APPNAME + " — HOW TO USE")
	fmt.Println(strings.Repeat("=", 64))
	fmt.Println("\n[LEGAL & ETHICAL WARNING]")
	for _, l := range wrapText(howtoWarning, 70) {
		fmt.Println("  " + l)
	}
	fmt.Println("\n[HOW TO USE]")
	for i, s := range howtoSteps {
		fmt.Printf("  %2d. %s\n", i+1, s)
	}
	fmt.Println("\n[REQUIREMENTS]")
	for _, s := range howtoReq {
		fmt.Println("  - " + s)
	}
	fmt.Println("\n[FEATURE / PROTOCOL NOTES]")
	for _, s := range howtoNotes {
		for _, l := range wrapText(s, 70) {
			fmt.Println("  " + l)
		}
	}
	fmt.Println("\nMITRE ATT&CK: " + MITREID)
	fmt.Println("Export formats: txt md json csv sarif")
}

// ============================ GENERIC HANDLERS ============================

func showReport(r *Report) {
	sortFindings(r.Findings)
	for _, s := range r.Stats {
		info(s.K + " : " + s.V)
	}
	for _, t := range r.Tables {
		if len(t.Rows) == 0 {
			continue
		}
		sectionHead(t.Title)
		shown := t.Rows
		if len(shown) > 40 {
			shown = shown[:40]
		}
		table(t.Headers, shown)
		if len(t.Rows) > 40 {
			info(fmt.Sprintf("... %d more rows (use --output for full export)", len(t.Rows)-40))
		}
	}
	if len(r.Findings) > 0 {
		sectionHead(fmt.Sprintf("FINDINGS (%d)", len(r.Findings)))
		for _, f := range r.Findings {
			fmt.Printf("   %s %s %s\n", col("["+f.Sev+"]", sevColor(f.Sev)), col(f.Title, W), col("("+f.ID+")", GY))
			fmt.Println("      " + col(f.Desc, GY))
			if len(f.Mitre) > 0 {
				fmt.Println("      " + col("MITRE: "+strings.Join(f.Mitre, ", "), DIM))
			}
		}
	}
	sectionHead("POSTURE GRADE")
	gc := GRN + B
	if r.Score < 70 {
		gc = YLW
	}
	if r.Score < 60 {
		gc = R + B
	}
	fmt.Println("   " + col(r.Grade, gc) + col(fmt.Sprintf("   (%d/100)", r.Score), GY))
}

func handleRunFile() {
	p := prompt("capture / input file path")
	if p == "" {
		warnMsg("no path given")
		return
	}
	r := analyze(p, false)
	lastReport = r
	showReport(r)
}

func handleRunDemo() {
	info("running self-contained synthetic demo...")
	r := analyze("", true)
	lastReport = r
	showReport(r)
}

func handleExport() {
	r := lastReport
	if r != nil {
		info("exporting the last analysis (" + r.Source + ")")
	} else if p := prompt("input file (blank = demo)"); p == "" {
		r = analyze("", true)
	} else {
		r = analyze(p, false)
	}
	f := prompt("format [txt/md/json/csv/sarif]")
	if f == "" {
		f = "txt"
	}
	out := prompt("output file (blank = screen)")
	data := render(r, f)
	if out == "" {
		fmt.Println(data)
	} else {
		if err := os.WriteFile(out, []byte(data), 0644); err != nil {
			errMsg("write failed: " + err.Error())
		} else {
			okMsg("wrote " + out + " (" + f + ")")
		}
	}
}

func handleHowto() { showHowto() }

// menuEntry binds a label to a handler for the interactive TUI.
type menuEntry struct {
	Label string
	Desc  string
	Fn    func()
}

func interactive() {
	for {
		ch := menu(TAGLINE, menuDef)
		switch ch {
		case "00", "0", "q", "quit", "exit":
			clear()
			banner()
			okMsg("Session closed. Stay ethical. — owlsec.org")
			return
		case "":
			continue
		case "h", "H", "help", "?":
			tuiHelp()
			continue
		}
		n, err := strconv.Atoi(ch)
		if err != nil || n < 1 || n > len(menuDef) {
			errMsg("invalid selection")
			pause()
			continue
		}
		clear()
		banner()
		menuDef[n-1].Fn()
		pause()
	}
}

// ---------- interactive handlers ----------

func handleTalkers() {
	sectionHead("NMEA Talker IDs")
	var keys []string
	for k := range nmeaTalker {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := [][]string{}
	for _, k := range keys {
		rows = append(rows, []string{k, nmeaTalker[k]})
	}
	table([]string{"ID", "Constellation"}, rows)
}

func handleIndicators() {
	sectionHead("Spoofing Indicators Checked")
	rows := [][]string{
		{"Impossible speed", "position jump vs time delta (>3000 km/h)", "CRITICAL"},
		{"Time anomaly", "GNSS timestamp rewind", "HIGH"},
		{"Uniform high C/N0", "all sats equal strong power", "HIGH"},
		{"Altitude jump", ">100 m in <5 s", "MEDIUM"},
		{"Perfect geometry", "HDOP<0.6 with many sats", "LOW"},
		{"Checksum failures", "corrupt/injected sentences", "LOW"},
	}
	table([]string{"Indicator", "Rule", "Severity"}, rows)
}

var menuDef = []menuEntry{
	{"Analyze NMEA log", "NMEA text or pcap/pcapng: spoof checks", handleRunFile},
	{"Run synthetic spoof demo", "NYC → London teleport, uniform C/N0", handleRunDemo},
	{"NMEA talker IDs", "GP / GL / GA / GB … constellations", handleTalkers},
	{"Spoofing indicators", "Every check and its severity", handleIndicators},
	{"Export report", "txt / md / json / csv / sarif", handleExport},
}

var howtoWarning = "OGPSSpoofChk is for AUTHORIZED GNSS integrity testing only. Analyze logs from receivers you own or are permitted to test. Transmitting GNSS signals is illegal almost everywhere — this tool is OFFLINE and only reads NMEA logs."

var howtoSteps = []string{
	"Record an NMEA 0183 log from the receiver under test (e.g. 'gpspipe -r' or the device's logger).",
	"Run OGPSSpoofChk with no arguments for the TUI, or 'OGPSSpoofChk --input track.nmea' for CLI mode.",
	"Choose 'Analyze NMEA log', or 'Run synthetic spoof demo' to see a teleport/C-N0 case.",
	"Review the Track table (positions, speed, sats, HDOP).",
	"Read FINDINGS: impossible speed, time anomalies, uniform C/N0 and altitude jumps.",
	"Export with 'Export report' or '--format json --output gnss.json'.",
}

var howtoNav = []string{
	"[01] Analyze  — parse NMEA and run spoof checks",
	"[02] Demo  — NYC->London teleport with uniform C/N0",
	"[03] Talker IDs  — GPS/GLONASS/Galileo/BeiDou...",
	"[04] Indicators  — the checks and their severities",
	"[05] Export / [06] HOW TO USE / [00] Exit",
}

var howtoReq = []string{
	"An NMEA 0183 text log (GGA/RMC/GSV/GSA/VTG/GLL), or a pcap/pcapng of NMEA over UDP/TCP.",
	"No privileges required — analysis is offline.",
	"Include GSV sentences to enable C/N0-based spoof detection.",
}

var howtoNotes = []string{
	"Each NMEA sentence ends with *XX, an XOR checksum over the characters between $ and *; failures suggest corruption/injection.",
	"Lat/Lon are ddmm.mmmm; this tool converts to decimal degrees for haversine distance.",
	"Impossible speed: distance between consecutive fixes over the time delta exceeding ~3000 km/h.",
	"Real satellite C/N0 varies with elevation (20-50 dB-Hz); a spoofer often transmits all PRNs at equal, high power.",
	"Time anomalies (rewound GNSS time) and sudden altitude jumps are additional spoofing tells.",
}
