package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"OGPSSpoofChk checks GPS / GNSS receiver logs for signs of spoofing (fake satellite signals that move your position or time). It reads NMEA 0183 sentences (GGA, RMC, GSV, GSA, VTG, GLL) from a text log or from a pcap / pcapng capture of NMEA over UDP / TCP (for example gpsd).",
	"It flags impossible jumps in position (faster than an airliner), time going backwards, sudden altitude jumps, all satellites at the same strong signal level (C/N0, a typical spoofer sign), unrealistically perfect geometry and checksum failures. Results come with a track table, a grade and MITRE mapping. It only reads files and never transmits.",
}

var owlHelpFlow = []string{
	"Type the number of an option and press Enter. Start with [1] and give it a log, or try [2] to see a spoofing case. [5] exports the last analysis. [H] opens this help, [0] or q quits.",
	"Record a log with  gpspipe -r > track.nmea  (gpsd), from a serial port with  cat /dev/ttyUSB0 > track.nmea , or with the receiver's own logger. Include GSV sentences: without them the C/N0 check cannot run.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Analyze NMEA log: enter the path of an .nmea / .txt log or a pcap / pcapng. Shows fixes parsed, constellations, bad checksums, the track (time, position, altitude, speed, satellites, HDOP) and the findings."},
	{"2", "Run synthetic spoof demo: a normal track near New York that suddenly jumps to London, with time rewound, an altitude jump and identical satellite power."},
	{"3", "NMEA talker IDs: which prefix means which system (GP = GPS, GL = GLONASS, GA = Galileo, GB = BeiDou, GQ = QZSS, GI = NavIC, GN = combined)."},
	{"4", "Spoofing indicators: every check, its rule and its severity."},
	{"5", "Export report: exports the last analysis (if none, asks for an input file, blank = demo). Choose txt, md, json, csv or sarif and an output file (blank = print to screen)."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "One indicator alone can be a bad antenna or multipath. Several together (jump + uniform C/N0 + time rewind) strongly suggest spoofing."},
	{"*", "Compare GNSS time with an independent clock (NTP or RTC). Spoofers often get time wrong."},
	{"*", "The legal notes and protocol details are on page 3."},
}

func owlHelpCLI() {
	usage()
	pause()
	showHowto()
}
