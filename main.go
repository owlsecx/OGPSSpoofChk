// OGPSSpoofChk — GPS Spoofing Detector
// OWL Security Tools · Batch 3 (Wireless)
// Author : khaled.s.haddad    Website : owlsec.org
// Language: Go (stdlib only, CGO disabled, static). Authorized testing use only.
//
// This tool performs OFFLINE analysis of wireless protocol artifacts (pcap, hex,
// CSV, IQ, NMEA, LDIF-style captures). It never touches a live radio. All parsing,
// frame dissection, scoring and reporting runs purely on supplied files.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

const APPNAME = "OGPSSpoofChk"

const SUITE = "Owl Wireless Suite"

const TAGLINE = "GPS / GNSS Spoofing Detector"

const SUBLINE = "NMEA · position jumps · time/altitude sanity · SNR uniformity · pcap · offline"

const CATEGORY = "OWireless"

const VERSION = "2.0.0"

const AUTHOR = "khaled.s.haddad"

const WEBSITE = "owlsec.org"

// lastReport is the most recent analysis, reused by Export.
var lastReport *Report

// ============================ CLI / MAIN ============================

func usage() {
	banner()
	sec := func(t string) { fmt.Println("  " + col(t, CY+B)) }
	sec("USAGE")
	fmt.Println("    " + APPNAME + " [flags]            (no flags → interactive TUI)")
	fmt.Println()
	sec("DESCRIPTION")
	fmt.Println("    GNSS spoofing detector for NMEA 0183 logs: impossible speed / teleport, clock")
	fmt.Println("    rollback, altitude jumps, uniform C/N0, perfect geometry, checksum failures.")
	fmt.Println("    Offline only — it reads logs, it never transmits.")
	fmt.Println()
	sec("INPUT")
	fmt.Println("    --input FILE     NMEA text log, or pcap / pcapng carrying NMEA over UDP/TCP")
	fmt.Println("    --pcap FILE      alias for --input")
	fmt.Println("    --path FILE      alias for --input")
	fmt.Println("    --target STR     label recorded in the report (e.g. receiver or vessel name)")
	fmt.Println()
	sec("REPORTING")
	fmt.Println("    --format FMT     txt | md | json | csv | sarif (default txt)")
	fmt.Println("    --output FILE    write report to FILE instead of stdout")
	fmt.Println("    --batch DIR      analyze every capture in a directory (aggregate table)")
	fmt.Println("    --fail-on SEV    CI gate: exit 2 if any finding >= critical|high|medium|low")
	fmt.Println("    --max-speed N    teleport speed threshold in km/h (default 3000)")
	fmt.Println("    --max-alt-jump N altitude-jump threshold in metres (default 100)")
	fmt.Println("    --no-color       disable ANSI colors")
	fmt.Println()
	sec("GENERAL")
	fmt.Println("    --demo           run built-in synthetic spoof dataset")
	fmt.Println("    --howto          print the HOW TO USE guide (legal, steps, protocol notes)")
	fmt.Println("    --selftest       run built-in self-tests (exit 0/1)")
	fmt.Println("    --version        print version and exit")
	fmt.Println("    -h, --help       show this help")
	fmt.Println()
	sec("EXAMPLES")
	fmt.Println("    gpspipe -r -n 2000 > track.nmea && " + APPNAME + " --input track.nmea")
	fmt.Println("    " + APPNAME + " --input drive.nmea --format json --output gnss.json")
	fmt.Println("    " + APPNAME + " --input gpsd-udp.pcapng --target \"bus-17\"")
	fmt.Println("    " + APPNAME + " --input track.nmea --format sarif --output gnss.sarif")
	fmt.Println("    " + APPNAME + " --demo --format md")
	fmt.Println()
	fmt.Println("  " + col("MITRE", CY+B) + "  " + MITREID)
	rule()
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func main() {
	flag.Usage = usage
	versionF := flag.Bool("version", false, "print version")
	howtoF := flag.Bool("howto", false, "print HOW TO USE guide")
	demoF := flag.Bool("demo", false, "run synthetic demo")
	formatF := flag.String("format", "txt", "output format")
	outputF := flag.String("output", "", "output file")
	inputF := flag.String("input", "", "input file")
	pcapF := flag.String("pcap", "", "capture file")
	targetF := flag.String("target", "", "target selector")
	pathF := flag.String("path", "", "input file alias")
	ncF := flag.Bool("no-color", false, "disable colors")
	selfF := flag.Bool("selftest", false, "run internal self-tests")
	batchF := flag.String("batch", "", "analyze every capture in a directory")
	failOnF := flag.String("fail-on", "", "CI gate: exit 2 if any finding >= critical|high|medium|low")
	maxSpeedF := flag.Float64("max-speed", maxSpeedKmh, "teleport speed threshold (km/h)")
	maxAltF := flag.Float64("max-alt-jump", maxAltJumpM, "altitude-jump threshold (metres)")
	flag.Parse()
	maxSpeedKmh = *maxSpeedF
	maxAltJumpM = *maxAltF

	if *ncF {
		noColor = true
	}
	if *selfF {
		os.Exit(runSelfTest())
	}
	if *versionF {
		fmt.Printf("%s %s (owlsec.org / khaled.s.haddad)\n", APPNAME, VERSION)
		return
	}
	if *howtoF {
		printHowto()
		return
	}
	if failRank(*failOnF) < 0 {
		errMsg("--fail-on must be one of: critical|high|medium|low|none")
		os.Exit(2)
	}
	if *batchF != "" {
		os.Exit(runBatch(*batchF, *formatF, *outputF, *failOnF))
	}
	src := firstNonEmpty(*inputF, *pcapF, *pathF)
	if src == "" && !*demoF {
		interactive()
		return
	}
	var r *Report
	if *demoF {
		r = analyze("", true)
	} else {
		r = analyze(src, false)
	}
	if strings.TrimSpace(*targetF) != "" {
		r.note("target: " + *targetF)
	}
	out := render(r, *formatF)
	if *outputF != "" {
		if err := os.WriteFile(*outputF, []byte(out), 0644); err != nil {
			fmt.Fprintln(os.Stderr, "write error:", err)
			os.Exit(1)
		}
		fmt.Printf("%s: wrote %s report to %s\n", APPNAME, *formatF, *outputF)
		if code := gateExit(r, *failOnF); code != 0 {
			warnMsg("--fail-on " + *failOnF + ": threshold met — exiting non-zero for CI.")
			os.Exit(code)
		}
		return
	}
	fmt.Print(out)
	if code := gateExit(r, *failOnF); code != 0 {
		warnMsg("--fail-on " + *failOnF + ": threshold met — exiting non-zero for CI.")
		os.Exit(code)
	}
}
