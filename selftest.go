package main

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

func demoNMEA() string {
	// Normal track near NYC, then a sudden teleport to London (spoof), with
	// uniform high C/N0 and a time glitch.
	lines := []string{
		"$GPGGA,120000.00,4044.9000,N,07359.9000,W,1,09,0.9,10.0,M,,M,,*5E",
		"$GPRMC,120000.00,A,4044.9000,N,07359.9000,W,2.0,090.0,010126,,,A*4C",
		"$GPGGA,120001.00,4044.9010,N,07359.8990,W,1,09,0.9,10.1,M,,M,,*5E",
		"$GPRMC,120001.00,A,4044.9010,N,07359.8990,W,2.1,090.0,010126,,,A*4C",
		"$GPGGA,120002.00,4044.9020,N,07359.8980,W,1,09,1.0,10.2,M,,M,,*54",
		"$GPGSV,3,1,11,01,45,100,48,02,40,110,48,03,35,120,48,04,30,130,48*7F",
		"$GPGSV,3,2,11,05,25,140,48,06,20,150,48,07,15,160,48,08,10,170,48*74",
		"$GPRMC,120003.00,A,5130.0000,N,00007.0000,W,2.0,090.0,010126,,,A*43",
		"$GPGGA,120003.00,5130.0000,N,00007.0000,W,1,12,0.5,25.0,M,,M,,*51",
		"$GPGGA,120001.00,5130.0100,N,00007.0100,W,1,12,0.5,250.0,M,,M,,*63",
	}
	return strings.Join(lines, "\n") + "\n"
}

// ============================================================
//  Self-test — exercises NMEA parsing, geo math and the real
//  spoof-detection pipeline on the synthetic demo log.
// ============================================================

func runSelfTest() int {
	pass, fail := 0, 0
	check := func(name string, cond bool, detail string) {
		if cond {
			pass++
			okMsg(name)
		} else {
			fail++
			errMsg(name + " — " + detail)
		}
	}
	sectionHead("OGPSSpoofChk self-test")
	fmt.Println()

	// NMEA checksum on a canonical GPGGA sentence.
	_, _, ok := nmeaChecksum("$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47")
	check("NMEA checksum (GPGGA *47)", ok, "checksum mismatch")
	_, _, bad := nmeaChecksum("$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*00")
	check("NMEA checksum rejects wrong CRC", !bad, "should fail")

	// Coordinate conversion (ddmm.mmmm → decimal degrees).
	lat := parseNMEALat("4807.038", "N")
	check("parseNMEALat 4807.038N≈48.1173", math.Abs(lat-48.1173) < 0.001, fmt.Sprintf("%.4f", lat))
	lon := parseNMEALon("01131.000", "E")
	check("parseNMEALon 01131.000E≈11.5167", math.Abs(lon-11.5167) < 0.001, fmt.Sprintf("%.4f", lon))

	// Haversine NYC → London ≈ 5570 km.
	d := haversineKm(40.7128, -74.0060, 51.5074, -0.1278)
	check("haversine NYC→London ≈5570km", math.Abs(d-5570) < 60, fmt.Sprintf("%.1f", d))

	// Full pipeline on the synthetic spoof log.
	r := analyze("", true)
	check("demo parses fixes", any(r.Stats, "Fixes parsed"), "")
	ids := map[string]bool{}
	worst := 100
	for _, f := range r.Findings {
		ids[f.Title] = true
		if f.Sev == SevCrit {
			worst = 0
		}
	}
	check("teleport finding raised", ids["Impossible speed / teleport"], fmt.Sprint(keys(ids)))
	check("uniform C/N0 finding raised", ids["Uniform high C/N0"], fmt.Sprint(keys(ids)))
	check("clock rollback finding raised", ids["Time anomaly (clock rollback)"], fmt.Sprint(keys(ids)))
	check("demo NMEA checksums all valid", !ids["NMEA checksum failures"], "")
	check("midnight wrap is not a rollback", nmeaTimeDelta("235959.00", "000001.00") == 2, fmt.Sprint(nmeaTimeDelta("235959.00", "000001.00")))
	check("grade reflects CRITICAL spoof", r.Grade == "F" || worst == 0, r.Grade)

	// Statistics helpers.
	xs := []float64{1, 2, 3, 4, 5}
	check("statMean", statMean(xs) == 3, fmt.Sprintf("%.1f", statMean(xs)))
	check("statMedian", statMedian(xs) == 3, fmt.Sprintf("%.1f", statMedian(xs)))

	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("All %d checks passed.", pass))
		return 0
	}
	errMsg(fmt.Sprintf("%d passed, %d failed.", pass, fail))
	return 1
}

func any(st []KV, key string) bool {
	for _, k := range st {
		if k.K == key {
			return true
		}
	}
	return false
}

func keys(m map[string]bool) []string {
	var o []string
	for k := range m {
		o = append(o, k)
	}
	sort.Strings(o)
	return o
}
