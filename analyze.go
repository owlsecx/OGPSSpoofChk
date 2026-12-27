package main

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

func analyze(src string, demo bool) *Report {
	r := newReport(src)
	if demo {
		r.Source = "[synthetic NMEA with spoof teleport]"
	}
	log, err := loadGNSS(src, demo)
	if err != nil {
		r.note("load error: " + err.Error())
		r.grade()
		return r
	}
	r.stat("Fixes parsed", strconv.Itoa(len(log.Fixes)))
	r.stat("GSV satellites", strconv.Itoa(len(log.Sats)))
	r.stat("Bad checksums", strconv.Itoa(log.Bad))
	var talkers []string
	for t := range log.Talkers {
		if t != "" {
			talkers = append(talkers, t)
		}
	}
	sort.Strings(talkers)
	r.stat("Constellations", strings.Join(talkers, ", "))

	if len(log.Fixes) == 0 {
		r.add(Finding{Title: "No fixes", Sev: SevInfo, Desc: "No position fixes parsed from NMEA.", Mitre: []string{}})
		r.grade()
		return r
	}

	// track table + geo points
	tt := Table{Title: "Track", Headers: []string{"#", "Time", "Lat", "Lon", "Alt(m)", "Spd(kn)", "Sats", "HDOP", "Valid"}}
	var pts []GeoPoint
	for i, f := range log.Fixes {
		tt.Rows = append(tt.Rows, []string{
			strconv.Itoa(i), f.Time, fmt.Sprintf("%.5f", f.Lat), fmt.Sprintf("%.5f", f.Lon),
			fmt.Sprintf("%.1f", f.AltM), fmt.Sprintf("%.1f", f.SpeedKn), strconv.Itoa(f.Sats),
			fmt.Sprintf("%.1f", f.HDOP), yn(f.Valid),
		})
		pts = append(pts, GeoPoint{Name: "fix" + strconv.Itoa(i), Lat: f.Lat, Lon: f.Lon, Desc: f.Time})
	}
	r.addTable(tt)
	r.note("KML export available via geo helpers (" + strconv.Itoa(len(pts)) + " points)")

	gpsFindings(r, log)
	r.grade()
	return r
}

func yn(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func gpsFindings(r *Report, log gnssLog) {
	fixes := log.Fixes
	// position jump / impossible speed between consecutive fixes
	for i := 1; i < len(fixes); i++ {
		a := fixes[i-1]
		b := fixes[i]
		if a.Lat == 0 && a.Lon == 0 {
			continue
		}
		if b.Lat == 0 && b.Lon == 0 {
			continue
		}
		dist := haversineKm(a.Lat, a.Lon, b.Lat, b.Lon)
		rawDT := nmeaTimeDelta(a.Time, b.Time)
		dt := rawDT
		if dt <= 0 {
			dt = 1
		}
		speedKmh := dist / (dt / 3600.0)
		if dist > 5 && speedKmh > maxSpeedKmh { // faster than any airliner (tunable: --max-speed)
			r.add(Finding{Title: "Impossible speed / teleport", Sev: SevCrit,
				Desc: fmt.Sprintf("Position jumped %.1f km in %.0fs (%.0f km/h) between fix %d and %d — physically impossible, a classic spoof indicator.", dist, dt, speedKmh, i-1, i),
				Loc:  fmt.Sprintf("fix#%d->%d", i-1, i), Mitre: []string{"T0830"},
				Rec: "Treat the receiver as compromised; cross-check with inertial/clock sources."})
		}
		// time going backwards
		if rawDT < 0 && len(a.Time) >= 6 && len(b.Time) >= 6 {
			r.add(Finding{Title: "Time anomaly (clock rollback)", Sev: SevHigh,
				Desc:  fmt.Sprintf("Timestamp decreased between fix %d (%s) and %d (%s) — spoofers often misorder/rewind GNSS time.", i-1, a.Time, i, b.Time),
				Mitre: []string{"T0830"}, Rec: "Validate GNSS time against an independent NTP/RTC source."})
		}
		// altitude jump
		if math.Abs(b.AltM-a.AltM) > maxAltJumpM && dt < 5 {
			r.add(Finding{Title: "Altitude discontinuity", Sev: SevMed,
				Desc:  fmt.Sprintf("Altitude changed %.0f m in %.0fs between fix %d and %d.", b.AltM-a.AltM, dt, i-1, i),
				Mitre: []string{"T0830"}, Rec: "Correlate with barometric altimeter if available."})
		}
	}
	// uniform / high C/N0 across satellites (spoofer often transmits all sats at equal power)
	if len(log.Sats) >= 4 {
		var cn []float64
		for _, s := range log.Sats {
			if s.CN0 > 0 {
				cn = append(cn, float64(s.CN0))
			}
		}
		if len(cn) >= 4 {
			sd := statStdDev(cn)
			mean := statMean(cn)
			if sd < 1.5 && mean > 45 {
				r.add(Finding{Title: "Uniform high C/N0", Sev: SevHigh,
					Desc:  fmt.Sprintf("All %d satellites report nearly identical C/N0 (mean %.0f dB-Hz, stddev %.1f). Real constellations vary with elevation; uniform strong signals indicate a single spoofing transmitter.", len(cn), mean, sd),
					Mitre: []string{"T0830"}, Rec: "Use a multi-antenna/CRPA receiver; flag uniform C/N0 in your GNSS monitor."})
			}
		}
	}
	// HDOP implausibly perfect with teleport
	for _, f := range fixes {
		if f.HDOP > 0 && f.HDOP < 0.6 && f.Sats >= 12 {
			r.add(Finding{Title: "Suspiciously perfect geometry", Sev: SevLow,
				Desc:  fmt.Sprintf("Fix at line %d reports HDOP %.1f with %d sats — unusually ideal, sometimes seen in simulator/spoofer output.", f.Line, f.HDOP, f.Sats),
				Mitre: []string{"T0830"}, Rec: "Corroborate with raw pseudorange residuals if available."})
			break
		}
	}
	if log.Bad > 0 {
		r.add(Finding{Title: "NMEA checksum failures", Sev: SevLow,
			Desc:  fmt.Sprintf("%d sentence(s) failed checksum — log corruption or injection.", log.Bad),
			Mitre: []string{"T0830"}, Rec: "Verify the logging chain integrity."})
	}
	hasCrit := false
	for _, f := range r.Findings {
		if f.Sev == SevCrit || f.Sev == SevHigh {
			hasCrit = true
		}
	}
	if !hasCrit {
		r.add(Finding{Title: "No strong spoofing indicators", Sev: SevInfo,
			Desc: "Track kinematics, timing and C/N0 appear consistent with genuine GNSS.", Mitre: []string{"T0830"}})
	}
}
