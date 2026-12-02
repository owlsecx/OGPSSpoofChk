package main

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// NMEA talker IDs.
var nmeaTalker = map[string]string{
	"GP": "GPS", "GL": "GLONASS", "GA": "Galileo", "GB": "BeiDou",
	"GQ": "QZSS", "GN": "GNSS (combined)", "GI": "IRNSS/NavIC",
}

type gpsFix struct {
	Line    int
	Time    string
	Lat     float64
	Lon     float64
	AltM    float64
	SpeedKn float64
	CourseD float64
	Sats    int
	HDOP    float64
	FixQual int
	Valid   bool
	Source  string
}

type gsvSat struct {
	PRN  int
	Elev int
	Azim int
	CN0  int // dB-Hz
}

func nmeaChecksum(sentence string) (string, string, bool) {
	// sentence like $GPGGA,...*4F
	body := strings.TrimPrefix(sentence, "$")
	star := strings.LastIndex(body, "*")
	if star < 0 {
		return body, "", false
	}
	payload := body[:star]
	want := strings.ToUpper(strings.TrimSpace(body[star+1:]))
	var cs byte
	for i := 0; i < len(payload); i++ {
		cs ^= payload[i]
	}
	got := fmt.Sprintf("%02X", cs)
	return payload, want, got == want
}

func parseNMEALat(val, hemi string) float64 {
	if val == "" {
		return 0
	}
	f, _ := strconv.ParseFloat(val, 64)
	deg := math.Floor(f / 100)
	min := f - deg*100
	d := deg + min/60
	if hemi == "S" {
		d = -d
	}
	return d
}

func parseNMEALon(val, hemi string) float64 {
	if val == "" {
		return 0
	}
	f, _ := strconv.ParseFloat(val, 64)
	deg := math.Floor(f / 100)
	min := f - deg*100
	d := deg + min/60
	if hemi == "W" {
		d = -d
	}
	return d
}

type gnssLog struct {
	Fixes   []gpsFix
	Sats    []gsvSat
	Bad     int
	Talkers map[string]bool
}

func parseNMEA(b []byte) gnssLog {
	log := gnssLog{Talkers: map[string]bool{}}
	lines := strings.Split(string(b), "\n")
	var cur *gpsFix
	for i, ln := range lines {
		// Sentences may follow binary bytes (pcap / pcapng of NMEA over UDP or
		// TCP, e.g. gpsd), so start at the last '$' on the line.
		k := strings.LastIndexByte(ln, '$')
		if k < 0 {
			continue
		}
		ln = strings.TrimSpace(ln[k:])
		payload, _, ok := nmeaChecksum(ln)
		if !ok && strings.Contains(ln, "*") {
			log.Bad++
		}
		fields := strings.Split(payload, ",")
		if len(fields) == 0 {
			continue
		}
		tag := fields[0]
		if len(tag) >= 2 {
			log.Talkers[nmeaTalker[tag[:2]]] = true
		}
		sentence := tag
		if len(tag) >= 5 {
			sentence = tag[2:]
		}
		switch sentence {
		case "GGA":
			if len(fields) >= 10 {
				f := gpsFix{Line: i + 1, Source: "GGA"}
				f.Time = fields[1]
				f.Lat = parseNMEALat(fields[2], fields[3])
				f.Lon = parseNMEALon(fields[4], fields[5])
				f.FixQual, _ = strconv.Atoi(fields[6])
				f.Sats, _ = strconv.Atoi(fields[7])
				f.HDOP, _ = strconv.ParseFloat(fields[8], 64)
				f.AltM, _ = strconv.ParseFloat(fields[9], 64)
				f.Valid = f.FixQual > 0
				log.Fixes = append(log.Fixes, f)
				cur = &log.Fixes[len(log.Fixes)-1]
			}
		case "RMC":
			if len(fields) >= 8 {
				f := gpsFix{Line: i + 1, Source: "RMC"}
				f.Time = fields[1]
				f.Valid = fields[2] == "A"
				f.Lat = parseNMEALat(fields[3], fields[4])
				f.Lon = parseNMEALon(fields[5], fields[6])
				f.SpeedKn, _ = strconv.ParseFloat(fields[7], 64)
				if len(fields) >= 9 {
					f.CourseD, _ = strconv.ParseFloat(fields[8], 64)
				}
				log.Fixes = append(log.Fixes, f)
				cur = &log.Fixes[len(log.Fixes)-1]
			}
		case "VTG":
			if cur != nil && len(fields) >= 6 {
				sp, _ := strconv.ParseFloat(fields[5], 64)
				if sp > 0 {
					cur.SpeedKn = sp
				}
			}
		case "GSA":
			if cur != nil && len(fields) >= 17 {
				h, _ := strconv.ParseFloat(fields[16], 64)
				if h > 0 {
					cur.HDOP = h
				}
			}
		case "GSV":
			// $xxGSV,total,msg,numSats,(prn,elev,azim,cn0)x4
			if len(fields) >= 4 {
				for base := 4; base+3 < len(fields); base += 4 {
					prn, _ := strconv.Atoi(fields[base])
					el, _ := strconv.Atoi(fields[base+1])
					az, _ := strconv.Atoi(fields[base+2])
					cnStr := fields[base+3]
					cn, _ := strconv.Atoi(cnStr)
					if prn != 0 {
						log.Sats = append(log.Sats, gsvSat{PRN: prn, Elev: el, Azim: az, CN0: cn})
					}
				}
			}
		case "GLL":
			if len(fields) >= 6 {
				f := gpsFix{Line: i + 1, Source: "GLL"}
				f.Lat = parseNMEALat(fields[1], fields[2])
				f.Lon = parseNMEALon(fields[3], fields[4])
				f.Time = fields[5]
				f.Valid = len(fields) >= 7 && fields[6] == "A"
				log.Fixes = append(log.Fixes, f)
			}
		}
	}
	return log
}

func loadGNSS(src string, demo bool) (gnssLog, error) {
	if demo {
		return parseNMEA([]byte(demoNMEA())), nil
	}
	b, err := loadBytes(src)
	if err != nil {
		return gnssLog{}, err
	}
	return parseNMEA(b), nil
}

// nmeaTimeDelta returns seconds between two hhmmss.ss NMEA times.
func nmeaTimeDelta(a, b string) float64 {
	pa := nmeaSeconds(a)
	pb := nmeaSeconds(b)
	d := pb - pa
	if d < -43200 { // crossed midnight UTC (235959 → 000001), not a rollback
		d += 86400
	}
	return d
}

func nmeaSeconds(t string) float64 {
	if len(t) < 6 {
		return 0
	}
	h, _ := strconv.ParseFloat(t[0:2], 64)
	m, _ := strconv.ParseFloat(t[2:4], 64)
	s, _ := strconv.ParseFloat(t[4:], 64)
	return h*3600 + m*60 + s
}
