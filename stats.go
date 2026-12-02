package main

import (
	"math"
	"sort"
	"strings"
)

// ============================ SHARED ANALYSIS LIBRARY ============================
// Generic, protocol-agnostic helpers used across the wireless tool suite:
// descriptive statistics, light DSP, RF signal math, TLV walking, geo export
// and additional crypto primitives — all stdlib only.

// ---- descriptive statistics ----

func statMean(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	s := 0.0
	for _, x := range xs {
		s += x
	}
	return s / float64(len(xs))
}

func statVariance(xs []float64) float64 {
	if len(xs) < 2 {
		return 0
	}
	m := statMean(xs)
	s := 0.0
	for _, x := range xs {
		d := x - m
		s += d * d
	}
	return s / float64(len(xs)-1)
}

func statStdDev(xs []float64) float64 { return math.Sqrt(statVariance(xs)) }

func statMin(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	m := xs[0]
	for _, x := range xs {
		if x < m {
			m = x
		}
	}
	return m
}

func statMax(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	m := xs[0]
	for _, x := range xs {
		if x > m {
			m = x
		}
	}
	return m
}

func statMedian(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	cp := append([]float64{}, xs...)
	sort.Float64s(cp)
	n := len(cp)
	if n%2 == 1 {
		return cp[n/2]
	}
	return (cp[n/2-1] + cp[n/2]) / 2
}

func statPercentile(xs []float64, p float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	cp := append([]float64{}, xs...)
	sort.Float64s(cp)
	if p <= 0 {
		return cp[0]
	}
	if p >= 100 {
		return cp[len(cp)-1]
	}
	rank := (p / 100) * float64(len(cp)-1)
	lo := int(math.Floor(rank))
	hi := int(math.Ceil(rank))
	if lo == hi {
		return cp[lo]
	}
	frac := rank - float64(lo)
	return cp[lo]*(1-frac) + cp[hi]*frac
}

func statZScores(xs []float64) []float64 {
	m := statMean(xs)
	sd := statStdDev(xs)
	out := make([]float64, len(xs))
	if sd == 0 {
		return out
	}
	for i, x := range xs {
		out[i] = (x - m) / sd
	}
	return out
}

func movingAverage(xs []float64, win int) []float64 {
	if win < 1 {
		win = 1
	}
	out := make([]float64, len(xs))
	for i := range xs {
		lo := i - win + 1
		if lo < 0 {
			lo = 0
		}
		s := 0.0
		for j := lo; j <= i; j++ {
			s += xs[j]
		}
		out[i] = s / float64(i-lo+1)
	}
	return out
}

// histogram buckets a slice into n equal-width bins over [min,max].
func histogram(xs []float64, n int) ([]float64, []int) {
	if n < 1 {
		n = 1
	}
	lo, hi := statMin(xs), statMax(xs)
	edges := make([]float64, n+1)
	counts := make([]int, n)
	if hi == lo {
		hi = lo + 1
	}
	w := (hi - lo) / float64(n)
	for i := 0; i <= n; i++ {
		edges[i] = lo + float64(i)*w
	}
	for _, x := range xs {
		idx := int((x - lo) / w)
		if idx >= n {
			idx = n - 1
		}
		if idx < 0 {
			idx = 0
		}
		counts[idx]++
	}
	return edges, counts
}

// sparkline renders a compact unicode trend for a numeric series.
func sparkline(xs []float64) string {
	if len(xs) == 0 {
		return ""
	}
	blocks := []rune("▁▂▃▄▅▆▇█")
	lo, hi := statMin(xs), statMax(xs)
	rng := hi - lo
	if rng == 0 {
		rng = 1
	}
	var sb strings.Builder
	for _, x := range xs {
		idx := int(((x - lo) / rng) * float64(len(blocks)-1))
		if idx < 0 {
			idx = 0
		}
		if idx >= len(blocks) {
			idx = len(blocks) - 1
		}
		sb.WriteRune(blocks[idx])
	}
	return sb.String()
}

// ---- RF signal math ----

func dbmToMilliwatt(dbm float64) float64 { return math.Pow(10, dbm/10) }

func milliwattToDbm(mw float64) float64 {
	if mw <= 0 {
		return -200
	}
	return 10 * math.Log10(mw)
}

// rssiQuality maps dBm to a 0..100 link-quality estimate.
func rssiQuality(dbm float64) int {
	switch {
	case dbm >= -50:
		return 100
	case dbm <= -100:
		return 0
	default:
		return int(2 * (dbm + 100))
	}
}

func rssiBars(dbm float64) string {
	q := rssiQuality(dbm)
	n := q / 20
	if n > 5 {
		n = 5
	}
	return strings.Repeat("|", n) + strings.Repeat(".", 5-n)
}

// freqToChan maps a center frequency (MHz) to a Wi-Fi channel number.
func freqToChan(mhz int) int {
	switch {
	case mhz == 2484:
		return 14
	case mhz >= 2412 && mhz <= 2472:
		return (mhz-2412)/5 + 1
	case mhz >= 5160 && mhz <= 5885:
		return (mhz - 5000) / 5
	case mhz >= 5955 && mhz <= 7115: // 6 GHz
		return (mhz - 5950) / 5
	}
	return 0
}

func chanToFreq24(ch int) int {
	if ch == 14 {
		return 2484
	}
	if ch >= 1 && ch <= 13 {
		return 2407 + ch*5
	}
	return 0
}

// snrGrade converts an SNR (dB) into a quick letter grade.
func snrGrade(snr float64) string {
	switch {
	case snr >= 40:
		return "A+"
	case snr >= 25:
		return "A"
	case snr >= 20:
		return "B"
	case snr >= 15:
		return "C"
	case snr >= 10:
		return "D"
	default:
		return "F"
	}
}
