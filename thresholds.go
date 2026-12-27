package main

// thresholds.go — tunable GNSS spoof-detection thresholds. The defaults match
// the original hard-coded values; --max-speed / --max-alt-jump override them.

var (
	// maxSpeedKmh is the inter-fix ground speed above which a jump is flagged
	// as an impossible teleport (default: faster than any airliner).
	maxSpeedKmh = 3000.0
	// maxAltJumpM is the altitude change (metres) within a few seconds that is
	// flagged as a discontinuity.
	maxAltJumpM = 100.0
)
