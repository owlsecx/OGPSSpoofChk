package main

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

// ---- geo export (for location-bearing tools) ----

// GeoPoint is a labelled coordinate.
type GeoPoint struct {
	Name string
	Lat  float64
	Lon  float64
	Desc string
}

func exportKML(pts []GeoPoint) string {
	var sb strings.Builder
	sb.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	sb.WriteString("<kml xmlns=\"http://www.opengis.net/kml/2.2\"><Document>\n")
	for _, p := range pts {
		sb.WriteString("  <Placemark>\n")
		sb.WriteString("    <name>" + xmlEsc(p.Name) + "</name>\n")
		sb.WriteString("    <description>" + xmlEsc(p.Desc) + "</description>\n")
		sb.WriteString(fmt.Sprintf("    <Point><coordinates>%f,%f,0</coordinates></Point>\n", p.Lon, p.Lat))
		sb.WriteString("  </Placemark>\n")
	}
	sb.WriteString("</Document></kml>\n")
	return sb.String()
}

func exportGeoJSON(pts []GeoPoint) string {
	type feat struct {
		Type       string                 `json:"type"`
		Geometry   map[string]interface{} `json:"geometry"`
		Properties map[string]interface{} `json:"properties"`
	}
	var feats []feat
	for _, p := range pts {
		feats = append(feats, feat{
			Type:       "Feature",
			Geometry:   map[string]interface{}{"type": "Point", "coordinates": []float64{p.Lon, p.Lat}},
			Properties: map[string]interface{}{"name": p.Name, "desc": p.Desc},
		})
	}
	doc := map[string]interface{}{"type": "FeatureCollection", "features": feats}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return string(b)
}

func xmlEsc(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}

// haversineKm returns great-circle distance in kilometres.
func haversineKm(lat1, lon1, lat2, lon2 float64) float64 {
	const Rk = 6371.0
	toRad := func(d float64) float64 { return d * math.Pi / 180 }
	dLat := toRad(lat2 - lat1)
	dLon := toRad(lon2 - lon1)
	a := math.Sin(dLat/2)*math.Sin(dLat/2) +
		math.Cos(toRad(lat1))*math.Cos(toRad(lat2))*math.Sin(dLon/2)*math.Sin(dLon/2)
	c := 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))
	return Rk * c
}
