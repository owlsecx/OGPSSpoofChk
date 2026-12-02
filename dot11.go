package main

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// ============================ SHARED 802.11 MAC LAYER ============================
// A compact IEEE 802.11 MAC-header dissector shared by the Wi-Fi tools.

type Dot11 struct {
	Version   int
	Type      int
	Subtype   int
	ToDS      bool
	FromDS    bool
	MoreFrag  bool
	Retry     bool
	PwrMgmt   bool
	MoreData  bool
	Protected bool
	Order     bool
	Duration  uint16
	Addr1     []byte // RA / DA
	Addr2     []byte // TA / SA
	Addr3     []byte // BSSID
	Seq       uint16
	Frag      int
	Body      []byte
	OK        bool
}

var dot11TypeName = map[int]string{0: "Management", 1: "Control", 2: "Data", 3: "Extension"}

var dot11MgmtSubtype = map[int]string{
	0:  "Association Request",
	1:  "Association Response",
	2:  "Reassociation Request",
	3:  "Reassociation Response",
	4:  "Probe Request",
	5:  "Probe Response",
	6:  "Timing Advertisement",
	8:  "Beacon",
	9:  "ATIM",
	10: "Disassociation",
	11: "Authentication",
	12: "Deauthentication",
	13: "Action",
	14: "Action No Ack",
}

var dot11CtrlSubtype = map[int]string{
	2:  "Trigger",
	4:  "Beamforming Report Poll",
	5:  "VHT/HE NDP Announcement",
	6:  "Control Frame Extension",
	7:  "Control Wrapper",
	8:  "Block Ack Request",
	9:  "Block Ack",
	10: "PS-Poll",
	11: "RTS",
	12: "CTS",
	13: "ACK",
	14: "CF-End",
	15: "CF-End + CF-Ack",
}

var dot11DataSubtype = map[int]string{
	0:  "Data",
	1:  "Data + CF-Ack",
	2:  "Data + CF-Poll",
	4:  "Null (no data)",
	8:  "QoS Data",
	9:  "QoS Data + CF-Ack",
	10: "QoS Data + CF-Poll",
	12: "QoS Null",
}

// dot11SubtypeName resolves a readable subtype for a frame.
func dot11SubtypeName(typ, sub int) string {
	switch typ {
	case 0:
		if n, ok := dot11MgmtSubtype[sub]; ok {
			return n
		}
	case 1:
		if n, ok := dot11CtrlSubtype[sub]; ok {
			return n
		}
	case 2:
		if n, ok := dot11DataSubtype[sub]; ok {
			return n
		}
	}
	return fmt.Sprintf("Subtype-%d", sub)
}

// 802.11 reason codes (subset of IEEE Std 802.11 Table 9-45).
var dot11ReasonCode = map[int]string{
	0:  "Reserved",
	1:  "Unspecified",
	2:  "Previous auth no longer valid",
	3:  "Deauth: leaving/left",
	4:  "Disassoc: inactivity",
	5:  "Disassoc: AP overloaded",
	6:  "Class-2 frame from nonauth STA",
	7:  "Class-3 frame from nonassoc STA",
	8:  "Disassoc: leaving BSS",
	9:  "STA not authenticated",
	10: "Power capability unacceptable",
	11: "Supported channels unacceptable",
	13: "Invalid information element",
	14: "MIC failure",
	15: "4-Way Handshake timeout",
	16: "Group Key Handshake timeout",
	17: "4-Way IE mismatch",
	18: "Invalid group cipher",
	19: "Invalid pairwise cipher",
	20: "Invalid AKMP",
	21: "Unsupported RSN version",
	22: "Invalid RSN capabilities",
	23: "802.1X auth failed",
	24: "Cipher suite rejected by policy",
	34: "Disassoc: low ACK / QoS",
}

// 802.11 status codes (subset).
var dot11StatusCode = map[int]string{
	0:  "Success",
	1:  "Unspecified failure",
	10: "Capabilities unsupported",
	11: "Reassoc denied (no assoc)",
	12: "Assoc denied (other reason)",
	13: "Auth algorithm unsupported",
	14: "Auth out of sequence",
	15: "Auth challenge failure",
	16: "Auth timeout",
	17: "AP out of capacity",
	18: "Unsupported basic rates",
	40: "Invalid information element",
	43: "Invalid pairwise cipher",
	44: "Invalid AKMP",
}

// parseDot11 dissects a MAC header from an 802.11 frame body.
func parseDot11(b []byte) Dot11 {
	var d Dot11
	if len(b) < 10 {
		return d
	}
	fc := binary.LittleEndian.Uint16(b[0:2])
	d.Version = int(fc & 0x3)
	d.Type = int((fc >> 2) & 0x3)
	d.Subtype = int((fc >> 4) & 0xF)
	d.ToDS = fc&0x0100 != 0
	d.FromDS = fc&0x0200 != 0
	d.MoreFrag = fc&0x0400 != 0
	d.Retry = fc&0x0800 != 0
	d.PwrMgmt = fc&0x1000 != 0
	d.MoreData = fc&0x2000 != 0
	d.Protected = fc&0x4000 != 0
	d.Order = fc&0x8000 != 0
	d.Duration = binary.LittleEndian.Uint16(b[2:4])
	d.Addr1 = b[4:10]
	if len(b) >= 16 {
		d.Addr2 = b[10:16]
	}
	if len(b) >= 22 {
		d.Addr3 = b[16:22]
		sc := binary.LittleEndian.Uint16(b[22:24])
		d.Seq = sc >> 4
		d.Frag = int(sc & 0xF)
	}
	hdrLen := 24
	if d.Type == 0 && d.Subtype == 8 { // beacon has fixed params before IEs handled by caller
		if len(b) > hdrLen {
			d.Body = b[hdrLen:]
		}
	} else if len(b) > hdrLen {
		d.Body = b[hdrLen:]
	}
	d.OK = true
	return d
}

// rsnAKM / rsnCipher suite selector names (00-0F-AC OUI).
func rsnCipherName(sel uint32) string {
	switch sel & 0xFF {
	case 0:
		return "Use group"
	case 1:
		return "WEP-40"
	case 2:
		return "TKIP"
	case 4:
		return "CCMP-128"
	case 5:
		return "WEP-104"
	case 8:
		return "GCMP-128"
	case 9:
		return "GCMP-256"
	case 10:
		return "CCMP-256"
	}
	return fmt.Sprintf("cipher-%d", sel&0xFF)
}

func rsnAKMName(sel uint32) string {
	switch sel & 0xFF {
	case 1:
		return "802.1X"
	case 2:
		return "PSK"
	case 3:
		return "FT-802.1X"
	case 4:
		return "FT-PSK"
	case 5:
		return "802.1X-SHA256"
	case 6:
		return "PSK-SHA256"
	case 8:
		return "SAE (WPA3)"
	case 9:
		return "FT-SAE"
	case 11:
		return "802.1X-Suite-B"
	case 12:
		return "802.1X-Suite-B-192"
	case 18:
		return "OWE"
	}
	return fmt.Sprintf("akm-%d", sel&0xFF)
}

// ouiVendor is a small IEEE OUI->vendor map (common Wi-Fi/IoT vendors).
var ouiVendor = map[string]string{
	"00:03:7f": "Atheros",
	"00:0c:43": "Ralink",
	"00:13:10": "Cisco-Linksys",
	"00:14:bf": "Cisco-Linksys",
	"00:16:b6": "Cisco-Linksys",
	"00:18:4d": "Netgear",
	"00:1a:11": "Google",
	"00:1b:63": "Apple",
	"00:1d:0f": "TP-Link",
	"00:1e:58": "D-Link",
	"00:21:29": "Cisco-Linksys",
	"00:23:69": "Cisco-Linksys",
	"00:25:9c": "Cisco-Linksys",
	"00:26:bb": "Apple",
	"00:50:f2": "Microsoft",
	"00:90:4c": "Epigram",
	"08:00:27": "VirtualBox",
	"18:fe:34": "Espressif",
	"24:a4:3c": "Ubiquiti",
	"28:6c:07": "Xiaomi",
	"2c:f0:5d": "Micro-Star",
	"3c:5a:b4": "Google",
	"40:9f:38": "AzureWave",
	"44:65:0d": "Amazon",
	"50:c7:bf": "TP-Link",
	"5c:cf:7f": "Espressif",
	"68:ff:7b": "TP-Link",
	"74:da:38": "Edimax",
	"7c:df:a1": "Espressif",
	"84:16:f9": "TP-Link",
	"8c:85:90": "Apple",
	"90:9a:4a": "TP-Link",
	"ac:22:0b": "ASUSTek",
	"b0:4e:26": "TP-Link",
	"b8:27:eb": "Raspberry Pi",
	"c8:3a:35": "Tenda",
	"d8:3a:dd": "Raspberry Pi",
	"dc:a6:32": "Raspberry Pi",
	"e4:5f:01": "Raspberry Pi",
	"f0:9f:c2": "Ubiquiti",
	"fc:ec:da": "Ubiquiti",
}

func ouiLookup(mac string) string {
	if len(mac) < 8 {
		return "Unknown"
	}
	p := strings.ToLower(mac[:8])
	if v, ok := ouiVendor[p]; ok {
		return v
	}
	return "Unknown"
}
