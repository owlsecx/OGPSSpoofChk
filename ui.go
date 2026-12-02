package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

const BANNER = `
 ██████╗  ██████╗ ██████╗ ███████╗███████╗██████╗  ██████╗  ██████╗ ███████╗ ██████╗██╗  ██╗██╗  ██╗
██╔═══██╗██╔════╝ ██╔══██╗██╔════╝██╔════╝██╔══██╗██╔═══██╗██╔═══██╗██╔════╝██╔════╝██║  ██║██║ ██╔╝
██║   ██║██║  ███╗██████╔╝███████╗███████╗██████╔╝██║   ██║██║   ██║█████╗  ██║     ███████║█████╔╝ 
██║   ██║██║   ██║██╔═══╝ ╚════██║╚════██║██╔═══╝ ██║   ██║██║   ██║██╔══╝  ██║     ██╔══██║██╔═██╗ 
╚██████╔╝╚██████╔╝██║     ███████║███████║██║     ╚██████╔╝╚██████╔╝██║     ╚██████╗██║  ██║██║  ██╗
 ╚═════╝  ╚═════╝ ╚═╝     ╚══════╝╚══════╝╚═╝      ╚═════╝  ╚═════╝ ╚═╝      ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝
`

// ---- OWL UI KIT (cyan "owl" house style) — stdlib only. Shared across the suite ----
// CYAN is the primary brand/frame colour; red is reserved for errors and CRITICAL/HIGH.
const (
	R   = "\033[91m"
	GRN = "\033[92m"
	YLW = "\033[93m"
	CY  = "\033[96m"
	W   = "\033[97m"
	B   = "\033[1m"
	X   = "\033[0m"
	MG  = "\033[95m"
	DIM = "\033[2m"
	OR  = "\033[38;5;208m"
	GY  = "\033[90m"
	DR  = CY // legacy alias (was dark-red frame) → cyan
	CYN = CY // legacy alias
	MAG = MG // legacy alias
)

var noColor = os.Getenv("NO_COLOR") != "" || !isatty()

func isatty() bool { fi, _ := os.Stdout.Stat(); return (fi.Mode() & os.ModeCharDevice) != 0 }

func col(s string, c ...string) string {
	if noColor {
		return s
	}
	return strings.Join(c, "") + s + X
}

func clear() {
	if noColor {
		fmt.Println()
		return
	}
	fmt.Print("\033[H\033[2J")
}

func line(w int) { fmt.Println(col(strings.Repeat("─", w), DR)) }

func okMsg(s string) { fmt.Println("  " + col("[✔] ", GRN+B) + col(s, W)) }

func errMsg(s string) { fmt.Println("  " + col("[✘] ", R+B) + col(s, R)) }

func warnMsg(s string) { fmt.Println("  " + col("[!] ", OR+B) + col(s, YLW)) }

func info(s string) { fmt.Println("  " + col("[*] ", CY) + col(s, DIM+W)) }

func rule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func banner() {
	fmt.Println(col(BANNER, CY))
	fmt.Println("  " + col(SUITE+"  ", B+MG) + col("v"+VERSION, YLW))
	fmt.Println("  " + col(SUBLINE, W))
	fmt.Println()
	fmt.Println("  " + col("Developer : ", DIM) + col(AUTHOR, CY) +
		col("   |   Website : ", DIM) + col(WEBSITE, CY))
	rule()
	fmt.Println()
}

var stdin = bufio.NewReader(os.Stdin)

func prompt(label string) string {
	fmt.Print("  " + col("[»] ", YLW) + col(label+": ", W))
	s, err := stdin.ReadString('\n')
	if err != nil && s == "" {
		fmt.Println()
		os.Exit(0) // stdin closed (Ctrl-D / end of piped input)
	}
	return strings.TrimSpace(s)
}

func pause() {
	fmt.Print(col("\n  [↩] Press Enter to continue...", YLW))
	stdin.ReadString('\n')
}

func menu(title string, items []menuEntry) string {
	clear()
	banner()
	fmt.Println("  " + col("⬡  "+title, B+CY))
	fmt.Println()
	for i, it := range items {
		fmt.Println("  " + col(pad(fmt.Sprintf("[%d]", i+1), 4), CY+B) + "  " +
			col(pad(it.Label, 26), W) + col("─ "+it.Desc, DIM))
	}
	fmt.Println()
	fmt.Println("  " + col(pad("[H]", 4), YLW+B) + "  " + col(pad("Help & Usage", 26), W) + col("─ How to use, every option, CLI flags & examples", DIM))
	fmt.Println("  " + col(pad("[0]", 4), R+B) + "  " + col(pad("Exit", 26), W) + col("─ Quit "+APPNAME, DIM))
	fmt.Println()
	rule()
	return prompt("Select option")
}

func pad(s string, n int) string {
	if vlen(s) >= n {
		return s
	}
	return s + strings.Repeat(" ", n-vlen(s))
}

func vlen(s string) int {
	n := 0
	for range s {
		n++
	}
	return n
}

func table(headers []string, rows [][]string) {
	w := make([]int, len(headers))
	for i, h := range headers {
		w[i] = vlen(h)
	}
	for _, r := range rows {
		for i, c := range r {
			if i < len(w) && vlen(c) > w[i] {
				w[i] = vlen(c)
			}
		}
	}
	var hb strings.Builder
	for i, h := range headers {
		hb.WriteString(col(pad(h, w[i]), CY+B))
		if i < len(headers)-1 {
			hb.WriteString(col(" │ ", DR))
		}
	}
	fmt.Println("  " + hb.String())
	seg := make([]string, len(w))
	for i := range w {
		seg[i] = strings.Repeat("─", w[i])
	}
	fmt.Println("  " + col(strings.Join(seg, "─┼─"), DR))
	for _, r := range rows {
		var rb strings.Builder
		for i := range headers {
			v := ""
			if i < len(r) {
				v = r[i]
			}
			rb.WriteString(col(pad(v, w[i]), W))
			if i < len(headers)-1 {
				rb.WriteString(col(" │ ", DR))
			}
		}
		fmt.Println("  " + rb.String())
	}
}

func sectionHead(s string) {
	fmt.Println()
	rule()
	fmt.Println("  " + col("⬡  "+s, B+CY))
	rule()
}
