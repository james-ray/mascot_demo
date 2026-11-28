package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"
)

const nParties = 3

type result struct {
	out   Fe
	stats *Stats
	err   error
}

func RunParty(id int, cfg Config, addrs []string) result {
	stats := &Stats{}
	nt, err := Connect(id, addrs, stats)
	if err != nil {
		return result{stats: stats, err: err}
	}
	defer nt.Close()
	n := len(addrs)
	p := &Party{id: id, n: n, cfg: cfg, net: nt, stats: stats, alpha: RandFe(),
		copeH: make([]*copeHolder, n), copeI: make([]*copeInputter, n),
		iknpS: make([]*iknpSender, n), iknpR: make([]*iknpReceiver, n)}
	p.vlogf("connected to %d parties; local MAC key share α_%d = %d (nobody knows the global α = Σα_i)", n, id, p.alpha)
	triples, masks, err := p.Preprocess()
	if err != nil {
		p.logf("ABORT: %v", err)
		return result{stats: stats, err: err}
	}
	out, err := p.Online(triples, masks)
	if err != nil {
		p.logf("ABORT: %v", err)
		return result{stats: stats, err: err}
	}
	p.logf("✔ final output out = %d (MAC check passed)", out)
	return result{out: out, stats: stats}
}

func localAddrs(basePort int) []string {
	a := make([]string, nParties)
	for i := range a {
		a[i] = fmt.Sprintf("127.0.0.1:%d", basePort+i)
	}
	return a
}

// Starts 3 parties (goroutines) in one process; they talk over real TCP loopback connections.
func runLocal(cfg Config, basePort int) []result {
	addrs := localAddrs(basePort)
	res := make([]result, nParties)
	done := make(chan struct{})
	for i := 0; i < nParties; i++ {
		go func(i int) {
			res[i] = RunParty(i, cfg, addrs)
			done <- struct{}{}
		}(i)
	}
	for i := 0; i < nParties; i++ {
		<-done
	}
	return res
}

func expected(x, y uint64) Fe {
	X, Y := Fe(x%P), Fe(y%P)
	return X.Mul(Y).Mul(X.Add(Y))
}

func human(b int64) string {
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.2f MB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(b)/(1<<10))
	}
	return fmt.Sprintf("%d B", b)
}

func ms(d time.Duration) string { return fmt.Sprintf("%.1f ms", float64(d.Microseconds())/1000) }

func printPhases(title string, ph []PhaseStat) {
	fmt.Printf("\n=== %s ===\n", title)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(w, "phase\ttime(wall)\tbytes sent\tmsgs\tEC scalar-mul\tpk-OT (Endemic)\text-OT (IKNP)\t")
	var tot PhaseStat
	for _, p := range ph {
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%d\t%d\t\n", p.Name, ms(p.Dur), human(p.Bytes), p.Msgs, p.ECMul, p.PkOT, p.ExtOT)
		tot.Dur += p.Dur
		tot.Bytes += p.Bytes
		tot.Msgs += p.Msgs
		tot.ECMul += p.ECMul
		tot.PkOT += p.PkOT
		tot.ExtOT += p.ExtOT
	}
	fmt.Fprintf(w, "TOTAL\t%s\t%s\t%d\t%d\t%d\t%d\t\n", ms(tot.Dur), human(tot.Bytes), tot.Msgs, tot.ECMul, tot.PkOT, tot.ExtOT)
	w.Flush()
}

func commonFlags(fs *flag.FlagSet, cfg *Config) {
	fs.StringVar(&cfg.OT, "ot", "iknp", "OT backend for triple generation: iknp | endemic")
	fs.BoolVar(&cfg.Sacrifice, "sacrifice", true, "check triples by sacrificing")
	fs.IntVar(&cfg.Triples, "triples", 2, "number of Beaver triples to generate (>=2)")
	fs.IntVar(&cfg.Masks, "masks", 2, "number of random input masks r to generate (>=2)")
	fs.Uint64Var(&cfg.X, "x", 7, "P0's private input x")
	fs.Uint64Var(&cfg.Y, "y", 5, "P1's private input y")
	fs.StringVar(&cfg.Cheat, "cheat", "none", "none | triple (P1 corrupts triple #0) | mac (P2 corrupts an opened share)")
	fs.BoolVar(&cfg.Verbose, "v", false, "verbose logs")
}

func validate(cfg Config) {
	if cfg.Triples < 2 || cfg.Masks < 2 || (cfg.OT != "iknp" && cfg.OT != "endemic") {
		fmt.Fprintln(os.Stderr, "need --triples>=2, --masks>=2, --ot iknp|endemic")
		os.Exit(2)
	}
}

func cmdRun(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	var cfg Config
	commonFlags(fs, &cfg)
	port := fs.Int("port", 9100, "base TCP port (uses port..port+2)")
	fs.Parse(args)
	validate(cfg)
	fmt.Printf("MASCOT demo: 3 parties, F_p (p=2^61-1), OT=%s, sacrifice=%v, triples=%d, cheat=%s\n",
		cfg.OT, cfg.Sacrifice, cfg.Triples, cfg.Cheat)
	fmt.Printf("circuit: out = (x·y)·(x+y), x=%d (private to P0), y=%d (private to P1)\n\n", cfg.X, cfg.Y)
	res := runLocal(cfg, *port)
	var all []*Stats
	for _, r := range res {
		all = append(all, r.stats)
	}
	printPhases("Cost per phase (summed over 3 parties; time = slowest party)", MergePhases(all))
	exp := expected(cfg.X, cfg.Y)
	fmt.Printf("\nplaintext reference (x·y)·(x+y) mod p = %d\n", exp)
	for i, r := range res {
		if r.err != nil {
			fmt.Printf("P%d: ABORT (%v)\n", i, r.err)
		} else {
			mark := "✔ correct"
			if r.out != exp {
				mark = "✘ WRONG! (MAC check passed but the result is wrong -- triples were not checked)"
			}
			fmt.Printf("P%d: out = %d  %s\n", i, r.out, mark)
		}
	}
}

func cmdParty(args []string) {
	fs := flag.NewFlagSet("party", flag.ExitOnError)
	var cfg Config
	commonFlags(fs, &cfg)
	id := fs.Int("id", 0, "party id 0..2")
	addrs := fs.String("addrs", "127.0.0.1:9000,127.0.0.1:9001,127.0.0.1:9002", "comma-separated addresses of P0,P1,P2")
	fs.Parse(args)
	validate(cfg)
	r := RunParty(*id, cfg, strings.Split(*addrs, ","))
	printPhases(fmt.Sprintf("Cost per phase for P%d (this party only)", *id), r.stats.Phases)
	if r.err != nil {
		os.Exit(1)
	}
}

func cmdBench(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	n := fs.Int("triples", 100, "number of triples")
	port := fs.Int("port", 9200, "base port")
	fs.Parse(args)

	type cfgRun struct {
		name string
		cfg  Config
	}
	base := Config{Triples: *n, Masks: 2, X: 7, Y: 5, Cheat: "none", Quiet: true}
	mk := func(ot string, sac bool, cheat string) Config {
		c := base
		c.OT, c.Sacrifice, c.Cheat = ot, sac, cheat
		return c
	}
	runs := []cfgRun{
		{"endemic+sac", mk("endemic", true, "none")},
		{"iknp+sac", mk("iknp", true, "none")},
		{"endemic+nosac", mk("endemic", false, "none")},
		{"iknp+nosac", mk("iknp", false, "none")},
	}
	ph := map[string][]PhaseStat{}
	for i, r := range runs {
		fmt.Printf("running %-14s (triples=%d) ...\n", r.name, *n)
		res := runLocal(r.cfg, *port+10*i)
		var all []*Stats
		for _, x := range res {
			if x.err != nil {
				fmt.Println("error:", x.err)
				os.Exit(1)
			}
			all = append(all, x.stats)
		}
		ph[r.name] = MergePhases(all)
	}
	get := func(name, prefix string) PhaseStat {
		for _, p := range ph[name] {
			if strings.HasPrefix(p.Name, prefix) {
				return p
			}
		}
		return PhaseStat{}
	}
	sum := func(name string, prefixes ...string) PhaseStat {
		var t PhaseStat
		for _, pre := range prefixes {
			p := get(name, pre)
			t.Dur += p.Dur
			t.Bytes += p.Bytes
			t.ECMul += p.ECMul
			t.PkOT += p.PkOT
			t.ExtOT += p.ExtOT
			t.Msgs += p.Msgs
		}
		return t
	}
	prep := []string{"1 ", "2 ", "3 ", "4 ", "5 ", "6 "}

	// ---------- Comparison 1: direct Endemic OT vs IKNP extension ----------
	fmt.Printf("\n==================== Comparison A: OTs for triple multiplication -- direct Endemic OT vs IKNP extension (sacrifice=on, %d triples, summed over 3 parties) ====================\n", *n)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(w, "metric\tEndemic (public-key per OT)\tIKNP (128 base OTs + extension)\tEndemic / IKNP\t")
	E := sum("endemic+sac", "2 ", "3 ")
	I := sum("iknp+sac", "2 ", "3 ")
	ratio := func(a, b float64) string {
		if b == 0 {
			return "∞"
		}
		return fmt.Sprintf("%.1fx", a/b)
	}
	fmt.Fprintf(w, "OT-related phases time (IKNP setup + OT-multiply)\t%s\t%s\t%s\t\n", ms(E.Dur), ms(I.Dur), ratio(float64(E.Dur), float64(I.Dur)))
	fmt.Fprintf(w, "OT-related phases bytes\t%s\t%s\t%s\t\n", human(E.Bytes), human(I.Bytes), ratio(float64(E.Bytes), float64(I.Bytes)))
	fmt.Fprintf(w, "EC scalar mults (public-key ops)\t%d\t%d\t%s\t\n", E.ECMul, I.ECMul, ratio(float64(E.ECMul), float64(I.ECMul)))
	fmt.Fprintf(w, "public-key OTs (Endemic)\t%d\t%d\t\t\n", E.PkOT, I.PkOT)
	fmt.Fprintf(w, "extended OTs (IKNP)\t%d\t%d\t\t\n", E.ExtOT, I.ExtOT)
	ot := float64(*n * KBits * 6)
	fmt.Fprintf(w, "avg bytes per OT\t%.1f B\t%.1f B\t\t\n", float64(E.Bytes)/ot, float64(I.Bytes)/ot)
	fmt.Fprintf(w, "avg time per OT (wall clock)\t%.2f µs\t%.2f µs\t\t\n", float64(E.Dur.Nanoseconds())/ot/1000, float64(I.Dur.Nanoseconds())/ot/1000)
	PE, PI := sum("endemic+sac", prep...), sum("iknp+sac", prep...)
	fmt.Fprintf(w, "whole preprocessing time\t%s\t%s\t%s\t\n", ms(PE.Dur), ms(PI.Dur), ratio(float64(PE.Dur), float64(PI.Dur)))
	fmt.Fprintf(w, "whole preprocessing bytes\t%s\t%s\t%s\t\n", human(PE.Bytes), human(PI.Bytes), ratio(float64(PE.Bytes), float64(PI.Bytes)))
	w.Flush()
	fmt.Println("  * 6 directed party pairs; each triple needs 61 OTs per pair (one per bit of a).")
	fmt.Println("  * IKNP base OTs are done once (128 per pair); after that each OT costs only AES/SHA + 16 bytes, so the gap grows with the number of triples.")

	// ---------- Comparison 2: with / without sacrifice ----------
	fmt.Printf("\n==================== Comparison B: triple sacrifice check -- with vs without (OT=iknp, %d triples, summed over 3 parties) ====================\n", *n)
	w = tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(w, "phase\tno-sacrifice time\tno-sacrifice bytes\tsacrifice time\tsacrifice bytes\t")
	for _, pre := range []string{"1 ", "2 ", "3 ", "4 ", "5 ", "6 "} {
		a, b := get("iknp+nosac", pre), get("iknp+sac", pre)
		name := a.Name
		if name == "" {
			name = b.Name
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t\n", name, ms(a.Dur), human(a.Bytes), ms(b.Dur), human(b.Bytes))
	}
	A, B := sum("iknp+nosac", prep...), sum("iknp+sac", prep...)
	fmt.Fprintf(w, "preprocessing total\t%s\t%s\t%s\t%s\t\n", ms(A.Dur), human(A.Bytes), ms(B.Dur), human(B.Bytes))
	fmt.Fprintf(w, "amortized per triple\t%.1f µs\t%s\t%.1f µs\t%s\t\n",
		float64(A.Dur.Microseconds())/float64(*n), human(A.Bytes/int64(*n)), float64(B.Dur.Microseconds())/float64(*n), human(B.Bytes/int64(*n)))
	w.Flush()
	fmt.Printf("  * sacrifice overhead: %.2fx bytes, %.2fx time (extra a·b̂ multiplication corrections + authenticating b̂,ĉ + two rounds opening ρ,σ + MAC check)\n",
		float64(B.Bytes)/float64(A.Bytes), float64(B.Dur)/float64(A.Dur))
	EA, EB := sum("endemic+nosac", prep...), sum("endemic+sac", prep...)
	fmt.Printf("  * (with the Endemic backend: no-sac %s / %s, sac %s / %s)\n", ms(EA.Dur), human(EA.Bytes), ms(EB.Dur), human(EB.Bytes))

	// ---------- Comparison 3: cheating detection ----------
	fmt.Printf("\n==================== Comparison C: outcome when P1 tampers with triple #0 (c = a·b + 1) ====================\n")
	for i, sac := range []bool{false, true} {
		c := mk("iknp", sac, "triple")
		c.Triples = 2
		res := runLocal(c, *port+100+10*i)
		r := res[0]
		var msg string
		switch {
		case r.err != nil:
			msg = "cheating detected, abort: " + r.err.Error()
		case r.out != expected(c.X, c.Y):
			msg = fmt.Sprintf("MAC check passed, but output %d ≠ correct value %d -- the wrong result went undetected!", r.out, expected(c.X, c.Y))
		default:
			msg = "output correct"
		}
		fmt.Printf("sacrifice=%-5v → %s\n", sac, msg)
	}
	fmt.Println("  * MACs only guarantee that opened values match the authenticated values, not that a triple satisfies c=a·b; the latter needs sacrifice.")
}

func usage() {
	fmt.Println(`MASCOT (COPE + OT) Beaver-triple demo, 3 parties

  mascot-demo run   [flags]   start 3 parties in one process (TCP loopback), run preprocessing + the online circuit
  mascot-demo party --id N [--addrs a0,a1,a2] [flags]   run a single party as its own process
  mascot-demo bench [--triples 100]   compare Endemic vs IKNP, sacrifice vs no sacrifice, and cheating detection

flags (run/party):
  --ot iknp|endemic   --sacrifice=true|false   --triples 2   --masks 2
  --x 7 --y 5   --cheat none|triple|mac   -v`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run":
		cmdRun(os.Args[2:])
	case "party":
		cmdParty(os.Args[2:])
	case "bench":
		cmdBench(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}
