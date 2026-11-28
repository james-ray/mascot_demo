package main

import (
	"sync/atomic"
	"time"
)

// Per-party counters.
type Stats struct {
	bytes  atomic.Int64 // bytes sent (including frame headers)
	msgs   atomic.Int64 // messages sent
	ecMul  atomic.Int64 // elliptic-curve scalar multiplications (public-key operations)
	pkOT   atomic.Int64 // OTs done with Endemic OT (public-key); counted on the OT sender side only
	extOT  atomic.Int64 // OTs obtained by IKNP extension; counted on the OT sender side only
	Phases []PhaseStat
}

type PhaseStat struct {
	Name                            string
	Bytes, Msgs, ECMul, PkOT, ExtOT int64
	Dur                             time.Duration
}

func (s *Stats) snap() PhaseStat {
	return PhaseStat{Bytes: s.bytes.Load(), Msgs: s.msgs.Load(), ECMul: s.ecMul.Load(),
		PkOT: s.pkOT.Load(), ExtOT: s.extOT.Load()}
}

func (s *Stats) Phase(name string, f func() error) error {
	a := s.snap()
	t0 := time.Now()
	err := f()
	b := s.snap()
	s.Phases = append(s.Phases, PhaseStat{
		Name: name, Dur: time.Since(t0),
		Bytes: b.Bytes - a.Bytes, Msgs: b.Msgs - a.Msgs, ECMul: b.ECMul - a.ECMul,
		PkOT: b.PkOT - a.PkOT, ExtOT: b.ExtOT - a.ExtOT,
	})
	return err
}

// Merges the 3 parties' phase stats: bytes/counts are summed, time is the max (wall clock).
func MergePhases(all []*Stats) []PhaseStat {
	var out []PhaseStat
	idx := map[string]int{}
	for _, s := range all {
		if s == nil {
			continue
		}
		for _, p := range s.Phases {
			i, ok := idx[p.Name]
			if !ok {
				idx[p.Name] = len(out)
				out = append(out, PhaseStat{Name: p.Name})
				i = len(out) - 1
			}
			o := &out[i]
			o.Bytes += p.Bytes
			o.Msgs += p.Msgs
			o.ECMul += p.ECMul
			o.PkOT += p.PkOT
			o.ExtOT += p.ExtOT
			if p.Dur > o.Dur {
				o.Dur = p.Dur
			}
		}
	}
	return out
}
