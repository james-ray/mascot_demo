# MASCOT (COPE + OT) Beaver Triple Demo: 3 parties, written in Go

Uses only the Go standard library (P-256, AES, SHA-256), with no third-party packages. Requires Go ≥ 1.21.

```
go build -o mascot-demo .
./mascot-demo run -v                  # 3 parties in one process (real TCP loopback), verbose logs
./run_3nodes.sh -v                    # 3 separate processes listening on 9000/9001/9002
./mascot-demo bench --triples 100     # prints the three comparison tables
```

## Files

| File | Contents |
|---|---|
| `field.go` | F_p with p = 2^61−1 |
| `net.go` | TCP network between the 3 parties; connections are multiplexed by tag; counts bytes and messages |
| `ot_endemic.go` | **Endemic OT** (Masny–Rindal 2019) over P-256 |
| `iknp.go` | **IKNP OT extension**: 128 Endemic base OTs, then only AES/SHA |
| `cope.go` | **COPE**: 61 base OTs (choice bits = bits of α_i) to get additive shares of α·x |
| `mascot.go` | OT multiplication for triples, COPE authentication (with consistency check), **sacrifice**, **MAC check** |
| `online.go` | Input via `x − r`, Beaver multiplication, the two-layer circuit |
| `main.go` | The `run` / `party` / `bench` commands |

## Protocol flow

**Preprocessing**
1. COPE setup: 61 Endemic OTs per directed party pair. The MAC key holder is the receiver, with the bits of α_i as choice bits.
2. IKNP setup (only with `--ot iknp`): 128 Endemic base OTs per directed party pair.
3. OT multiplication: each party samples a_i, b_i (and b̂_i when sacrifice is on).
   c = Σa_i·Σb_j, where each cross term a_i·b_j takes one OT per bit of a_i.
   The sender's inputs are (t, t+b), implemented as a random OT plus a correction d = t1 − t0 − b.
4. Authentication: COPE adds SPDZ MACs to a, b, c (plus b̂, ĉ) and the input masks r, so that Σm_i = α·x.
   It also runs MASCOT's consistency check: authenticate one extra random value, open a random linear combination, and include it in the MAC check.
5. Sacrifice (`--sacrifice=true`): get r from a coin toss, open ρ = r·b − b̂, then check that σ = r·c − ĉ − ρ·a is 0.
6. MAC check: one batched check over every value opened during preprocessing.

**Online phase**
1. Input: two random [[r]] are opened privately, one to P0 and one to P1. P0 broadcasts ε = x − r_x and P1 broadcasts ε = y − r_y, followed by a broadcast-consistency echo. Then [[x]] = [[r_x]] + ε.
2. Circuit: layer 1 computes L = x·y on the left with triple #0 and S = x + y on the right locally; layer 2 computes out = L·S with triple #1.
3. Open out, then MAC-check every value opened in the online phase (commit-then-open σ_i, check Σσ_i = 0). The result is accepted only if the check passes.

## Cheating demos (`--cheat`)

| Command | Outcome |
|---|---|
| `run --cheat triple --sacrifice=false` | P1 changes c of triple #0 to a·b+1. The MAC check **passes**, but the output becomes 432 instead of 420, and nobody notices |
| `run --cheat triple` | The sacrifice step detects that triple #0 is wrong; all parties abort |
| `run --cheat mac` | P2 tampers with its share during a Beaver opening; the online MAC check fails; all parties abort |

The two checks guard different things:
- The **MAC** only guarantees that opened values match the authenticated values.
- Only **sacrifice** guarantees that a triple actually satisfies c = a·b.

## Measurements (`bench --triples 100`, 20-core machine, summed over 3 parties)

**A. Direct Endemic OT vs IKNP extension** (sacrifice on, 36,600 OTs in total)

| | Endemic | IKNP | Ratio |
|---|---|---|---|
| Time of OT-related phases | 2249 ms | 92 ms | 24.5x |
| Bytes of OT-related phases | 2.86 MB | 1.17 MB | 2.5x |
| EC scalar multiplications | 146,406 | 3,078 | 47.6x |
| Bytes per OT (incl. 16 B multiplication corrections) | 82 B | 33 B | |

Where the difference comes from:
- Endemic: each OT sends 2 compressed points (66 B) and needs about 4 scalar multiplications.
- IKNP: each OT sends only 16 B of the u matrix plus AES/SHA work; the 768 base OTs are done once during setup.

The gap grows with the number of triples, since IKNP's base-OT cost is fixed. At 1000 triples the OT-phase time ratio is about 114x.

**B. Sacrifice on / off** (IKNP backend)

| Preprocessing total | No sacrifice | Sacrifice |
|---|---|---|
| Time | 124.5 ms | 139.1 ms |
| Bytes | 1.76 MB | 2.61 MB (1.48x) |
| Amortized per triple | 18.0 KB | 26.7 KB |

The extra cost comes from:
- one more correction value per OT, for computing a·b̂;
- authenticating two more values (b̂ and ĉ) per triple; COPE costs 61×8 B per value per party pair;
- two rounds of opening ρ and σ.

Both products share the same a, so the number of OTs does not change.

## Differences from the real MASCOT (demo simplifications)

- **Field size**: a 61-bit field, so the MAC forgery probability is about 2^-61; the paper uses a 128-bit field.
- **OT extension**: IKNP is only semi-honest secure; MASCOT uses KOS15, which is IKNP plus a cheap correlation check.
- **No Combine step**: a malicious OT sender can add an error to one correction value d in the OT multiplication. That error only affects the result when the receiver's choice bit (a bit of a) is 1. Whether sacrifice then aborts tells the attacker that bit of the honest party's a ("selective failure"). MASCOT generates τ triples with the same b and takes a random linear combination of them ("Combine"), so a few leaked bits of each a do not reveal the combined a. This demo has sacrifice only, so a few bits of a could leak.
- **Input**: when r is opened privately to the input owner, the owner just sums the shares it receives and cannot verify them. A malicious party can send r_j + e, which silently shifts the owner's input to x − e; the later MAC check still passes. MASCOT avoids this with its Π_Input: the owner authenticates its own input directly via COPE (plus the same consistency check) and then deals the value shares itself.
- **MAC check timing**: the output is opened first and MAC-checked afterwards (abort if the check fails). Standard SPDZ first MAC-checks every value opened so far, then opens the output, then checks the output, so an output computed from tampered values is never revealed.
- **hash-to-curve**: try-and-increment, not constant time.
