// Command local-verify provides an offline, zero-telemetry CLI for verifying
// ZIP-316 Zcash Unified Addresses, cross-chain swap memos, hybrid Ed25519+ML-DSA-65
// receipts, and deterministic self-custody recovery verdicts.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/zlyzol/local-verify-commons/pkg/receipts"
	"github.com/zlyzol/local-verify-commons/pkg/rescue"
	"github.com/zlyzol/local-verify-commons/pkg/zecua"
)

func usage() {
	fmt.Fprintf(os.Stderr, `local-verify — offline zero-custody privacy verification CLI

Usage:
  local-verify zec-ua [--narrow=orchard|sapling|shielded] <zcash-address>
  local-verify lint-memo <chain> <memo>
  local-verify verify-receipt <receipt.json>
  local-verify triage <observation.json>
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "zec-ua":
		fs := flag.NewFlagSet("zec-ua", flag.ExitOnError)
		narrow := fs.String("narrow", "", "optional deterministic narrowing mode: orchard | sapling | shielded")
		_ = fs.Parse(os.Args[2:])
		if fs.NArg() != 1 {
			usage()
			os.Exit(2)
		}
		addr := fs.Arg(0)
		dec, err := zecua.DecodeAddress(addr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		out := map[string]any{"decoded": dec}
		if *narrow != "" {
			var allowed []uint32
			switch strings.ToLower(*narrow) {
			case "orchard":
				allowed = []uint32{zecua.TypecodeOrchard}
			case "sapling":
				allowed = []uint32{zecua.TypecodeSapling}
			case "shielded":
				allowed = []uint32{zecua.TypecodeOrchard, zecua.TypecodeSapling}
			default:
				fmt.Fprintf(os.Stderr, "error: unknown --narrow mode %q\n", *narrow)
				os.Exit(2)
			}
			nr, err := zecua.NarrowToShieldedUA(addr, allowed)
			if err != nil {
				fmt.Fprintf(os.Stderr, "narrow error: %v\n", err)
				os.Exit(1)
			}
			out["narrowed"] = nr
		}
		printJSON(out)

	case "lint-memo":
		if len(os.Args) != 4 {
			usage()
			os.Exit(2)
		}
		chain, memo := os.Args[2], os.Args[3]
		problems := rescue.LintMemo(chain, memo)
		printJSON(map[string]any{
			"chain":      strings.ToUpper(chain),
			"memo_bytes": len(memo),
			"valid":      len(problems) == 0,
			"problems":   problems,
		})
		if len(problems) > 0 {
			os.Exit(1)
		}

	case "verify-receipt":
		if len(os.Args) != 3 {
			usage()
			os.Exit(2)
		}
		raw, err := os.ReadFile(os.Args[2])
		if err != nil {
			fmt.Fprintf(os.Stderr, "read error: %v\n", err)
			os.Exit(1)
		}
		var r receipts.SignedSwapReceipt
		if err := json.Unmarshal(raw, &r); err != nil {
			fmt.Fprintf(os.Stderr, "json error: %v\n", err)
			os.Exit(1)
		}
		if err := receipts.Verify(&r); err != nil {
			fmt.Fprintf(os.Stderr, "verification FAILED: %v\n", err)
			os.Exit(1)
		}
		printJSON(map[string]any{
			"verified":   true,
			"receipt_id": r.Receipt.ReceiptID,
			"rail":       r.Receipt.Rail,
			"digest_hex": r.DigestHex,
		})

	case "triage":
		if len(os.Args) != 3 {
			usage()
			os.Exit(2)
		}
		raw, err := os.ReadFile(os.Args[2])
		if err != nil {
			fmt.Fprintf(os.Stderr, "read error: %v\n", err)
			os.Exit(1)
		}
		var obs rescue.Observation
		if err := json.Unmarshal(raw, &obs); err != nil {
			fmt.Fprintf(os.Stderr, "json error: %v\n", err)
			os.Exit(1)
		}
		printJSON(rescue.Triage(obs))

	default:
		usage()
		os.Exit(2)
	}
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
