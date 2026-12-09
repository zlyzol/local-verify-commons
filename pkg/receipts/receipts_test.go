package receipts

import (
	"testing"

	"github.com/zlyzol/local-verify-commons/pkg/pqc"
)

func TestIssueVerifyAndRejectTamper(t *testing.T) {
	keys, err := pqc.GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	issuer, err := NewIssuer(keys)
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}

	signed, err := issuer.Issue(SwapReceiptBody{
		ReceiptID:            "sr_rcpt_test_001",
		IssuedAtUnix:         1_796_600_000,
		ExpiresAtUnix:        1_796_600_900,
		Rail:                 "maker_atomic",
		SourceAsset:          "BTC.BTC",
		DestAsset:            "XMR.XMR",
		AmountInAtomic:       "10000000",
		ExpectedOutAtomic:    "3786700000",
		MinOutAtomic:         "3748833000",
		AtomicMultiaddr:      "/onion3/example.onion/tcp/9939",
		EffectiveDestination: "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge",
		SettlementClass:      "atomic_swap",
		HoldRiskLabel:        "none_atomic_refund",
		OperatorAffiliateBps: 0,
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if err := Verify(signed); err != nil {
		t.Fatalf("Verify valid receipt failed: %v", err)
	}

	// Tamper payload amount -> must fail
	tamperedPayload := *signed
	tamperedPayload.Receipt.ExpectedOutAtomic = "9999999999"
	if err := Verify(&tamperedPayload); err == nil {
		t.Fatal("expected Verify to reject tampered ExpectedOutAtomic")
	}

	// Tamper ML-DSA-65 signature while keeping Ed25519 intact -> must fail
	tamperedPQ := *signed
	if len(tamperedPQ.Signatures.MLDSA65B64) < 10 {
		t.Fatalf("unexpected short ML-DSA-65 sig: %q", tamperedPQ.Signatures.MLDSA65B64)
	}
	first := tamperedPQ.Signatures.MLDSA65B64[0]
	replacement := byte('A')
	if first == 'A' {
		replacement = 'B'
	}
	tamperedPQ.Signatures.MLDSA65B64 = string(replacement) + tamperedPQ.Signatures.MLDSA65B64[1:]
	if err := Verify(&tamperedPQ); err == nil {
		t.Fatal("expected Verify to reject tampered ML-DSA-65 signature")
	}
}
