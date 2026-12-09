package pqc

import (
	"crypto/tls"
	"strings"
	"testing"
)

func TestHybridSignAndVerify(t *testing.T) {
	kp, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	pqPubB64, err := kp.PQPubB64()
	if err != nil {
		t.Fatalf("PQPubB64: %v", err)
	}

	payload := []byte(`{"receipt_id":"rcpt_1","amount_out_atomic":"9125000000"}`)
	_, sig, err := kp.SignHybrid(DomainReceipt, payload)
	if err != nil {
		t.Fatalf("SignHybrid: %v", err)
	}

	if err := VerifyHybrid(kp.EdPubHex(), pqPubB64, DomainReceipt, payload, sig); err != nil {
		t.Fatalf("VerifyHybrid valid failed: %v", err)
	}

	// Tampered payload must fail
	if err := VerifyHybrid(kp.EdPubHex(), pqPubB64, DomainReceipt, []byte(`{"receipt_id":"rcpt_2"}`), sig); err == nil {
		t.Fatal("expected VerifyHybrid to reject tampered payload")
	}

	// Tampered ML-DSA signature must fail even if Ed25519 is intact
	badPQ := sig
	badPQ.MLDSA65B64 = "AAAA" + badPQ.MLDSA65B64[4:]
	if err := VerifyHybrid(kp.EdPubHex(), pqPubB64, DomainReceipt, payload, badPQ); err == nil {
		t.Fatal("expected VerifyHybrid to reject tampered ML-DSA-65 signature")
	}
}

func TestQuoteEd25519AndZcashMemoCommitment(t *testing.T) {
	kp, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatalf("GenerateHybridKeypair: %v", err)
	}
	quoteJSON := []byte(`{"quote_id":"q_1","amount_in_atomic":"5000000"}`)
	digestHex, sigHex := kp.SignQuote(quoteJSON)

	if err := VerifyQuote(kp.EdPubHex(), quoteJSON, sigHex); err != nil {
		t.Fatalf("VerifyQuote failed: %v", err)
	}

	memo, err := FormatZcashMemoCommitment(digestHex, sigHex)
	if err != nil {
		t.Fatalf("FormatZcashMemoCommitment failed: %v", err)
	}
	if !strings.HasPrefix(memo, "sr1:") || len(memo) > MaxZcashEncryptedMemoBytes {
		t.Fatalf("unexpected memo format/len: %d", len(memo))
	}

	// Attempting to pass oversized non-Ed25519 signature bytes must fail
	if _, err := FormatZcashMemoCommitment(digestHex, strings.Repeat("aa", 3309)); err == nil {
		t.Fatal("expected oversized signature to be rejected for 512-byte ZEC memo")
	}
}

func TestPQCTLSConfigEnforcesTLS13AndX25519MLKEM768(t *testing.T) {
	cfg := NewPQCTLSConfig(nil)
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 min version, got %x", cfg.MinVersion)
	}
	if len(cfg.CurvePreferences) != 1 || cfg.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("expected X25519MLKEM768 curve preference, got %v", cfg.CurvePreferences)
	}
}
