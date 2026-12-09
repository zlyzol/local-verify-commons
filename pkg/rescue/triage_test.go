package rescue

import (
	"strings"
	"testing"
)

func boolPtr(v bool) *bool { return &v }

func TestTriageVerdictsAndTimeline(t *testing.T) {
	t.Run("completed swap", func(t *testing.T) {
		res := Triage(Observation{
			TxID:                 "tx-completed",
			Rail:                 "mayachain",
			Chain:                "ETH",
			Asset:                "ETH.ETH",
			AmountBase:           100_000_000,
			InboundObserved:      true,
			InboundConfirmations: 12,
			InboundRequiredConfs: 12,
			SwapCompleted:        true,
			OutboundSigned:       true,
			OutboundTxID:         "zec-out-123",
		})
		if res.Verdict != "completed" || res.Recoverable != "yes" {
			t.Fatalf("unexpected verdict=%s recoverable=%s", res.Verdict, res.Recoverable)
		}
		if len(res.Timeline) != 3 || res.Timeline[2].State != "completed" {
			t.Fatalf("unexpected timeline: %+v", res.Timeline)
		}
	})

	t.Run("auto refunded", func(t *testing.T) {
		res := Triage(Observation{
			TxID:            "tx-refund",
			Rail:            "mayachain",
			Chain:           "ETH",
			Asset:           "ETH.ETH",
			InboundObserved: true,
			RefundSeen:      true,
			RefundTxID:      "eth-refund-99",
			RefundHeight:    19594800,
			RefundReason:    "slippage limit exceeded",
		})
		if res.Verdict != "auto_refunded" || !strings.Contains(res.WhatHappened, "slippage limit exceeded") {
			t.Fatalf("unexpected refund triage: %+v", res)
		}
		if len(res.Timeline) != 2 || res.Timeline[1].Name != "refund_issued" {
			t.Fatalf("unexpected timeline: %+v", res.Timeline)
		}
	})

	t.Run("atomic expired user claimable", func(t *testing.T) {
		res := Triage(Observation{
			TxID:            "btc-lock-abc",
			Rail:            "maker_atomic",
			Chain:           "BTC",
			Asset:           "BTC.BTC",
			InboundObserved: true,
			AtomicExpired:   true,
		})
		if res.Verdict != "atomic_expired_user_claimable" || res.Recoverable != "yes" {
			t.Fatalf("unexpected atomic expiry verdict: %+v", res)
		}
		if !strings.Contains(res.AtomicRecoveryCommand, "btc-lock-abc") {
			t.Fatalf("expected default recovery command with txid, got %q", res.AtomicRecoveryCommand)
		}
		if len(res.Timeline) != 2 || res.Timeline[1].Name != "atomic_timelock_expired" {
			t.Fatalf("unexpected atomic timeline: %+v", res.Timeline)
		}
	})

	t.Run("invalid memo with BTC 80-byte OP_RETURN lint", func(t *testing.T) {
		longUA := "u1" + strings.Repeat("a", 104)
		res := Triage(Observation{
			TxID:      "btc-long-memo",
			Rail:      "mayachain",
			Chain:     "BTC",
			Asset:     "BTC.BTC",
			Memo:      "=:z:" + longUA,
			MemoValid: boolPtr(false),
		})
		if res.Verdict != "invalid_memo" {
			t.Fatalf("expected invalid_memo, got %s", res.Verdict)
		}
		foundCapHint := false
		for _, h := range res.RetryMemoHints {
			if strings.Contains(h, "80-byte") {
				foundCapHint = true
			}
		}
		if !foundCapHint {
			t.Fatalf("expected 80-byte BTC OP_RETURN lint hint, got %v", res.RetryMemoHints)
		}
	})

	t.Run("below dust", func(t *testing.T) {
		res := Triage(Observation{
			TxID:       "btc-dust",
			Rail:       "thorchain",
			Chain:      "BTC",
			Asset:      "BTC.BTC",
			AmountBase: 5_000,
		})
		if res.Verdict != "below_dust" || res.Recoverable != "no" {
			t.Fatalf("unexpected dust verdict: %+v", res)
		}
	})

	t.Run("unsupported asset builds evidence bundle", func(t *testing.T) {
		res := Triage(Observation{
			TxID:           "eth-bad-token",
			Rail:           "mayachain",
			Chain:          "ETH",
			Asset:          "ETH.FAKE",
			AmountBase:     100_000_000,
			AssetSupported: boolPtr(false),
		})
		if res.Verdict != "unsupported_asset" || res.Recoverable != "manual" || res.EvidenceBundle == nil {
			t.Fatalf("unexpected unsupported_asset triage: %+v", res)
		}
	})

	t.Run("retired vault builds evidence bundle", func(t *testing.T) {
		res := Triage(Observation{
			TxID:           "btc-retired",
			Rail:           "thorchain",
			Chain:          "BTC",
			Asset:          "BTC.BTC",
			AmountBase:     500_000,
			ToRetiredVault: true,
		})
		if res.Verdict != "retired_vault" || res.Recoverable != "manual" || res.EvidenceBundle == nil {
			t.Fatalf("unexpected retired_vault triage: %+v", res)
		}
	})

	t.Run("outbound delayed", func(t *testing.T) {
		res := Triage(Observation{
			TxID:            "tx-delayed",
			Rail:            "thorchain",
			Chain:           "BTC",
			Asset:           "BTC.BTC",
			AmountBase:      200_000,
			InboundObserved: true,
			SwapCompleted:   true,
			OutboundDelayed: true,
		})
		if res.Verdict != "outbound_delayed" || res.Recoverable != "yes" {
			t.Fatalf("unexpected outbound_delayed triage: %+v", res)
		}
		if res.Timeline[2].Name != "outbound_queued" || res.Timeline[2].State != "in_progress" {
			t.Fatalf("unexpected delayed timeline: %+v", res.Timeline)
		}
	})

	t.Run("in flight or unknown", func(t *testing.T) {
		res := Triage(Observation{
			TxID:                 "tx-inflight",
			Rail:                 "mayachain",
			Chain:                "BTC",
			Asset:                "BTC.BTC",
			AmountBase:           200_000,
			InboundObserved:      true,
			InboundConfirmations: 1,
			InboundRequiredConfs: 3,
		})
		if res.Verdict != "in_flight_or_unknown" || res.Recoverable != "unknown" {
			t.Fatalf("unexpected in-flight triage: %+v", res)
		}
		if res.Timeline[0].State != "in_progress" {
			t.Fatalf("expected inbound_observed in_progress, got %+v", res.Timeline[0])
		}
	})
}
