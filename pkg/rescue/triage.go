// Package rescue implements zero-custody deterministic swap triage & guided recovery
// (local-first cross-chain diagnostic and recovery rules).
//
// Zero custody invariant: never holds user keys or executes unilateral fund moves.
// Produces deterministic verdicts, linted retry memos, support evidence bundles,
// and user-signed atomic cancel/refund instructions.
package rescue

import (
	"fmt"
	"strings"
)

// DustThresholds maps chain prefix to minimum protocol-recognized base units (1e8/sats).
var DustThresholds = map[string]int64{
	"BTC":  10_000,
	"LTC":  10_000,
	"BCH":  10_000,
	"DOGE": 100_000_000,
	"ZEC":  10_000,
	"ETH":  0,
	"ARB":  0,
	"XMR":  10_000,
}

type Observation struct {
	TxID                    string `json:"txid"`
	Rail                    string `json:"rail"` // "thorchain" | "mayachain" | "maker_atomic" | "maker_fast_fill"
	Chain                   string `json:"chain"`
	Asset                   string `json:"asset"`
	AmountBase              int64  `json:"amount_base"`
	Memo                    string `json:"memo,omitempty"`
	MemoValid               *bool  `json:"memo_valid,omitempty"`
	AssetSupported          *bool  `json:"asset_supported,omitempty"`
	ToRetiredVault          bool   `json:"to_retired_vault,omitempty"`
	RefundSeen              bool   `json:"refund_seen,omitempty"`
	RefundTxID              string `json:"refund_txid,omitempty"`
	RefundHeight            int64  `json:"refund_height,omitempty"`
	RefundReason            string `json:"refund_reason,omitempty"`
	AtomicExpired           bool   `json:"atomic_expired,omitempty"`
	AtomicCancelTxTemplate  string `json:"atomic_cancel_tx_template,omitempty"`
	InboundObserved         bool   `json:"inbound_observed,omitempty"`
	InboundConfirmations    int    `json:"inbound_confirmations,omitempty"`
	InboundRequiredConfs    int    `json:"inbound_required_confs,omitempty"`
	SwapCompleted           bool   `json:"swap_completed,omitempty"`
	OutboundDelayed         bool   `json:"outbound_delayed,omitempty"`
	OutboundSigned          bool   `json:"outbound_signed,omitempty"`
	OutboundTxID            string `json:"outbound_txid,omitempty"`
}

type StageStatus struct {
	Name   string `json:"name"`
	State  string `json:"state"` // "completed" | "in_progress" | "pending" | "failed"
	Detail string `json:"detail"`
}

type TriageResult struct {
	TxID                  string         `json:"txid"`
	Verdict               string         `json:"verdict"`
	Headline              string         `json:"headline"`
	WhatHappened          string         `json:"what_happened"`
	NextAction            string         `json:"next_action"`
	Recoverable           string         `json:"recoverable"` // "yes" | "no" | "manual" | "unknown"
	RetryMemoHints        []string       `json:"retry_memo_hints,omitempty"`
	AtomicRecoveryCommand string         `json:"atomic_recovery_command,omitempty"`
	EvidenceBundle        map[string]any `json:"evidence_bundle,omitempty"`
	Timeline              []StageStatus  `json:"timeline"`
}

// LintMemo checks THORChain/MAYA swap memo structure and 80-byte BTC OP_RETURN limits.
func LintMemo(chain, memo string) []string {
	var problems []string
	trimmed := strings.TrimSpace(memo)
	if trimmed == "" {
		return []string{"memo is empty — expected =:ASSET:DESTADDR (e.g. =:ZEC.ZEC:<addr>)"}
	}
	upper := strings.ToUpper(trimmed)
	if !strings.HasPrefix(trimmed, "=") && !strings.HasPrefix(upper, "SWAP") {
		problems = append(problems, `memo should start with "=" or "SWAP"`)
	}
	parts := strings.Split(trimmed, ":")
	if len(parts) < 3 || strings.TrimSpace(parts[1]) == "" || strings.TrimSpace(parts[2]) == "" {
		problems = append(problems, "memo needs at least =:ASSET:DESTADDR")
	}
	if strings.EqualFold(chain, "BTC") && len(trimmed) > 80 {
		problems = append(problems, fmt.Sprintf("complete memo is %d bytes — exceeds BTC 80-byte OP_RETURN limit", len(trimmed)))
	}
	return problems
}

// DeriveTimeline builds the normalized swap lifecycle stages from observable chain facts.
func DeriveTimeline(obs Observation) []StageStatus {
	stages := make([]StageStatus, 0, 5)

	// 1. Inbound observation
	if obs.InboundObserved {
		detail := "inbound transaction observed"
		if obs.InboundRequiredConfs > 0 {
			detail = fmt.Sprintf("%d/%d confirmations", obs.InboundConfirmations, obs.InboundRequiredConfs)
		}
		state := "completed"
		if obs.InboundRequiredConfs > 0 && obs.InboundConfirmations < obs.InboundRequiredConfs {
			state = "in_progress"
		}
		stages = append(stages, StageStatus{Name: "inbound_observed", State: state, Detail: detail})
	} else {
		stages = append(stages, StageStatus{Name: "inbound_observed", State: "pending", Detail: "waiting for inbound confirmation"})
	}

	// 2. Execution / Refund
	if obs.RefundSeen {
		reason := obs.RefundReason
		if reason == "" {
			reason = "protocol refund triggered"
		}
		stages = append(stages, StageStatus{
			Name:   "refund_issued",
			State:  "completed",
			Detail: fmt.Sprintf("%s (refund txid: %s)", reason, obs.RefundTxID),
		})
		return stages
	}

	if obs.AtomicExpired {
		stages = append(stages, StageStatus{
			Name:   "atomic_timelock_expired",
			State:  "failed",
			Detail: "timelock reached — user-exercisable L1 refund available without maker cooperation",
		})
		return stages
	}

	if obs.SwapCompleted {
		stages = append(stages, StageStatus{Name: "swap_executed", State: "completed", Detail: "swap executed"})
	} else if obs.InboundObserved {
		stages = append(stages, StageStatus{Name: "swap_executed", State: "in_progress", Detail: "executing swap"})
	} else {
		stages = append(stages, StageStatus{Name: "swap_executed", State: "pending", Detail: "awaiting inbound"})
	}

	// 3. Outbound
	if obs.OutboundSigned {
		stages = append(stages, StageStatus{
			Name:   "outbound_sent",
			State:  "completed",
			Detail: fmt.Sprintf("outbound signed and broadcast (%s)", obs.OutboundTxID),
		})
	} else if obs.OutboundDelayed {
		stages = append(stages, StageStatus{
			Name:   "outbound_queued",
			State:  "in_progress",
			Detail: "outbound delayed by security queue or vault churn",
		})
	} else {
		stages = append(stages, StageStatus{
			Name:   "outbound_sent",
			State:  "pending",
			Detail: "waiting for outbound settlement",
		})
	}
	return stages
}

// Triage computes a deterministic verdict and self-custody recovery action from observed facts.
func Triage(obs Observation) TriageResult {
	res := TriageResult{
		TxID:     obs.TxID,
		Timeline: DeriveTimeline(obs),
	}

	if obs.OutboundSigned {
		res.Verdict = "completed"
		res.Headline = "Swap settled"
		res.WhatHappened = fmt.Sprintf("Outbound payout broadcast (%s). Verify receipt locally in your wallet (never export account viewing keys).", obs.OutboundTxID)
		res.NextAction = "Check your receiving wallet for the confirmed note/output."
		res.Recoverable = "yes"
		return res
	}

	if obs.RefundSeen {
		res.Verdict = "auto_refunded"
		res.Headline = "Protocol issued an automatic refund"
		res.WhatHappened = fmt.Sprintf("Automatic refund minus network fee issued at height %d (refund txid: %s).", obs.RefundHeight, obs.RefundTxID)
		if obs.RefundReason != "" {
			res.WhatHappened += " Reason: " + obs.RefundReason
		}
		res.NextAction = "No custody action needed — verify refund arrival in your origin wallet."
		res.Recoverable = "yes"
		return res
	}

	if obs.AtomicExpired {
		res.Verdict = "atomic_expired_user_claimable"
		res.Headline = "Atomic swap timelock expired — self-custody refund ready"
		res.WhatHappened = "The maker did not complete the counter-leg before the L1 timelock expired."
		res.NextAction = "Broadcast the user-signed L1 cancel/refund transaction from your own wallet — zero maker cooperation required."
		res.Recoverable = "yes"
		if obs.AtomicCancelTxTemplate != "" {
			res.AtomicRecoveryCommand = obs.AtomicCancelTxTemplate
		} else {
			res.AtomicRecoveryCommand = fmt.Sprintf("eigenwallet-cli cancel-and-refund --swap-tx %s", obs.TxID)
		}
		return res
	}

	if obs.MemoValid != nil && !*obs.MemoValid {
		res.Verdict = "invalid_memo"
		res.Headline = "Invalid swap memo"
		res.WhatHappened = "The inbound swap memo failed protocol parsing, so the swap could not execute."
		res.NextAction = "Wait for the automatic protocol refund (minus outbound fee), then retry using the linted memo fixes below."
		res.Recoverable = "yes"
		res.RetryMemoHints = LintMemo(obs.Chain, obs.Memo)
		return res
	}

	chainKey := strings.ToUpper(strings.Split(obs.Asset, ".")[0])
	if chainKey == "" {
		chainKey = strings.ToUpper(obs.Chain)
	}
	if threshold, ok := DustThresholds[chainKey]; ok && threshold > 0 && obs.AmountBase > 0 && obs.AmountBase < threshold {
		res.Verdict = "below_dust"
		res.Headline = "Deposit below protocol dust threshold"
		res.WhatHappened = fmt.Sprintf("Amount %d base units is below the %s dust threshold (%d); the protocol ignores it by design.", obs.AmountBase, chainKey, threshold)
		res.NextAction = "Unrecoverable via protocol refund. Always stay above minimum quoted amount."
		res.Recoverable = "no"
		return res
	}

	if obs.AssetSupported != nil && !*obs.AssetSupported {
		res.Verdict = "unsupported_asset"
		res.Headline = "Unsupported asset sent to vault"
		res.WhatHappened = "This asset is not enabled on the target vault."
		res.NextAction = "Requires manual node-operator review — attach the deterministic evidence bundle below."
		res.Recoverable = "manual"
		res.EvidenceBundle = buildEvidence(obs)
		return res
	}

	if obs.ToRetiredVault {
		res.Verdict = "retired_vault"
		res.Headline = "Sent to a retired vault after churn"
		res.WhatHappened = "Inbound funds were sent to an expired vault address after a vault churn."
		res.NextAction = "Attach the evidence bundle below when opening a protocol support/operator recovery request."
		res.Recoverable = "manual"
		res.EvidenceBundle = buildEvidence(obs)
		return res
	}

	if obs.OutboundDelayed {
		res.Verdict = "outbound_delayed"
		res.Headline = "Swap executed — outbound in security queue"
		res.WhatHappened = "The swap completed, and the outbound payout is queued due to outbound delay or vault migration."
		res.NextAction = "Wait for the queue timer to clear; no user action needed."
		res.Recoverable = "yes"
		return res
	}

	res.Verdict = "in_flight_or_unknown"
	res.Headline = "Swap in flight or awaiting confirmation"
	res.WhatHappened = "No terminal failure detected yet."
	res.NextAction = "Keep tracking this txid and re-run triage if confirmations stall."
	res.Recoverable = "unknown"
	return res
}

func buildEvidence(obs Observation) map[string]any {
	return map[string]any{
		"txid":          obs.TxID,
		"rail":          obs.Rail,
		"chain":         obs.Chain,
		"asset":         obs.Asset,
		"amount_base":   obs.AmountBase,
		"memo":          obs.Memo,
		"memo_analysis": LintMemo(obs.Chain, obs.Memo),
		"note":          "Zero-custody deterministic evidence bundle (contains zero private keys or viewing keys).",
	}
}
