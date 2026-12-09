// Package receipts issues and verifies tamper-proof hybrid Ed25519 + ML-DSA-65
// swap tracking receipts so users can verify quoted terms and recover failed swaps offline.
package receipts

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/zlyzol/local-verify-commons/pkg/pqc"
)

const DomainSwapReceipt = "lvc-v1-receipt:"

type SwapReceiptBody struct {
	ReceiptID            string `json:"receipt_id"`
	IssuedAtUnix         int64  `json:"issued_at_unix"`
	ExpiresAtUnix        int64  `json:"expires_at_unix"`
	Rail                 string `json:"rail"` // "maker_atomic" | "maker_fast_fill" | "mayachain" | "thorchain"
	SourceAsset          string `json:"source_asset"`
	DestAsset            string `json:"dest_asset"`
	AmountInAtomic       string `json:"amount_in_atomic"`
	ExpectedOutAtomic    string `json:"expected_out_atomic"`
	MinOutAtomic         string `json:"min_out_atomic"`
	DepositAddress       string `json:"deposit_address,omitempty"`
	AtomicMultiaddr      string `json:"atomic_multiaddr,omitempty"`
	SwapMemo             string   `json:"swap_memo,omitempty"`
	OriginalDestination  string   `json:"original_destination,omitempty"`
	EffectiveDestination string   `json:"effective_destination"`
	WasUANarrowed        bool     `json:"was_ua_narrowed,omitempty"`
	StrippedReceivers    []string `json:"stripped_receivers,omitempty"`
	OriginRefundAddress  string   `json:"origin_refund_address,omitempty"`
	SettlementClass      string `json:"settlement_class"`
	HoldRiskLabel        string `json:"hold_risk_label"`
	OVKPolicy            string `json:"ovk_policy,omitempty"`
	OperatorAffiliateBps int    `json:"operator_affiliate_bps"`
}

type SignedSwapReceipt struct {
	Receipt       SwapReceiptBody     `json:"receipt"`
	DigestHex     string              `json:"receipt_digest_sha256_hex"`
	Ed25519PubHex string              `json:"ed25519_pub_hex"`
	MLDSA65PubB64 string              `json:"mldsa65_pub_b64"`
	Signatures    pqc.HybridSignature `json:"signatures"`
}

// Issuer signs tamper-proof swap tracking receipts using hybrid Ed25519 + ML-DSA-65.
type Issuer struct {
	keys     *pqc.HybridKeypair
	pqPubB64 string
}

func NewIssuer(keys *pqc.HybridKeypair) (*Issuer, error) {
	pqPub, err := keys.PQPubB64()
	if err != nil {
		return nil, err
	}
	return &Issuer{keys: keys, pqPubB64: pqPub}, nil
}

func (i *Issuer) Issue(body SwapReceiptBody) (*SignedSwapReceipt, error) {
	if body.IssuedAtUnix == 0 {
		body.IssuedAtUnix = time.Now().Unix()
	}
	canonical, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal receipt: %w", err)
	}
	digestHex, sig, err := i.keys.SignHybrid(DomainSwapReceipt, canonical)
	if err != nil {
		return nil, fmt.Errorf("sign hybrid receipt: %w", err)
	}
	return &SignedSwapReceipt{
		Receipt:       body,
		DigestHex:     digestHex,
		Ed25519PubHex: i.keys.EdPubHex(),
		MLDSA65PubB64: i.pqPubB64,
		Signatures:    sig,
	}, nil
}

// Verify checks both classical Ed25519 and post-quantum ML-DSA-65 signatures offline.
func Verify(r *SignedSwapReceipt) error {
	canonical, err := json.Marshal(r.Receipt)
	if err != nil {
		return fmt.Errorf("marshal receipt: %w", err)
	}
	return pqc.VerifyHybrid(r.Ed25519PubHex, r.MLDSA65PubB64, DomainSwapReceipt, canonical, r.Signatures)
}
