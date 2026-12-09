// Package pqc implements the pragmatic hybrid PQC cryptography profile for local-verify-commons:
//   - TLS 1.3 with hybrid X25519MLKEM768 key exchange on client-to-node transport
//   - Hybrid Ed25519 + ML-DSA-65 (FIPS 204) for long-lived manifests and stored firm receipts
//   - Compact plain Ed25519 for short-lived quotes and 512-byte Zcash encrypted memo commitments
package pqc

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	DomainManifest = "lvc-v1-manifest:"
	DomainQuote    = "lvc-v1-quote:"
	DomainReceipt  = "lvc-v1-receipt:"

	// MaxZcashEncryptedMemoBytes is the Zcash protocol memo limit.
	// ML-DSA-65 signatures (3,309 bytes) must never be placed inside a 512-byte ZEC memo.
	MaxZcashEncryptedMemoBytes = 512
)

// HybridKeypair holds a maker's Ed25519 + ML-DSA-65 (FIPS 204) identity keypair.
type HybridKeypair struct {
	EdPub   ed25519.PublicKey
	EdPriv  ed25519.PrivateKey
	PQPub   *mldsa65.PublicKey
	PQPriv  *mldsa65.PrivateKey
	MakerID string
}

// HybridSignature carries both classical Ed25519 and post-quantum ML-DSA-65 signatures.
type HybridSignature struct {
	Ed25519Hex string `json:"ed25519_hex"`
	MLDSA65B64 string `json:"mldsa65_b64"`
}

// GenerateHybridKeypair creates a fresh Ed25519 + ML-DSA-65 maker identity.
func GenerateHybridKeypair() (*HybridKeypair, error) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}
	pqPub, pqPriv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate mldsa65 key: %w", err)
	}
	fp := sha256.Sum256(edPub)
	return &HybridKeypair{
		EdPub:   edPub,
		EdPriv:  edPriv,
		PQPub:   pqPub,
		PQPriv:  pqPriv,
		MakerID: "maker_" + hex.EncodeToString(fp[:16]),
	}, nil
}

// EdPubHex returns the lowercase hex-encoded 32-byte Ed25519 public key.
func (k *HybridKeypair) EdPubHex() string {
	return hex.EncodeToString(k.EdPub)
}

// PQPubB64 returns the standard base64-encoded 1,952-byte ML-DSA-65 public key.
func (k *HybridKeypair) PQPubB64() (string, error) {
	b, err := k.PQPub.MarshalBinary()
	if err != nil {
		return "", fmt.Errorf("marshal mldsa65 pubkey: %w", err)
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// Digest computes SHA-256(domain || payload).
func Digest(domain string, payload []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(payload)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// SignQuote produces a compact plain Ed25519 signature for short-lived quotes.
func (k *HybridKeypair) SignQuote(canonicalQuoteJSON []byte) (digestHex string, sigHex string) {
	d := Digest(DomainQuote, canonicalQuoteJSON)
	sig := ed25519.Sign(k.EdPriv, d[:])
	return hex.EncodeToString(d[:]), hex.EncodeToString(sig)
}

// VerifyQuote verifies a short-lived Ed25519 quote signature.
func VerifyQuote(edPubHex string, canonicalQuoteJSON []byte, sigHex string) error {
	pub, err := hex.DecodeString(edPubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid ed25519 public key")
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid ed25519 signature length")
	}
	d := Digest(DomainQuote, canonicalQuoteJSON)
	if !ed25519.Verify(ed25519.PublicKey(pub), d[:], sig) {
		return errors.New("ed25519 quote signature verification failed")
	}
	return nil
}

// SignHybrid signs a long-lived artifact (manifest or firm receipt) with BOTH Ed25519 and ML-DSA-65.
func (k *HybridKeypair) SignHybrid(domain string, canonicalPayload []byte) (string, HybridSignature, error) {
	d := Digest(domain, canonicalPayload)
	edSig := ed25519.Sign(k.EdPriv, d[:])

	pqSig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(k.PQPriv, d[:], nil, false, pqSig); err != nil {
		return "", HybridSignature{}, fmt.Errorf("mldsa65 sign: %w", err)
	}

	return hex.EncodeToString(d[:]), HybridSignature{
		Ed25519Hex: hex.EncodeToString(edSig),
		MLDSA65B64: base64.StdEncoding.EncodeToString(pqSig),
	}, nil
}

// VerifyHybrid verifies BOTH Ed25519 and ML-DSA-65 signatures; both must pass.
func VerifyHybrid(edPubHex, pqPubB64, domain string, canonicalPayload []byte, sig HybridSignature) error {
	edPub, err := hex.DecodeString(edPubHex)
	if err != nil || len(edPub) != ed25519.PublicKeySize {
		return errors.New("invalid ed25519 public key")
	}
	edSig, err := hex.DecodeString(sig.Ed25519Hex)
	if err != nil || len(edSig) != ed25519.SignatureSize {
		return errors.New("invalid ed25519 signature")
	}

	pqPubBytes, err := base64.StdEncoding.DecodeString(pqPubB64)
	if err != nil || len(pqPubBytes) != mldsa65.PublicKeySize {
		return errors.New("invalid mldsa65 public key")
	}
	var pqPub mldsa65.PublicKey
	if err := pqPub.UnmarshalBinary(pqPubBytes); err != nil {
		return fmt.Errorf("unmarshal mldsa65 pubkey: %w", err)
	}

	pqSig, err := base64.StdEncoding.DecodeString(sig.MLDSA65B64)
	if err != nil || len(pqSig) != mldsa65.SignatureSize {
		return errors.New("invalid mldsa65 signature length")
	}

	d := Digest(domain, canonicalPayload)
	if !ed25519.Verify(ed25519.PublicKey(edPub), d[:], edSig) {
		return errors.New("hybrid verification failed: invalid ed25519 signature")
	}
	if !mldsa65.Verify(&pqPub, d[:], nil, pqSig) {
		return errors.New("hybrid verification failed: invalid mldsa65 signature")
	}
	return nil
}

// FormatZcashMemoCommitment formats a compact quote commitment safe for Zcash's 512-byte encrypted memo.
func FormatZcashMemoCommitment(quoteDigestHex string, optionalEdSigHex string) (string, error) {
	d, err := hex.DecodeString(quoteDigestHex)
	if err != nil || len(d) != 32 {
		return "", errors.New("quote digest must be 32-byte hex")
	}
	memo := "sr1:" + base64.RawURLEncoding.EncodeToString(d)
	if optionalEdSigHex != "" {
		sig, err := hex.DecodeString(optionalEdSigHex)
		if err != nil || len(sig) != ed25519.SignatureSize {
			return "", errors.New("optional signature must be 64-byte Ed25519 hex (never ML-DSA-65)")
		}
		memo += ":" + base64.RawURLEncoding.EncodeToString(sig)
	}
	if len(memo) > MaxZcashEncryptedMemoBytes {
		return "", fmt.Errorf("memo length %d exceeds 512-byte Zcash memo limit", len(memo))
	}
	return memo, nil
}

// NewPQCTLSConfig returns a TLS 1.3 server/client config preferring hybrid X25519MLKEM768.
func NewPQCTLSConfig(certs []tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: certs,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
		},
	}
}
