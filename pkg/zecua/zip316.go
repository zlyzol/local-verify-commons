package zecua

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
)

const (
	TypecodeP2PKH   uint32 = 0x00
	TypecodeP2SH    uint32 = 0x01
	TypecodeSapling uint32 = 0x02
	TypecodeOrchard uint32 = 0x03

	f4MinLen   = 38
	f4MaxLen   = 4194368
	paddingLen = 16
)

type Receiver struct {
	Typecode    uint32 `json:"typecode"`
	Kind        string `json:"kind"` // "p2pkh" | "p2sh" | "sapling" | "orchard" | "unknown"
	RawBytes    []byte `json:"-"`
	RawBytesHex string `json:"raw_bytes_hex"`
}

type DecodedAddress struct {
	Raw                string     `json:"raw"`
	Network            string     `json:"network"` // "mainnet" | "testnet" | "regtest"
	Format             string     `json:"format"`  // "unified" | "sapling" | "tex" | "transparent_p2pkh" | "transparent_p2sh"
	Revision           string     `json:"revision,omitempty"` // "R0" | "R2" (for unified)
	Receivers          []Receiver `json:"receivers"`
	HasTransparent     bool       `json:"has_transparent"`
	HasShielded        bool       `json:"has_shielded"`
	HasUnknownReceiver bool       `json:"has_unknown_receiver"`
}

type NarrowResult struct {
	OriginalAddress   string
	NarrowedAddress   string
	StrippedTypecodes []uint32
	StrippedKinds     []string
	RetainedReceivers map[uint32]string
}

type RailPolicy struct {
	RailID                     string
	SupportedReceiverTypecodes []uint32
	AllowsStandaloneSapling    bool
	MaxCompleteMemoBytes       map[string]int // source chain (e.g. "BTC") -> max bytes
}

type Resolution struct {
	Eligible          bool
	EffectiveAddress  string
	OriginalAddress   string
	WasNarrowed       bool
	StrippedKinds     []string
	StrippedTypecodes []uint32
	ReasonCode        string
	Detail            string
}

type uaHRPMeta struct {
	network           string
	revision          string
	allowsTransparent bool
}

var uaHRPs = map[string]uaHRPMeta{
	"u":         {network: "mainnet", revision: "R0", allowsTransparent: true},
	"utest":     {network: "testnet", revision: "R0", allowsTransparent: true},
	"uregtest":  {network: "regtest", revision: "R0", allowsTransparent: true},
	"zu":        {network: "mainnet", revision: "R2", allowsTransparent: false},
	"zutest":    {network: "testnet", revision: "R2", allowsTransparent: false},
	"zuregtest": {network: "regtest", revision: "R2", allowsTransparent: false},
	"tu":        {network: "mainnet", revision: "R2", allowsTransparent: true},
	"tutest":    {network: "testnet", revision: "R2", allowsTransparent: true},
	"turegtest": {network: "regtest", revision: "R2", allowsTransparent: true},
}

var saplingHRPs = map[string]string{
	"zs":            "mainnet",
	"ztestsapling":  "testnet",
	"zregtestsapling": "regtest",
}

var texHRPs = map[string]string{
	"tex":        "mainnet",
	"textest":    "testnet",
	"texregtest": "regtest",
}

// --- ZIP-316 F4Jumble ---

func f4H(round byte, leftLen int, right []byte) []byte {
	var pers [16]byte
	copy(pers[:], "UA_F4Jumble_H")
	pers[13] = round
	return blake2bPersonal(right, leftLen, pers)
}

func f4G(round byte, rightLen int, left []byte) []byte {
	out := make([]byte, rightLen)
	chunks := (rightLen + 63) / 64
	for j := 0; j < chunks; j++ {
		var pers [16]byte
		copy(pers[:], "UA_F4Jumble_G")
		pers[13] = round
		pers[14] = byte(j & 0xff)
		pers[15] = byte((j >> 8) & 0xff)
		offset := j * 64
		n := rightLen - offset
		if n > 64 {
			n = 64
		}
		// ZIP-316 F4Jumble G-round always hashes with 64-byte output, then truncates to n.
		block := blake2bPersonal(left, 64, pers)
		copy(out[offset:offset+n], block[:n])
	}
	return out
}

func xorInto(dst, mask []byte) {
	for i := range dst {
		dst[i] ^= mask[i]
	}
}

func f4Jumble(msg []byte) ([]byte, error) {
	if len(msg) < f4MinLen || len(msg) > f4MaxLen {
		return nil, fmt.Errorf("F4Jumble input length out of bounds: %d", len(msg))
	}
	buf := append([]byte(nil), msg...)
	lL := len(buf) / 2
	if lL > 64 {
		lL = 64
	}
	a := buf[:lL]
	b := buf[lL:]
	xorInto(b, f4G(0, len(b), a))
	xorInto(a, f4H(0, lL, b))
	xorInto(b, f4G(1, len(b), a))
	xorInto(a, f4H(1, lL, b))
	return buf, nil
}

func f4JumbleInv(msg []byte) ([]byte, error) {
	if len(msg) < f4MinLen || len(msg) > f4MaxLen {
		return nil, fmt.Errorf("F4JumbleInv input length out of bounds: %d", len(msg))
	}
	buf := append([]byte(nil), msg...)
	lL := len(buf) / 2
	if lL > 64 {
		lL = 64
	}
	a := buf[:lL]
	b := buf[lL:]
	xorInto(a, f4H(1, lL, b))
	xorInto(b, f4G(1, len(b), a))
	xorInto(a, f4H(0, lL, b))
	xorInto(b, f4G(0, len(b), a))
	return buf, nil
}

// --- CompactSize TLV ---

func readCompactSize(buf []byte, pos int) (uint32, int, error) {
	if pos >= len(buf) {
		return 0, 0, errors.New("unexpected EOF reading CompactSize")
	}
	first := buf[pos]
	if first < 253 {
		return uint32(first), pos + 1, nil
	}
	if first == 253 {
		if pos+3 > len(buf) {
			return 0, 0, errors.New("truncated CompactSize u16")
		}
		v := binary.LittleEndian.Uint16(buf[pos+1 : pos+3])
		if v < 253 {
			return 0, 0, errors.New("non-canonical CompactSize u16")
		}
		return uint32(v), pos + 3, nil
	}
	if first == 254 {
		if pos+5 > len(buf) {
			return 0, 0, errors.New("truncated CompactSize u32")
		}
		v := binary.LittleEndian.Uint32(buf[pos+1 : pos+5])
		if v < 0x10000 {
			return 0, 0, errors.New("non-canonical CompactSize u32")
		}
		return v, pos + 5, nil
	}
	return 0, 0, errors.New("CompactSize u64 receiver typecode/length unsupported")
}

func appendCompactSize(dst []byte, v uint32) []byte {
	if v < 253 {
		return append(dst, byte(v))
	}
	if v <= 0xffff {
		dst = append(dst, 253, 0, 0)
		binary.LittleEndian.PutUint16(dst[len(dst)-2:], uint16(v))
		return dst
	}
	dst = append(dst, 254, 0, 0, 0, 0)
	binary.LittleEndian.PutUint32(dst[len(dst)-4:], v)
	return dst
}

func ClassifyTypecode(tc uint32) string {
	switch tc {
	case TypecodeP2PKH:
		return "p2pkh"
	case TypecodeP2SH:
		return "p2sh"
	case TypecodeSapling:
		return "sapling"
	case TypecodeOrchard:
		return "orchard"
	default:
		return fmt.Sprintf("unknown(0x%x)", tc)
	}
}

func IsTransparentTypecode(tc uint32) bool {
	return tc == TypecodeP2PKH || tc == TypecodeP2SH
}

func validateKnownReceiverLen(tc uint32, n int) error {
	if (tc == TypecodeP2PKH || tc == TypecodeP2SH) && n != 20 {
		return fmt.Errorf("transparent receiver typecode %d must be 20 bytes, got %d", tc, n)
	}
	if (tc == TypecodeSapling || tc == TypecodeOrchard) && n != 43 {
		return fmt.Errorf("shielded receiver typecode %d must be 43 bytes, got %d", tc, n)
	}
	return nil
}

// DecodeAddress parses Zcash Unified Addresses (R0 & R2), standalone Sapling (zs1),
// TEX (tex1), and Base58Check transparent (t1/t3) addresses.
func DecodeAddress(raw string) (*DecodedAddress, error) {
	trimmed := strings.TrimSpace(raw)
	if hrp, words, spec, ok := bech32Decode(trimmed); ok {
		if meta, isUA := uaHRPs[hrp]; isUA {
			if spec != "bech32m" {
				return nil, errors.New("Unified Address must use Bech32m checksum")
			}
			jumbled, err := convertBits(words, 5, 8, false)
			if err != nil {
				return nil, fmt.Errorf("invalid UA bit conversion: %w", err)
			}
			unjumbled, err := f4JumbleInv(jumbled)
			if err != nil {
				return nil, err
			}
			padOff := len(unjumbled) - paddingLen
			if padOff <= 0 {
				return nil, errors.New("Unified Address payload too short")
			}
			var expectedPad [paddingLen]byte
			copy(expectedPad[:], hrp)
			if !bytes.Equal(unjumbled[padOff:], expectedPad[:]) {
				return nil, errors.New("invalid ZIP-316 HRP padding")
			}

			body := unjumbled[:padOff]
			pos := 0
			hasLast := false
			var lastTc uint32
			var receivers []Receiver
			hasP2PKH, hasP2SH, hasShielded, hasUnknown := false, false, false, false

			for pos < len(body) {
				tc, nextPos, err := readCompactSize(body, pos)
				if err != nil {
					return nil, err
				}
				if hasLast && tc <= lastTc {
					return nil, errors.New("ZIP-316 items must be in strictly ascending typecode order")
				}
				hasLast, lastTc = true, tc

				rLen, dataStart, err := readCompactSize(body, nextPos)
				if err != nil {
					return nil, err
				}
				dataEnd := dataStart + int(rLen)
				if dataEnd > len(body) || dataEnd < dataStart {
					return nil, errors.New("truncated ZIP-316 receiver data")
				}
				data := append([]byte(nil), body[dataStart:dataEnd]...)
				if err := validateKnownReceiverLen(tc, len(data)); err != nil {
					return nil, err
				}

				kind := ClassifyTypecode(tc)
				if tc == TypecodeP2PKH {
					hasP2PKH = true
				}
				if tc == TypecodeP2SH {
					hasP2SH = true
				}
				if tc == TypecodeSapling || tc == TypecodeOrchard {
					hasShielded = true
				}
				if strings.HasPrefix(kind, "unknown") {
					hasUnknown = true
				}
				receivers = append(receivers, Receiver{
					Typecode:    tc,
					Kind:        kind,
					RawBytes:    data,
					RawBytesHex: hex.EncodeToString(data),
				})
				pos = dataEnd
			}

			if hasP2PKH && hasP2SH {
				return nil, errors.New("ZIP-316 forbids both P2PKH and P2SH in the same UA")
			}
			if !hasShielded && meta.revision == "R0" {
				return nil, errors.New("ZIP-316 R0 Unified Address must contain at least one shielded receiver")
			}
			if !meta.allowsTransparent && (hasP2PKH || hasP2SH) {
				return nil, fmt.Errorf("ZIP-316 R2 HRP %q forbids transparent receivers", hrp)
			}

			return &DecodedAddress{
				Raw:                trimmed,
				Network:            meta.network,
				Format:             "unified",
				Revision:           meta.revision,
				Receivers:          receivers,
				HasTransparent:     hasP2PKH || hasP2SH,
				HasShielded:        hasShielded,
				HasUnknownReceiver: hasUnknown,
			}, nil
		}

		if netName, isSap := saplingHRPs[hrp]; isSap && spec == "bech32" {
			data, err := convertBits(words, 5, 8, false)
			if err != nil || len(data) != 43 {
				return nil, errors.New("invalid Sapling payment address length")
			}
			return &DecodedAddress{
				Raw:     trimmed,
				Network: netName,
				Format:  "sapling",
				Receivers: []Receiver{{
					Typecode:    TypecodeSapling,
					Kind:        "sapling",
					RawBytes:    data,
					RawBytesHex: hex.EncodeToString(data),
				}},
				HasShielded: true,
			}, nil
		}

		if netName, isTex := texHRPs[hrp]; isTex && spec == "bech32m" {
			data, err := convertBits(words, 5, 8, false)
			if err != nil || len(data) != 20 {
				return nil, errors.New("invalid TEX address length")
			}
			return &DecodedAddress{
				Raw:     trimmed,
				Network: netName,
				Format:  "tex",
				Receivers: []Receiver{{
					Typecode:    TypecodeP2PKH,
					Kind:        "p2pkh",
					RawBytes:    data,
					RawBytesHex: hex.EncodeToString(data),
				}},
				HasTransparent: true,
			}, nil
		}
	}

	if payload, ok := base58CheckDecode(trimmed); ok && len(payload) == 22 {
		p0, p1 := payload[0], payload[1]
		body := append([]byte(nil), payload[2:]...)
		switch {
		case p0 == 0x1c && p1 == 0xb8:
			return &DecodedAddress{Raw: trimmed, Network: "mainnet", Format: "transparent_p2pkh", HasTransparent: true, Receivers: []Receiver{{Typecode: TypecodeP2PKH, Kind: "p2pkh", RawBytes: body, RawBytesHex: hex.EncodeToString(body)}}}, nil
		case p0 == 0x1c && p1 == 0xbd:
			return &DecodedAddress{Raw: trimmed, Network: "mainnet", Format: "transparent_p2sh", HasTransparent: true, Receivers: []Receiver{{Typecode: TypecodeP2SH, Kind: "p2sh", RawBytes: body, RawBytesHex: hex.EncodeToString(body)}}}, nil
		case p0 == 0x1d && p1 == 0x25:
			return &DecodedAddress{Raw: trimmed, Network: "testnet", Format: "transparent_p2pkh", HasTransparent: true, Receivers: []Receiver{{Typecode: TypecodeP2PKH, Kind: "p2pkh", RawBytes: body, RawBytesHex: hex.EncodeToString(body)}}}, nil
		case p0 == 0x1c && p1 == 0xba:
			return &DecodedAddress{Raw: trimmed, Network: "testnet", Format: "transparent_p2sh", HasTransparent: true, Receivers: []Receiver{{Typecode: TypecodeP2SH, Kind: "p2sh", RawBytes: body, RawBytesHex: hex.EncodeToString(body)}}}, nil
		}
	}

	return nil, errors.New("unrecognized or invalid Zcash address")
}

// EncodeUnifiedAddress encodes a sorted list of ZIP-316 receivers into a canonical Bech32m UA.
func EncodeUnifiedAddress(network, revision string, receivers []Receiver) (string, error) {
	if len(receivers) == 0 {
		return "", errors.New("cannot encode empty Unified Address")
	}
	sorted := append([]Receiver(nil), receivers...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Typecode < sorted[j].Typecode })

	hasTransparent := false
	for i, r := range sorted {
		if i > 0 && sorted[i].Typecode == sorted[i-1].Typecode {
			return "", fmt.Errorf("duplicate receiver typecode %d", r.Typecode)
		}
		if err := validateKnownReceiverLen(r.Typecode, len(r.RawBytes)); err != nil {
			return "", err
		}
		if IsTransparentTypecode(r.Typecode) {
			hasTransparent = true
		}
	}

	var hrp string
	if revision == "R0" {
		switch network {
		case "mainnet":
			hrp = "u"
		case "testnet":
			hrp = "utest"
		case "regtest":
			hrp = "uregtest"
		default:
			return "", fmt.Errorf("unsupported network %q", network)
		}
	} else {
		prefix := "zu"
		if hasTransparent {
			prefix = "tu"
		}
		switch network {
		case "mainnet":
			hrp = prefix
		case "testnet":
			hrp = prefix + "test"
		case "regtest":
			hrp = prefix + "regtest"
		default:
			return "", fmt.Errorf("unsupported network %q", network)
		}
	}

	var raw []byte
	for _, r := range sorted {
		raw = appendCompactSize(raw, r.Typecode)
		raw = appendCompactSize(raw, uint32(len(r.RawBytes)))
		raw = append(raw, r.RawBytes...)
	}
	var pad [paddingLen]byte
	copy(pad[:], hrp)
	raw = append(raw, pad[:]...)

	jumbled, err := f4Jumble(raw)
	if err != nil {
		return "", err
	}
	words, err := convertBits(jumbled, 8, 5, true)
	if err != nil {
		return "", err
	}
	return bech32mEncode(hrp, words), nil
}

// NarrowToShieldedUA strips transparent receivers (P2PKH/P2SH) and any shielded receiver
// not in allowedTypecodes, re-encodes a valid ZIP-316 UA, and enforces the post-condition
// that re-decoding yields identical (typecode, rawBytesHex) for every retained receiver.
func NarrowToShieldedUA(uaRaw string, allowedTypecodes []uint32) (*NarrowResult, error) {
	dec, err := DecodeAddress(uaRaw)
	if err != nil {
		return nil, err
	}
	if dec.Format != "unified" {
		return nil, fmt.Errorf("cannot narrow non-unified format %q", dec.Format)
	}
	allowSet := make(map[uint32]bool, len(allowedTypecodes))
	for _, tc := range allowedTypecodes {
		if !IsTransparentTypecode(tc) {
			allowSet[tc] = true
		}
	}

	var kept []Receiver
	var strippedTC []uint32
	var strippedKinds []string
	expectedRaw := make(map[uint32]string)

	for _, r := range dec.Receivers {
		if !IsTransparentTypecode(r.Typecode) && allowSet[r.Typecode] {
			kept = append(kept, r)
			expectedRaw[r.Typecode] = r.RawBytesHex
		} else {
			strippedTC = append(strippedTC, r.Typecode)
			strippedKinds = append(strippedKinds, r.Kind)
		}
	}
	if len(kept) == 0 {
		return nil, errors.New("no eligible shielded receiver retained after stripping")
	}

	narrowedAddr, err := EncodeUnifiedAddress(dec.Network, dec.Revision, kept)
	if err != nil {
		return nil, err
	}

	// Mandatory post-condition: re-decode and verify byte-for-byte equality on every retained receiver.
	redec, err := DecodeAddress(narrowedAddr)
	if err != nil {
		return nil, fmt.Errorf("narrowing invariant failed (re-decode): %w", err)
	}
	if redec.HasTransparent {
		return nil, errors.New("narrowing invariant failed: output still contains transparent receiver")
	}
	if len(redec.Receivers) != len(expectedRaw) {
		return nil, errors.New("narrowing invariant failed: receiver count mismatch")
	}
	for _, r := range redec.Receivers {
		if expectedRaw[r.Typecode] != r.RawBytesHex {
			return nil, fmt.Errorf("narrowing invariant failed: raw byte mismatch for typecode 0x%x", r.Typecode)
		}
	}

	return &NarrowResult{
		OriginalAddress:   dec.Raw,
		NarrowedAddress:   narrowedAddr,
		StrippedTypecodes: strippedTC,
		StrippedKinds:     strippedKinds,
		RetainedReceivers: expectedRaw,
	}, nil
}

// ResolveForRail validates a Zcash destination address against a rail's shielded policy,
// deterministically narrowing mixed/multi-pool UAs to prevent silent transparent downgrade,
// and checking source-chain memo byte caps on the final effective address.
func ResolveForRail(addr string, policy RailPolicy, sourceChain string, memoOverheadBytes int) Resolution {
	dec, err := DecodeAddress(addr)
	if err != nil {
		return Resolution{
			Eligible:        false,
			OriginalAddress: addr,
			ReasonCode:      "INVALID_ZEC_ADDRESS",
			Detail:          err.Error(),
		}
	}
	if dec.Network != "mainnet" {
		return Resolution{
			Eligible:        false,
			OriginalAddress: dec.Raw,
			ReasonCode:      "WRONG_ZEC_NETWORK",
			Detail:          fmt.Sprintf("address network %q is not mainnet", dec.Network),
		}
	}
	if dec.Format == "transparent_p2pkh" || dec.Format == "transparent_p2sh" || dec.Format == "tex" {
		return Resolution{
			Eligible:        false,
			OriginalAddress: dec.Raw,
			ReasonCode:      "TRANSPARENT_ZEC_NOT_SHIELDED",
			Detail:          "transparent-only Zcash addresses cannot guarantee shielded delivery on shielded rails",
		}
	}

	checkMemo := func(eff string) *Resolution {
		if limit, ok := policy.MaxCompleteMemoBytes[strings.ToUpper(sourceChain)]; ok && limit > 0 {
			total := len(eff) + memoOverheadBytes
			if total > limit {
				return &Resolution{
					Eligible:        false,
					OriginalAddress: dec.Raw,
					ReasonCode:      "MEMO_EXCEEDS_BTC_80B_LIMIT",
					Detail:          fmt.Sprintf("%s caps %s inbound memos at %d bytes; narrowed memo is %d bytes. Use ETH/ARB source or self-hosted maker.", policy.RailID, strings.ToUpper(sourceChain), limit, total),
				}
			}
		}
		return nil
	}

	if dec.Format == "sapling" {
		if !policy.AllowsStandaloneSapling {
			return Resolution{
				Eligible:        false,
				OriginalAddress: dec.Raw,
				ReasonCode:      "STANDALONE_SAPLING_UNSUPPORTED",
				Detail:          fmt.Sprintf("%s does not support standalone Sapling (zs1) payouts", policy.RailID),
			}
		}
		if fail := checkMemo(dec.Raw); fail != nil {
			return *fail
		}
		return Resolution{
			Eligible:         true,
			EffectiveAddress: dec.Raw,
			OriginalAddress:  dec.Raw,
			WasNarrowed:      false,
		}
	}

	// Unified Address: preserve unknown/PQ receivers on parse, reject fail-closed on route unless whitelisted.
	allowSet := make(map[uint32]bool, len(policy.SupportedReceiverTypecodes))
	for _, tc := range policy.SupportedReceiverTypecodes {
		allowSet[tc] = true
	}
	for _, r := range dec.Receivers {
		if strings.HasPrefix(r.Kind, "unknown") && !allowSet[r.Typecode] {
			return Resolution{
				Eligible:        false,
				OriginalAddress: dec.Raw,
				ReasonCode:      "UNKNOWN_RECEIVER_BLOCKED",
				Detail:          fmt.Sprintf("Unified Address contains unknown/future receiver %s not whitelisted by %s", r.Kind, policy.RailID),
			}
		}
	}

	hasSupportedShielded := false
	needsNarrowing := dec.HasTransparent
	for _, r := range dec.Receivers {
		if !IsTransparentTypecode(r.Typecode) {
			if allowSet[r.Typecode] {
				hasSupportedShielded = true
			} else {
				needsNarrowing = true
			}
		}
	}
	if !hasSupportedShielded {
		return Resolution{
			Eligible:        false,
			OriginalAddress: dec.Raw,
			ReasonCode:      "NO_SUPPORTED_SHIELDED_RECEIVER",
			Detail:          fmt.Sprintf("Unified Address has no shielded receiver supported by %s", policy.RailID),
		}
	}

	eff := dec.Raw
	wasNarrowed := false
	var strippedKinds []string
	var strippedTC []uint32

	if needsNarrowing {
		narrowed, err := NarrowToShieldedUA(dec.Raw, policy.SupportedReceiverTypecodes)
		if err != nil {
			return Resolution{
				Eligible:        false,
				OriginalAddress: dec.Raw,
				ReasonCode:      "UA_NARROWING_FAILED",
				Detail:          err.Error(),
			}
		}
		eff = narrowed.NarrowedAddress
		wasNarrowed = true
		strippedKinds = narrowed.StrippedKinds
		strippedTC = narrowed.StrippedTypecodes
	}

	if fail := checkMemo(eff); fail != nil {
		return *fail
	}

	return Resolution{
		Eligible:          true,
		EffectiveAddress:  eff,
		OriginalAddress:   dec.Raw,
		WasNarrowed:       wasNarrowed,
		StrippedKinds:     strippedKinds,
		StrippedTypecodes: strippedTC,
	}
}
