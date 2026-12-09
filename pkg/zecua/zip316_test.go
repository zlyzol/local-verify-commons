package zecua

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestOfficial60ZIP316VectorsRoundTrip(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "official_unified_address.json"))
	if err != nil {
		t.Fatalf("read test vectors: %v", err)
	}
	var rows [][]json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("unmarshal vectors: %v", err)
	}

	verified := 0
	for i, row := range rows {
		// Skip the 2 header comment rows
		if len(row) < 10 {
			continue
		}
		var p2pkh, p2sh, sapling, orchard, unknownHex *string
		var unknownTC *uint32
		var ua string
		_ = json.Unmarshal(row[0], &p2pkh)
		_ = json.Unmarshal(row[1], &p2sh)
		_ = json.Unmarshal(row[2], &sapling)
		_ = json.Unmarshal(row[3], &orchard)
		_ = json.Unmarshal(row[4], &unknownTC)
		_ = json.Unmarshal(row[5], &unknownHex)
		if err := json.Unmarshal(row[6], &ua); err != nil {
			t.Fatalf("row %d ua unmarshal: %v", i, err)
		}

		dec, err := DecodeAddress(ua)
		if err != nil {
			t.Fatalf("row %d DecodeAddress failed: %v", i, err)
		}
		if dec.Format != "unified" || dec.Network != "mainnet" || dec.Revision != "R0" {
			t.Fatalf("row %d unexpected metadata: %+v", i, dec)
		}

		byTC := map[uint32]string{}
		for _, r := range dec.Receivers {
			byTC[r.Typecode] = r.RawBytesHex
		}
		checkField := func(name string, tc uint32, want *string) {
			got, ok := byTC[tc]
			if want == nil {
				if ok {
					t.Fatalf("row %d unexpected %s receiver", i, name)
				}
				return
			}
			if !ok || got != *want {
				t.Fatalf("row %d %s mismatch: got %q want %q", i, name, got, *want)
			}
		}
		checkField("p2pkh", TypecodeP2PKH, p2pkh)
		checkField("p2sh", TypecodeP2SH, p2sh)
		checkField("sapling", TypecodeSapling, sapling)
		checkField("orchard", TypecodeOrchard, orchard)
		if unknownTC != nil && unknownHex != nil {
			checkField("unknown", *unknownTC, unknownHex)
		}

		// Bit-for-bit round-trip re-encoding
		reencoded, err := EncodeUnifiedAddress(dec.Network, dec.Revision, dec.Receivers)
		if err != nil {
			t.Fatalf("row %d EncodeUnifiedAddress failed: %v", i, err)
		}
		if reencoded != ua {
			t.Fatalf("row %d round-trip mismatch:\ngot:  %s\nwant: %s", i, reencoded, ua)
		}
		verified++
	}
	if verified != 60 {
		t.Fatalf("expected 60 official ZIP-316 vectors, verified %d", verified)
	}
}

func TestNarrowingMixedUAsForMayaAndMaker(t *testing.T) {
	// Official vector #3: P2PKH + Sapling + Orchard mixed UA (classic transparent downgrade trap!)
	mixedAllThree := "u1pg2aaph7jp8rpf6yhsza25722sg5fcn3vaca6ze27hqjw7jvvhhuxkpcg0ge9xh6drsgdkda8qjq5chpehkcpxf87rnjryjqwymdheptpvnljqqrjqzjwkc2ma6hcq666kgwfytxwac8eyex6ndgr6ezte66706e3vaqrd25dzvzkc69kw0jgywtd0cmq52q5lkw6uh7hyvzjse8ksx"
	// Official vector #18: P2PKH + Orchard + Unknown(65532)
	withUnknown := "u1en8ysypun4gdkdnu8zqqg6k73ankr9ffwfzg08wtzg9z939w0wupewemfrc8a630e8gc4uqucym0l4v44fszy3et4veyypt3jsyp0whfpfsn2lw30kj8nepe6wvvasf00wklh85u9v8glqndupmamk9z2ja9sanf70pp4yxvkt3dmyzxa0kkhv2c9pxmkghrxqk0590azvya3nzrtevj449nu3laskrhf7c7nj9cyw7ty38mccg4znrr876guu6pzndx7ngwzhmlsn8d89saf5araaacrhr9958xr6z23mj4qtzzn98whdpu8u7n8fhf5d2vypljda62q73du44sf0e0kxmq3gvgkta0qqgq9w6r403gc5jz2any02etmwlttkv84hgh95czhdf2jugk3u36ke0kchcthg240"

	mayaPolicy := RailPolicy{
		RailID:                     "mayachain",
		SupportedReceiverTypecodes: []uint32{TypecodeSapling},
		AllowsStandaloneSapling:    true,
		MaxCompleteMemoBytes:       map[string]int{"BTC": 80, "ETH": 1024},
	}
	makerPolicy := RailPolicy{
		RailID:                     "maker_fast_fill",
		SupportedReceiverTypecodes: []uint32{TypecodeOrchard},
		AllowsStandaloneSapling:    false,
	}

	// 1. ETH -> MAYA with mixed (P2PKH + Sapling + Orchard) strips P2PKH + Orchard, keeps Sapling
	ethMaya := ResolveForRail(mixedAllThree, mayaPolicy, "ETH", 4)
	if !ethMaya.Eligible || !ethMaya.WasNarrowed {
		t.Fatalf("expected eligible narrowed MAYA ETH route, got %+v", ethMaya)
	}
	decMaya, err := DecodeAddress(ethMaya.EffectiveAddress)
	if err != nil {
		t.Fatalf("DecodeAddress(narrowed MAYA): %v", err)
	}
	if decMaya.HasTransparent || len(decMaya.Receivers) != 1 || decMaya.Receivers[0].Typecode != TypecodeSapling {
		t.Fatalf("expected Sapling-only narrowed UA, got %+v", decMaya)
	}

	// 2. BTC -> MAYA with mixed UA narrows to 106-char Sapling UA, then fails 80-byte BTC OP_RETURN cap!
	btcMaya := ResolveForRail(mixedAllThree, mayaPolicy, "BTC", 4)
	if btcMaya.Eligible || btcMaya.ReasonCode != "MEMO_EXCEEDS_BTC_80B_LIMIT" {
		t.Fatalf("expected MEMO_EXCEEDS_BTC_80B_LIMIT on BTC->MAYA Sapling UA, got %+v", btcMaya)
	}

	// 3. BTC -> self-hosted maker with mixed UA strips P2PKH + Sapling, keeps Orchard only!
	btcMaker := ResolveForRail(mixedAllThree, makerPolicy, "BTC", 0)
	if !btcMaker.Eligible || !btcMaker.WasNarrowed {
		t.Fatalf("expected eligible narrowed maker Orchard route, got %+v", btcMaker)
	}
	decMaker, err := DecodeAddress(btcMaker.EffectiveAddress)
	if err != nil {
		t.Fatalf("DecodeAddress(narrowed maker): %v", err)
	}
	if decMaker.HasTransparent || len(decMaker.Receivers) != 1 || decMaker.Receivers[0].Typecode != TypecodeOrchard {
		t.Fatalf("expected Orchard-only narrowed UA, got %+v", decMaker)
	}

	// 4. Unknown/future PQ receiver (65532): preserved on DecodeAddress, rejected fail-closed on ResolveForRail
	decUnknown, err := DecodeAddress(withUnknown)
	if err != nil || !decUnknown.HasUnknownReceiver {
		t.Fatalf("expected unknown receiver preserved on parse, err=%v dec=%+v", err, decUnknown)
	}
	resUnknown := ResolveForRail(withUnknown, makerPolicy, "BTC", 0)
	if resUnknown.Eligible || resUnknown.ReasonCode != "UNKNOWN_RECEIVER_BLOCKED" {
		t.Fatalf("expected UNKNOWN_RECEIVER_BLOCKED, got %+v", resUnknown)
	}
}
