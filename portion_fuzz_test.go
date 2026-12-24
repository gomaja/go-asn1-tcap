package tcap_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	tcap "github.com/gomaja/go-asn1-tcap"
)

// Keep the message well formed as the transaction ID, operation code and
// invoke ID change. Q.773 (06/97) §3.1, Tables 3–8 and §4.1.1.
func FuzzTransactionRoundTrip(f *testing.F) {
	for kind := range byte(5) {
		for _, id := range []string{"", "00", "0001", "010203", "ff00ff00", "0001020304"} {
			f.Add(kind, hx(id), int8(-128), int64(45))
		}
	}
	f.Fuzz(func(t *testing.T, kind byte, id []byte, invokeID int8, code int64) {
		if len(id) > 5 {
			id = id[:5]
		}
		before := bytes.Clone(id)
		invoke := []tcap.Component{{Invoke: &tcap.Invoke{InvokeID: int64(invokeID), OpCode: tcap.LocalCode(code)}}}
		result := []tcap.Component{{ReturnResultLast: &tcap.ReturnResult{InvokeID: int64(invokeID)}}}
		var m tcap.Message
		switch kind % 5 {
		case 0:
			m = &tcap.Begin{OTID: id, Dialogue: aarqD(pv1(), acn3, nil), Components: invoke}
		case 1:
			m = &tcap.Continue{OTID: tidO, DTID: id, Dialogue: tcap.NewAcceptDialogue(acn3, nil), Components: result}
		case 2:
			m = &tcap.End{DTID: id, Components: result}
		case 3:
			m = &tcap.Abort{DTID: id, Dialogue: tcap.NewUserAbortDialogue(nil)}
		case 4:
			m = &tcap.Unidirectional{Dialogue: audtD(pv1(), acn3), Components: invoke}
		}
		out, err := m.Marshal()
		if !bytes.Equal(id, before) {
			t.Fatal("Marshal modified transaction ID")
		}
		if kind%5 != 4 && (len(id) == 0 || len(id) > 4) {
			if err == nil || out != nil {
				t.Fatalf("accepted %d-octet ID: %x", len(id), out)
			}
			return
		}
		if err != nil || len(out) < 2 || int(out[1]) != len(out)-2 {
			t.Fatalf("expected short definite encoding, got %x, %v", out, err)
		}
		indef := append([]byte{out[0], 0x80}, out[2:]...)
		indef = append(indef, 0, 0)
		for _, data := range [][]byte{out, indef} {
			back, err := parseAndCheckOwnership(t, data)
			if err != nil {
				t.Fatal(err)
			}
			assertExactMessage(t, m, back)
			if !bytes.Equal(mustMarshal(t, back), out) {
				t.Fatalf("unstable encoding for %x", data)
			}
			if got, err := tcap.Parse(append(bytes.Clone(data), 0)); err == nil || got != nil {
				t.Fatal("accepted trailing octet")
			}
		}
	})
}

// Rebuild lengths around mutations so the decoder reaches the EXTERNAL
// fields and the APDU even when the corpus changes size (Q.773 §3.2,
// Tables 30–40 and 61, Q.774 Table 3).
func FuzzDialoguePortion(f *testing.F) {
	for _, seed := range []struct {
		kind     byte
		oid, pdu string
	}{
		{0, hexDialogueAS, hexAARQ},
		{0, hexDialogueAS, tlv("60", hexACN3, tlv("be", hexOpaqueExt, "28080201010700810100"))},
		{1, hexDialogueAS, hexAAREAcc},
		{2, hexDialogueAS, hexAAREAcc},
		{3, hexDialogueAS, hexABRTUser},
		{3, hexDialogueAS, hexAARERej},
		{3, hexDialogueAS, tlv("61", hexACN3, "a203020101", "a305a203020102")},
		{4, hexUniAS, hexAUDT},
		{2, "06012a", "0500"},
		{2, hexDialogueAS + "020101", hexAAREAcc},
	} {
		f.Add(seed.kind, hx(seed.oid), hx(seed.pdu))
		f.Add(seed.kind, hx(seed.oid+"0703616263"), hx(seed.pdu))
	}
	f.Fuzz(func(t *testing.T, kind byte, fields, pdu []byte) {
		if len(fields) > 1<<16 || len(pdu) > 1<<16 {
			return
		}
		dp := tlv("6b", tlv("28", hex.EncodeToString(fields), tlv("a0", hex.EncodeToString(pdu))))
		var s string
		switch kind % 5 {
		case 0:
			s = tlv("62", hexOTID, dp)
		case 1:
			s = tlv("65", hexOTID, hexDTID, dp)
		case 2:
			s = tlv("64", hexDTID, dp)
		case 3:
			s = tlv("67", hexDTID, dp)
		case 4:
			s = tlv("61", dp, tlv("6c", hexInvoke))
		}
		data := hx(s)
		m, err := parseAndCheckOwnership(t, data)
		if err == nil {
			if messageDialogue(m) == nil {
				t.Fatal("lost dialogue")
			}
			checkParsedRoundTrip(t, m, data)
		}
	})
}

// Q.773 §3.1 and Tables 15–19. Mutate the component stream after a valid
// Invoke. Q.774 §3.2.2.2 requires retaining the preceding components on error.
func FuzzComponentPortion(f *testing.F) {
	for _, s := range []string{
		hexInvoke, "a10902018080017f06012a", "a203020101", "a703020101",
		"a709020101300402012d05", "a20a020101300502012d0500",
		"a70a020101300506012a0500a203020101",
		"a306020101020101", "a30802010106012a0500",
		"a4050500800102", "a406020101810107", "a406020101820102", "a406020101830104",
		"a18002010102012d3080050000000000", "a103020101", "a480020101",
		"a188ffffffffffffffff", "a10e0201010209010000000000000000",
	} {
		f.Add(hx(s))
	}
	f.Fuzz(func(t *testing.T, components []byte) {
		if len(components) > 1<<16 {
			return
		}
		data := hx(tlv("62", hexOTID, tlv("6c", hexInvoke, hex.EncodeToString(components))))
		m, err := parseAndCheckOwnership(t, data)
		if err != nil {
			var pe *tcap.ParseError
			if !errors.As(err, &pe) || pe.ComponentIndex >= 0 && (pe.ComponentIndex != len(pe.Components) || len(pe.Components) == 0 || pe.Components[0].Invoke == nil) {
				t.Fatalf("lost leading Invoke: %v", err)
			}
			return
		}
		b := m.(*tcap.Begin)
		if len(b.Components) == 0 || b.Components[0].Invoke == nil || len(components) > 0 && len(b.Components) == 1 {
			t.Fatal("lost component")
		}
		checkParsedRoundTrip(t, m, data)
	})
}
