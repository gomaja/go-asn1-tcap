package tcap_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	tcap "github.com/gomaja/go-asn1-tcap"
	"github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime/ber"
)

// Q.773 (06/97) §4.2.3 permits a user-defined abstract syntax. The
// single-ASN1-type contains one complete BER element (X.690 §8.18.9).
// Decode budgets on the receiving side must not prevent re-encoding it.
func TestOpaqueDialogueRaisedLimits(t *testing.T) {
	limits := tcap.DefaultDecodeLimits()
	depth := limits.MaxDepth + 1
	for _, tc := range []struct {
		name, value string
		opt         tcap.DecodeLimits
	}{
		{"depth", strings.Repeat("3080", depth) + "0500" + strings.Repeat("0000", depth), tcap.DecodeLimits{MaxDepth: depth + 4}},
		{"elements", tlv("30", strings.Repeat("0500", limits.MaxElements)), tcap.DecodeLimits{MaxElements: limits.MaxElements + 10}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := hx(tlv("64", hexDTID, dialoguePortion("06012a", tc.value)))
			if m, err := tcap.Parse(input); m != nil || !errors.Is(err, ber.ErrResourceLimit) {
				t.Fatalf("default limits returned %T, %v", m, err)
			}
			m, err := tcap.Parse(input, tcap.WithDecodeLimits(tc.opt))
			if err != nil {
				t.Fatal(err)
			}
			out, err := m.Marshal()
			if err != nil || !bytes.Equal(out, input) {
				t.Fatalf("opaque round trip produced %d of %d bytes, %v", len(out), len(input), err)
			}
			e := m.(*tcap.End).Dialogue.Opaque
			e.SingleASN1Type = e.SingleASN1Type[:len(e.SingleASN1Type)-1]
			if out, err := m.Marshal(); out != nil || !errors.Is(err, ber.ErrTruncated) {
				t.Fatalf("truncated value produced %d bytes, %v", len(out), err)
			}
		})
	}
}

// The work limit counts octets, so an Opaque value longer than the default
// limit needs a raised one.
func TestOpaqueDialogueWorkLimit(t *testing.T) {
	value := make([]byte, tcap.DefaultDecodeLimits().MaxWork+1)
	raw := mustMarshal(t, &tcap.End{DTID: tidD, Dialogue: &tcap.Dialogue{Opaque: &tcap.External{
		DirectReference: "1.2", Encoding: tcap.ExternalOctetAligned, OctetAligned: value}}})
	m, err := tcap.Parse(raw, tcap.WithDecodeLimits(tcap.DecodeLimits{MaxWork: 2 * len(raw)}))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m.(*tcap.End).Dialogue.Opaque.OctetAligned, value) {
		t.Fatal("opaque value changed")
	}
}

func TestRefusalDiagnosticError(t *testing.T) {
	diag := tcap.ResultSourceDiagnostic{DialogueServiceProvider: new(tcap.NewDialogueServiceProviderDiagnostic(3))}
	m := &tcap.Abort{DTID: tidD, Dialogue: tcap.NewRejectDialogue(acn3, diag, nil)}
	if _, err := m.Marshal(); !errors.Is(err, tcap.ErrUnexpectedDialogueDiagnostic) || strings.Contains(err.Error(), "accepted") {
		t.Fatalf("reject-permanent diagnostic error = %v", err)
	}
}

func TestNilErrorReceivers(t *testing.T) {
	for name, e := range map[string]error{"ParseError": (*tcap.ParseError)(nil), "FieldError": (*tcap.FieldError)(nil)} {
		t.Run(name, func(t *testing.T) {
			if e.Error() != "<nil>" || errors.Unwrap(e) != nil {
				t.Fatal("nil error receiver has a message or cause")
			}
		})
	}
}

// Q.774 §3.2.3 requires just version1 in AARE. The trailing bits outside
// the declared length are padding (X.690 §§8.6.2.2, 8.6.2.4).
func TestAAREVersionPadding(t *testing.T) {
	for n := 1; n <= 24; n++ {
		bits := make([]byte, (n+7)/8)
		bits[0] = 0x80
		bits[len(bits)-1] |= byte(0xff >> ((n-1)%8 + 1))
		m := &tcap.End{DTID: tidD, Dialogue: tcap.NewAcceptDialogue(acn3, nil)}
		m.Dialogue.Response.ProtocolVersion = &tcap.BitString{Bytes: bits, BitLength: n}
		before := bytes.Clone(bits)
		raw := mustMarshal(t, m)
		if !bytes.Equal(bits, before) {
			t.Fatalf("changed caller's %d-bit version", n)
		}
		if _, err := tcap.Parse(raw); err != nil {
			t.Fatalf("%d bits: %v", n, err)
		}
		if n > 1 {
			bits[len(bits)-1] |= 0x80 >> ((n - 1) % 8)
			if out, err := m.Marshal(); out != nil || !errors.Is(err, tcap.ErrUnsupportedProtocolVersion) {
				t.Fatalf("version at bit %d: %x, %v", n-1, out, err)
			}
		}
	}
}

// Q.773 §2 gives the ASN.1 precedence. Annex A constrains P-AbortCause
// to 0..127, while §4.2.1.4 Table 12 assigns names only to 0..4.
func TestPAbortAssignedValues(t *testing.T) {
	for code := range 128 {
		raw := []byte{0x67, 6, 0x49, 1, 0xff, 0x4a, 1, byte(code)}
		m, err := tcap.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		cause := m.(*tcap.Abort).PAbortCause
		_, named := cause.Name()
		if n, ok := cause.AsInt64(); !ok || n != int64(code) || named != (code <= 4) || !bytes.Equal(mustMarshal(t, m), raw) {
			t.Fatalf("cause %d decoded as %v (named %t)", code, cause, named)
		}
	}
}
