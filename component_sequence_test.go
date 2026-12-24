package tcap_test

import (
	"bytes"
	"fmt"
	"sync"
	"testing"

	tcap "github.com/gomaja/go-asn1-tcap"
)

// Q.774 (06/97) §3.2.1.1.2 gives each peer its own invoke ID space.
// The TC-user can detect duplicate invocations and the invocation state
// machine detects late results (Q.775 §§2.4.2–2.4.3). Preserve the evidence
// in wire order, including repeated IDs in either direction.
func TestComponentSequence(t *testing.T) {
	invoke := tlv("a1", "020180", "80017f", "06012a", "040101")
	segment := func(tag, n string) string {
		return tlv(tag, "020180", tlv("30", "06012a", "0401"+n))
	}
	raw := hx(tlv("65", hexOTID, hexDTID, tlv("6c",
		invoke, invoke, segment("a7", "11"), segment("a7", "22"), segment("a2", "33"), segment("a7", "44"))))
	msg, err := parseAndCheckOwnership(t, raw)
	if err != nil {
		t.Fatal(err)
	}
	cs := msg.(*tcap.Continue).Components
	if len(cs) != 6 {
		t.Fatalf("got %d components", len(cs))
	}
	for _, c := range cs[:2] {
		v := c.Invoke
		if v == nil || v.InvokeID != -128 || v.LinkedID == nil || *v.LinkedID != 127 || v.OpCode != tcap.GlobalCode("1.2") {
			t.Fatalf("invoke = %+v", v)
		}
	}
	for i, c := range cs[2:] {
		r := c.ReturnResultNotLast
		if i == 2 {
			r = c.ReturnResultLast
		}
		if r == nil || r.InvokeID != -128 || r.Result == nil || r.Result.OpCode != tcap.GlobalCode("1.2") ||
			!bytes.Equal(r.Result.Parameter, []byte{4, 1, byte((i + 1) * 0x11)}) {
			t.Fatalf("segment %d = %+v", i, r)
		}
	}
	if out := mustMarshal(t, msg); !bytes.Equal(out, raw) {
		t.Fatalf("reordered components: %x", out)
	}
	cs[0].Invoke.Parameter[2]++
	*cs[0].Invoke.LinkedID = 0
	if cs[1].Invoke.Parameter[2] != 1 || *cs[1].Invoke.LinkedID != 127 {
		t.Fatal("duplicate invokes share mutable fields")
	}
}

// Q.773 (06/97) §4.2.2.6, Tables 25–29. Check every assigned problem
// with both the derivable INTEGER and the unavailable NULL of Table 18.
func TestRejectProblemWireValues(t *testing.T) {
	for tag, last := range []int{2, 7, 2, 4} {
		for code := 0; code <= last; code++ {
			problem := fmt.Sprintf("%02x01%02x", 0x80+tag, code)
			for _, id := range []string{"0500", "0201ff"} {
				raw := hx(tlv("64", hexDTID, tlv("6c", tlv("a4", id, problem))))
				msg, err := tcap.Parse(raw)
				if err != nil {
					t.Fatal(err)
				}
				r := msg.(*tcap.End).Components[0].Reject
				if r == nil || (r.InvokeID == nil) != (id == "0500") || r.InvokeID != nil && *r.InvokeID != -1 {
					t.Fatalf("%x: Reject = %+v", raw, r)
				}
				p := r.Problem
				var got int64
				var ok bool
				switch tag {
				case 0:
					got, ok = p.General.AsInt64()
				case 1:
					got, ok = p.Invoke.AsInt64()
				case 2:
					got, ok = p.ReturnResult.AsInt64()
				case 3:
					got, ok = p.ReturnError.AsInt64()
				}
				if !ok || got != int64(code) || !bytes.Equal(mustMarshal(t, msg), raw) {
					t.Fatalf("%x: %v", raw, p)
				}
			}
		}
	}
}

// The same caller-owned fields and BER input are read by all workers.
// Every worker may edit its decoded message, its recipe and its output.
func TestConcurrentMessageOwnership(t *testing.T) {
	ui := []tcap.External{
		*opaqueE(),
		{IndirectReference: bigInt(9), DataValueDescriptor: new("abc"), Encoding: tcap.ExternalOctetAligned, OctetAligned: hx("1234")},
		{DirectReference: "1.2", Encoding: tcap.ExternalArbitrary, Arbitrary: tcap.BitString{Bytes: []byte{0xff}, BitLength: 1}},
	}
	m := beginD(aarqD(pv("ff", 1), acn3, ui))
	m.Dialogue.DataValueDescriptor = new("request")
	data := mustMarshal(t, m)
	before := bytes.Clone(data)
	opt := tcap.WithDecodeLimits(tcap.DefaultDecodeLimits())
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 24 {
				out, err := m.Marshal()
				if err != nil || !bytes.Equal(out, before) {
					t.Errorf("Marshal = %x, %v", out, err)
					return
				}
				clear(out)
				parsed, err := tcap.Parse(data, opt)
				if err != nil {
					t.Error(err)
					return
				}
				b := parsed.(*tcap.Begin)
				if encoded, err := b.Marshal(); err != nil || !bytes.Equal(encoded, before) {
					t.Errorf("re-encoding = %x, %v", encoded, err)
					return
				}
				clear(b.OTID)
				clear(b.Components[0].Invoke.Parameter)
				*b.Dialogue.DataValueDescriptor = ""
				r := tcap.NewAcceptDialogue(acn3, ui).Response
				for _, v := range []*tcap.BitString{b.Dialogue.Request.ProtocolVersion, r.ProtocolVersion} {
					clear(v.Bytes)
				}
				for _, items := range [][]tcap.External{b.Dialogue.Request.UserInformation, r.UserInformation} {
					clear(items[0].SingleASN1Type)
					items[1].IndirectReference.SetInt64(0)
					*items[1].DataValueDescriptor = ""
					clear(items[1].OctetAligned)
					clear(items[2].Arbitrary.Bytes)
				}
			}
		})
	}
	wg.Wait()
	if !bytes.Equal(data, before) || !bytes.Equal(mustMarshal(t, m), before) ||
		m.Dialogue.Request.ProtocolVersion.Bytes[0] != 0xff || ui[2].Arbitrary.Bytes[0] != 0xff {
		t.Fatal("shared input changed")
	}
}
