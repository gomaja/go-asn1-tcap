package tcap_test

import (
	"testing"

	tcap "github.com/gomaja/go-asn1-tcap"
)

// Keep the operation and parameter identical across the request and replies.
// Dialogue measures the public codec with a minimal Begin around the AARQ.
func BenchmarkMessage(b *testing.B) {
	invoke := []tcap.Component{invokeC(1)}
	result := []tcap.Component{{ReturnResultLast: &tcap.ReturnResult{
		InvokeID: 1, Result: &tcap.Result{OpCode: tcap.LocalCode(45), Parameter: hx("30050403010203")},
	}}}
	request := aarqD(pv1(), acn3, nil)
	for _, tc := range []struct {
		name string
		msg  tcap.Message
	}{
		{"BeginAARQInvoke", &tcap.Begin{OTID: tidO, Dialogue: request, Components: invoke}},
		{"ContinueAAREResult", &tcap.Continue{OTID: tidO, DTID: tidD, Dialogue: tcap.NewAcceptDialogue(acn3, nil), Components: result}},
		{"EndAAREResult", &tcap.End{DTID: tidD, Dialogue: tcap.NewAcceptDialogue(acn3, nil), Components: result}},
		{"AbortABRT", &tcap.Abort{DTID: tidD, Dialogue: tcap.NewUserAbortDialogue(nil)}},
		{"UniAUDTInvoke", &tcap.Unidirectional{Dialogue: audtD(pv1(), acn3), Components: invoke}},
		{"BeginInvoke", &tcap.Begin{OTID: tidO, Components: invoke}},
		{"EndResult", &tcap.End{DTID: tidD, Components: result}},
		{"Dialogue", &tcap.Begin{OTID: tidO, Dialogue: aarqD(pv1(), acn3, []tcap.External{*opaqueE()})}},
	} {
		data, err := tc.msg.Marshal()
		if err != nil {
			b.Fatal(err)
		}
		b.Run(tc.name+"/Marshal", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := tc.msg.Marshal(); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(tc.name+"/Parse", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := tcap.Parse(data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
