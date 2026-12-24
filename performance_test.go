package tcap_test

import (
	"runtime"
	"strings"
	"testing"

	tcap "github.com/gomaja/go-asn1-tcap"
)

func TestDialogueDescriptorAllocations(t *testing.T) {
	const size = 1 << 20
	// Allow three descriptor-sized allocations plus overhead. Decoding the
	// descriptor again during conversion would add another full copy.
	m := beginD(aarqD(pv1(), acn3, nil))
	m.Dialogue.DataValueDescriptor = new(strings.Repeat("x", size))
	input := mustMarshal(t, m)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	parsed, err := tcap.Parse(input)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if got := messageDialogue(parsed).DataValueDescriptor; got == nil || *got != *m.Dialogue.DataValueDescriptor {
		t.Fatal("large descriptor did not round-trip")
	}
	if used := after.TotalAlloc - before.TotalAlloc; used > 3*size+size/2 {
		t.Errorf("Parse allocated %d bytes for a %d-byte descriptor", used, size)
	}

	// A short descriptor should not cause another copy of the large APDU.
	ui := tcap.External{DirectReference: "1.2", Encoding: tcap.ExternalOctetAligned, OctetAligned: make([]byte, size)}
	begin := beginD(aarqD(pv1(), acn3, []tcap.External{ui}))
	marshalBytes := func(descriptor *string) uint64 {
		begin.Dialogue.DataValueDescriptor = descriptor
		runtime.ReadMemStats(&before)
		mustMarshal(t, begin)
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	without, with := marshalBytes(nil), marshalBytes(new("abc"))
	if with > without+size/2 {
		t.Errorf("Marshal allocated %d bytes with a descriptor, %d without", with, without)
	}
}

func BenchmarkParse(b *testing.B) {
	for _, tc := range []struct{ name, input string }{
		{"Definite", "62374804010203046b1e281c060700118605010101a011600f80020780a1090607040000010014036c0fa10d02010102012d30050403010203"},
		{"Indefinite", "62804804010203046b802880060700118605010101a080608080020780a180060704000001001403000000000000000000006c80a10d02010102012d3005040301020300000000"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			data := hx(tc.input)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := tcap.Parse(data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkMarshal(b *testing.B) {
	for _, tc := range []struct {
		name  string
		count int
	}{{"Single", 1}, {"Eight", 8}} {
		b.Run(tc.name, func(b *testing.B) {
			m := beginD(aarqD(pv1(), acn3, []tcap.External{*opaqueE()}))
			for i := 1; i < tc.count; i++ {
				m.Components = append(m.Components, invokeC(int64(i+1)))
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := m.Marshal(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
