package tcap_test

import (
	"testing"

	tcap "github.com/gomaja/go-asn1-tcap"
)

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
