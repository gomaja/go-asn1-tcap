package tcap_test

import (
	"errors"
	"sync"
	"testing"

	tcap "github.com/gomaja/go-asn1-tcap"
	"github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime/ber"
)

func TestParseRejectsInvalidOptions(t *testing.T) {
	for _, opts := range [][]tcap.ParseOption{
		{tcap.WithTolerance(nil)},
		{tcap.WithTolerance(&ber.ViolationLog{}), tcap.WithTolerance(nil)},
		{tcap.WithDecodeLimits(ber.DecodeLimits{MaxWork: -1})},
	} {
		_, err := tcap.Parse([]byte{0}, opts...)
		var pe *tcap.ParseError
		if !errors.Is(err, tcap.ErrInvalidParseOption) || !errors.Is(err, ber.ErrInvalidValue) || errors.As(err, &pe) {
			t.Fatalf("options: %v", err)
		}
	}
	if err := ber.ValidateDecodeOptions(ber.WithTolerance(nil)); !errors.Is(err, ber.ErrInvalidValue) {
		t.Fatalf("runtime nil-log validation: %v", err)
	}
}

func TestParseLastToleranceWins(t *testing.T) {
	// Exercise the codec's component ID bounds with separate logs.
	for _, component := range []string{
		tlv("a1", "020200c8", "020101"),
		tlv("a1", "020101", "800200c8", "020101"),
		tlv("a2", "020200c8"),
		tlv("a7", "020200c8"),
		tlv("a3", "020200c8", "020101"),
		tlv("a4", "020200c8", "800100"),
	} {
		for _, firstNil := range []bool{false, true} {
			var first, second ber.ViolationLog
			firstLog := &first
			if firstNil {
				firstLog = nil
			}
			m, err := tcap.Parse(hx(tlv("62", "480101", tlv("6c", component))),
				tcap.WithTolerance(firstLog), tcap.WithTolerance(&second))
			if err != nil || m == nil || len(first.Snapshot()) != 0 || len(second.Snapshot()) != 1 {
				t.Fatalf("component %s, first nil %t: Parse = %#v, %v; logs %v / %v", component, firstNil, m, err, first.Snapshot(), second.Snapshot())
			}
		}
	}
}

func TestConcurrentSharedViolationLog(t *testing.T) {
	var log tcap.ViolationLog
	opt := tcap.WithTolerance(&log)
	good := hx("620448810101")              // one long-form length below 128
	bad := hx("620b4801016c8105a103020101") // tolerated length, then missing opcode
	const workers, iterations = 8, 24
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for range iterations {
				if _, err := tcap.Parse(good, opt); err != nil {
					t.Error(err)
					return
				}
				if _, err := tcap.Parse(bad, opt); err == nil {
					t.Error("accepted an incomplete Invoke")
					return
				}
				// Mutating a snapshot must leave all other readers unaffected.
				snapshot := log.Snapshot()
				if len(snapshot) == 0 || len(snapshot[0].ChildIndexes) != 1 || snapshot[0].ChildIndexes[0] != 0 {
					t.Error("missing or corrupted violation location")
					return
				}
				snapshot[0].ChildIndexes[0] = -1
			}
		})
	}
	wg.Wait()
	if got := len(log.Snapshot()); got != workers*iterations {
		t.Fatalf("got %d reports, want one per successful parse (%d)", got, workers*iterations)
	}
}
