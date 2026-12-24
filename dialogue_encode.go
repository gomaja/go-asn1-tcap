package tcap

import (
	"fmt"
	"slices"

	wire "github.com/gomaja/go-asn1/telecom/ss7/tcap"
	"github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime"
	"github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime/ber"
	"github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime/tag"
)

// ITU-T Q.773 (06/97) Tables 30-37 identify the dialogue abstract syntax.
func encodeDialogue(d *Dialogue) (*wire.DialoguePortion, error) {
	if d == nil {
		return nil, nil
	}
	if d.Opaque != nil {
		if d.DataValueDescriptor != nil {
			return nil, fieldError("Dialogue.DataValueDescriptor", ErrUnexpectedDialogueDescriptor)
		}
		e, err := encodeExternal(*d.Opaque, "Dialogue.Opaque", -1)
		if err != nil {
			return nil, err
		}
		// Q.773 §4.2.3 and Q.774 Table 3 require the sender rules
		// of the structured alternatives for these abstract syntaxes.
		if e.DirectReference == wire.DialogueAsId() || e.DirectReference == wire.UniDialogueAsId() {
			return nil, fieldError("Dialogue.Opaque.DirectReference", ErrUnexpectedDialoguePDU)
		}
		w, err := encodeOpaque(e)
		if err != nil {
			return nil, fieldError("Dialogue.Opaque", err)
		}
		return &w, nil
	}
	// MarshalBER clears unused bits in its own output buffer, so it
	// can read the supplied protocol version directly.
	var portion wire.DialoguePortion
	switch {
	case d.Request != nil:
		const path = "Dialogue.Request"
		v := d.Request
		acn, e := encodeOID(v.ApplicationContextName, path+".ApplicationContextName")
		if e != nil {
			return nil, e
		}
		ui, e := encodeExternals(v.UserInformation, path+".UserInformation")
		if e != nil {
			return nil, e
		}
		w := wire.AARQApdu{ProtocolVersion: v.ProtocolVersion, ApplicationContextName: acn}
		if ui != nil {
			w.UserInformation = &wire.UserInformation{Values: ui}
		}
		portion = wire.NewDialoguePortionDialogue(wire.NewDialoguePDUDialogueRequest(w))
	case d.Response != nil:
		const path = "Dialogue.Response"
		v := d.Response
		acn, e := encodeOID(v.ApplicationContextName, path+".ApplicationContextName")
		if e != nil {
			return nil, e
		}
		ui, e := encodeExternals(v.UserInformation, path+".UserInformation")
		if e != nil {
			return nil, e
		}
		w := wire.AAREApdu{ProtocolVersion: v.ProtocolVersion, ApplicationContextName: acn, Result: v.Result}
		if ui != nil {
			w.UserInformation = &wire.UserInformation{Values: ui}
		}
		if v.ResultSourceDiagnostic.DialogueServiceUser != nil {
			w.ResultSourceDiagnostic = wire.NewAssociateSourceDiagnosticDialogueServiceUser(*v.ResultSourceDiagnostic.DialogueServiceUser)
		} else {
			w.ResultSourceDiagnostic = wire.NewAssociateSourceDiagnosticDialogueServiceProvider(*v.ResultSourceDiagnostic.DialogueServiceProvider)
		}
		portion = wire.NewDialoguePortionDialogue(wire.NewDialoguePDUDialogueResponse(w))
	case d.Abort != nil:
		const path = "Dialogue.Abort"
		v := d.Abort
		ui, e := encodeExternals(v.UserInformation, path+".UserInformation")
		if e != nil {
			return nil, e
		}
		w := wire.ABRTApdu{AbortSource: v.AbortSource}
		if ui != nil {
			w.UserInformation = &wire.UserInformation{Values: ui}
		}
		portion = wire.NewDialoguePortionDialogue(wire.NewDialoguePDUDialogueAbort(w))
	case d.Unidirectional != nil:
		const path = "Dialogue.Unidirectional"
		v := d.Unidirectional
		acn, e := encodeOID(v.ApplicationContextName, path+".ApplicationContextName")
		if e != nil {
			return nil, e
		}
		ui, e := encodeExternals(v.UserInformation, path+".UserInformation")
		if e != nil {
			return nil, e
		}
		w := wire.AUDTApdu{ProtocolVersion: v.ProtocolVersion, ApplicationContextName: acn}
		if ui != nil {
			w.UserInformation = &wire.UserInformation{Values: ui}
		}
		uni := wire.NewUniDialoguePDUUnidialoguePDU(w)
		portion = wire.NewDialoguePortionUniDialogue(uni)
	}
	if err := portion.SetDataValueDescriptor(d.DataValueDescriptor); err != nil {
		return nil, fieldError("Dialogue.DataValueDescriptor", err)
	}
	return &portion, nil
}

// Q.773 (06/97) Annex A, DialoguePortion ::= [APPLICATION 11] EXPLICIT EXTERNAL.
// The wire model imports opaque values through its BER decoder. Bound that
// internal read by the size of the just-encoded value, as for other open
// types. A caller may have parsed it with higher limits than the defaults.
func encodeOpaque(e runtime.External) (wire.DialoguePortion, error) {
	var portion wire.DialoguePortion
	external, err := ber.EncodeExternal(e)
	if err != nil {
		return portion, err
	}
	data, err := ber.EncodeExplicitTagWithClass(tag.ClassApplication, 11, external)
	if err != nil {
		return portion, err
	}
	limits := ber.DecodeLimits{MaxDepth: len(data), MaxElements: len(data), MaxWork: len(data)}
	err = portion.UnmarshalBER(data, ber.WithDecodeLimits(limits), ber.WithoutReplayCapture())
	return portion, err
}

func encodeOID(v OID, path string) (runtime.ObjectIdentifier, error) {
	arcs, err := parseOID(string(v))
	return arcs, fieldError(path, err)
}

// ITU-T X.690 (02/2021) clause 8.18: EXTERNAL selects exactly one encoding.
// Identification constraints are enforced by the codec's EncodeExternal.
func encodeExternal(v External, path string, index int) (runtime.External, error) {
	fail := func(suffix string, err error) error {
		if index >= 0 {
			path = fmt.Sprintf("%s[%d]", path, index)
		}
		return fieldError(path+suffix, err)
	}
	otherSingle := len(v.SingleASN1Type) != 0
	otherOctets := len(v.OctetAligned) != 0
	otherBits := v.Arbitrary.BitLength != 0 || len(v.Arbitrary.Bytes) != 0
	valid := false
	switch v.Encoding {
	case runtime.ExternalSingleASN1Type:
		valid = !otherOctets && !otherBits
	case runtime.ExternalOctetAligned:
		valid = !otherSingle && !otherBits
	case runtime.ExternalArbitrary:
		valid = !otherSingle && !otherOctets
	}
	if !valid {
		return runtime.External{}, fail("", ErrExternalEncoding)
	}
	if err := validateDescriptor(v.DataValueDescriptor); err != nil {
		return runtime.External{}, fail(".DataValueDescriptor", err)
	}
	w := runtime.External{IndirectReference: cloneBigInt(v.IndirectReference), DataValueDescriptor: clonePointer(v.DataValueDescriptor), Encoding: v.Encoding,
		SingleASN1Type: runtime.RawValue{Bytes: slices.Clone(v.SingleASN1Type)}, OctetAligned: slices.Clone(v.OctetAligned), Arbitrary: cloneBits(v.Arbitrary)}
	if v.DirectReference != "" {
		arcs, err := parseOID(string(v.DirectReference))
		if err != nil {
			return w, fail(".DirectReference", err)
		}
		w.DirectReference = arcs
	}
	return w, nil
}

func encodeExternals(v []External, path string) ([]runtime.External, error) {
	if v == nil {
		return nil, nil
	}
	out := make([]runtime.External, len(v))
	for i, e := range v {
		w, err := encodeExternal(e, path, i)
		if err != nil {
			return nil, err
		}
		out[i] = w
	}
	return out, nil
}
