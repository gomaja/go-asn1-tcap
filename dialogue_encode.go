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
		// Q.773 clause 4.2.3 and Q.774 Table 3 require the sender rules
		// of the structured alternatives for these abstract syntaxes.
		if d.Opaque.DirectReference != "" {
			arcs, err := encodeOID(d.Opaque.DirectReference, "Dialogue.Opaque.DirectReference")
			if err != nil {
				return nil, err
			}
			if arcs == wire.DialogueAsId() || arcs == wire.UniDialogueAsId() {
				return nil, fieldError("Dialogue.Opaque.DirectReference", ErrUnexpectedDialoguePDU)
			}
		}
		e, err := encodeExternal(*d.Opaque, "Dialogue.Opaque", -1)
		if err != nil {
			return nil, err
		}
		w, err := wire.NewDialoguePortionExternal(e)
		if err != nil {
			return nil, fieldError("Dialogue.Opaque", err)
		}
		return &w, nil
	}
	var pdu wire.DialoguePDU
	switch {
	case d.Request != nil:
		v, path := d.Request, "Dialogue.Request"
		acn, e := encodeOID(v.ApplicationContextName, path+".ApplicationContextName")
		if e != nil {
			return nil, e
		}
		ui, e := encodeExternals(v.UserInformation, path+".UserInformation")
		if e != nil {
			return nil, e
		}
		w := wire.AARQApdu{ProtocolVersion: cloneBitsPointer(v.ProtocolVersion), ApplicationContextName: acn}
		if ui != nil {
			w.UserInformation = &wire.UserInformation{Values: ui}
		}
		pdu = wire.NewDialoguePDUDialogueRequest(w)
	case d.Response != nil:
		v, path := d.Response, "Dialogue.Response"
		acn, e := encodeOID(v.ApplicationContextName, path+".ApplicationContextName")
		if e != nil {
			return nil, e
		}
		ui, e := encodeExternals(v.UserInformation, path+".UserInformation")
		if e != nil {
			return nil, e
		}
		w := wire.AAREApdu{ProtocolVersion: cloneBitsPointer(v.ProtocolVersion), ApplicationContextName: acn, Result: v.Result}
		if ui != nil {
			w.UserInformation = &wire.UserInformation{Values: ui}
		}
		if v.ResultSourceDiagnostic.DialogueServiceUser != nil {
			w.ResultSourceDiagnostic = wire.NewAssociateSourceDiagnosticDialogueServiceUser(*v.ResultSourceDiagnostic.DialogueServiceUser)
		} else {
			w.ResultSourceDiagnostic = wire.NewAssociateSourceDiagnosticDialogueServiceProvider(*v.ResultSourceDiagnostic.DialogueServiceProvider)
		}
		pdu = wire.NewDialoguePDUDialogueResponse(w)
	case d.Abort != nil:
		v, path := d.Abort, "Dialogue.Abort"
		ui, e := encodeExternals(v.UserInformation, path+".UserInformation")
		if e != nil {
			return nil, e
		}
		w := wire.ABRTApdu{AbortSource: v.AbortSource}
		if ui != nil {
			w.UserInformation = &wire.UserInformation{Values: ui}
		}
		pdu = wire.NewDialoguePDUDialogueAbort(w)
	case d.Unidirectional != nil:
		v, path := d.Unidirectional, "Dialogue.Unidirectional"
		acn, e := encodeOID(v.ApplicationContextName, path+".ApplicationContextName")
		if e != nil {
			return nil, e
		}
		ui, e := encodeExternals(v.UserInformation, path+".UserInformation")
		if e != nil {
			return nil, e
		}
		w := wire.AUDTApdu{ProtocolVersion: cloneBitsPointer(v.ProtocolVersion), ApplicationContextName: acn}
		if ui != nil {
			w.UserInformation = &wire.UserInformation{Values: ui}
		}
		uni := wire.NewUniDialoguePDUUnidialoguePDU(w)
		portion := wire.NewDialoguePortionUniDialogue(uni)
		return &portion, nil
	}
	portion := wire.NewDialoguePortionDialogue(pdu)
	return &portion, nil
}

// The generated typed constructors omit the descriptor. Insert it after
// direct-reference (X.690 (02/2021) §§8.18.1, 8.18.3) in the freshly
// encoded, definite-length message. Only the three enclosing lengths change.
func withDescriptor(message []byte, descriptor string) ([]byte, error) {
	desc, err := ber.EncodeStringTagChecked(tag.TagObjectDesc, descriptor)
	if err != nil {
		return nil, fieldError("Dialogue.DataValueDescriptor", err)
	}
	mt, _, contents, err := ber.DecodeEncodedTLV(message)
	if err != nil {
		return nil, err
	}
	start, err := dialogueOffset(contents)
	if err != nil {
		return nil, err
	}
	dp, n, envelope, err := ber.DecodeEncodedTLV(contents[start:])
	if err != nil {
		return nil, err
	}
	ext, _, fields, err := ber.DecodeEncodedTLV(envelope)
	if err != nil {
		return nil, err
	}
	_, oidLen, _, err := ber.DecodeEncodedTLV(fields)
	if err != nil {
		return nil, err
	}
	envelope, err = ber.EncodeTLV(ext, slices.Insert(fields, oidLen, desc...))
	if err != nil {
		return nil, err
	}
	portion, err := ber.EncodeTLV(dp, envelope)
	if err != nil {
		return nil, err
	}
	return ber.EncodeTLV(mt, slices.Replace(contents, start, start+n, portion...))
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
