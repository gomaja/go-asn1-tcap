package tcap

import (
	"slices"

	wire "github.com/gomaja/go-asn1/telecom/ss7/tcap"
	"github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime"
	"github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime/ber"
	"github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime/tag"
)

// ITU-T Q.773 (06/97) clauses 3.2 and 4.2.3 identify known dialogue PDUs.
// An invalid known syntax never becomes opaque user data. The contents
// start at the transaction IDs or, during inspection, at the dialogue.
func decodeDialogue(dp *wire.DialoguePortion, mt MessageType, contents []byte, limits DecodeLimits) (*Dialogue, error) {
	if dp == nil {
		return nil, nil
	}
	var d Dialogue
	if p, ok := dp.UniDialogue(); ok {
		w := p.UnidialoguePDU
		acn, err := decodeOID(w.ApplicationContextName)
		if err != nil {
			return nil, err
		}
		v := &AUDT{ProtocolVersion: cloneBitsPointer(w.ProtocolVersion), ApplicationContextName: acn}
		if w.UserInformation != nil {
			ui, err := decodeExternals(w.UserInformation.Values)
			if err != nil {
				return nil, err
			}
			v.UserInformation = ui
		}
		d.Unidirectional = v
	} else if p, ok := dp.Dialogue(); ok {
		switch {
		case p.DialogueRequest != nil:
			w := p.DialogueRequest
			acn, err := decodeOID(w.ApplicationContextName)
			if err != nil {
				return nil, err
			}
			v := &AARQ{ProtocolVersion: cloneBitsPointer(w.ProtocolVersion), ApplicationContextName: acn}
			if w.UserInformation != nil {
				ui, err := decodeExternals(w.UserInformation.Values)
				if err != nil {
					return nil, err
				}
				v.UserInformation = ui
			}
			d.Request = v
		case p.DialogueResponse != nil:
			w := p.DialogueResponse
			acn, err := decodeOID(w.ApplicationContextName)
			if err != nil {
				return nil, err
			}
			v := &AARE{ProtocolVersion: cloneBitsPointer(w.ProtocolVersion), ApplicationContextName: acn, Result: w.Result,
				ResultSourceDiagnostic: ResultSourceDiagnostic{DialogueServiceUser: clonePointer(w.ResultSourceDiagnostic.DialogueServiceUser), DialogueServiceProvider: clonePointer(w.ResultSourceDiagnostic.DialogueServiceProvider)}}
			if w.UserInformation != nil {
				ui, err := decodeExternals(w.UserInformation.Values)
				if err != nil {
					return nil, err
				}
				v.UserInformation = ui
			}
			d.Response = v
		case p.DialogueAbort != nil:
			w := p.DialogueAbort
			v := &ABRT{AbortSource: w.AbortSource}
			if w.UserInformation != nil {
				ui, err := decodeExternals(w.UserInformation.Values)
				if err != nil {
					return nil, err
				}
				v.UserInformation = ui
			}
			d.Abort = v
		default:
			return nil, ErrUnexpectedDialoguePDU
		}
	} else {
		e, err := dp.External()
		if err != nil {
			return nil, err
		}
		// Q.773 clause 4.2.3: under the dialogue-as or uniDialogue-as
		// direct-reference the data value shall be a dialogue PDU, and user
		// information has a user-defined abstract syntax name. The codec
		// does not decode the PDU of an EXTERNAL that also carries an
		// indirect-reference, which only WithTolerance lets through. It is a
		// malformed known syntax, not user data; encodeDialogue refuses the
		// same Opaque.
		if e.DirectReference == wire.DialogueAsId() || e.DirectReference == wire.UniDialogueAsId() {
			return nil, fieldError("Dialogue", ErrUnexpectedDialoguePDU)
		}
		x, err := decodeExternal(e)
		if err != nil {
			return nil, err
		}
		d.Opaque = &x
	}
	if d.Opaque == nil {
		descriptor, err := dialogueDescriptor(contents, limits)
		if err != nil {
			return nil, err
		}
		d.DataValueDescriptor = descriptor
	}
	// Q.774 Table 3 and clause 3.2.3. Sender restrictions are separate.
	if err := validateDialogue(&d, mt, false); err != nil {
		return nil, err
	}
	return &d, nil
}

func decodeExternal(e runtime.External) (External, error) {
	if err := validateDescriptor(e.DataValueDescriptor); err != nil {
		return External{}, err
	}
	v := External{IndirectReference: cloneBigInt(e.IndirectReference), DataValueDescriptor: clonePointer(e.DataValueDescriptor), Encoding: e.Encoding,
		SingleASN1Type: slices.Clone(e.SingleASN1Type.Bytes), OctetAligned: slices.Clone(e.OctetAligned), Arbitrary: cloneBits(e.Arbitrary)}
	if !e.DirectReference.IsZero() {
		oid, err := decodeOID(e.DirectReference)
		if err != nil {
			return v, err
		}
		v.DirectReference = oid
	}
	return v, nil
}

func decodeExternals(es []runtime.External) ([]External, error) {
	// The caller's non-nil collection pointer means present, even with nil Values.
	out := make([]External, len(es))
	for i, e := range es {
		v, err := decodeExternal(e)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

// Q.773 (06/97) clause 3.1. Only the transaction IDs precede a dialogue.
// The codec has already validated these elements, including constructed
// IDs accepted under WithTolerance.
func dialogueOffset(contents []byte) (int, error) {
	offset := 0
	for {
		t, err := ber.PeekTag(contents[offset:])
		if err != nil {
			return 0, err
		}
		if t.Class == tag.ClassApplication && t.Number == 11 {
			return offset, nil
		}
		if t.Class != tag.ClassApplication || (t.Number != 8 && t.Number != 9) {
			return 0, ber.ErrUnexpectedElement
		}
		_, n, _, err := ber.DecodeEncodedTLV(contents[offset:])
		if err != nil {
			return 0, err
		}
		offset += n
	}
}

// A recognized EXTERNAL has direct-reference and no indirect-reference
// (X.690 (02/2021) §§8.18.1–4). Read only the headers up to the optional
// descriptor. External() would encode the entire inner PDU again.
func dialogueDescriptor(contents []byte, limits DecodeLimits) (*string, error) {
	start, err := dialogueOffset(contents)
	if err != nil {
		return nil, err
	}
	envelope := inspectedContents(contents[start:])
	fields := inspectedContents(envelope)
	_, n, _, err := ber.DecodeEncodedTLV(fields)
	if err != nil {
		return nil, err
	}
	t, err := ber.PeekTag(fields[n:])
	if err != nil {
		return nil, err
	}
	if t.Class != tag.ClassUniversal || t.Number != tag.TagObjectDesc {
		return nil, nil
	}
	desc, _, err := ber.DecodeString(fields[n:], tag.TagObjectDesc, ber.WithDecodeLimits(limits))
	if err != nil {
		return nil, err
	}
	return &desc, nil
}
