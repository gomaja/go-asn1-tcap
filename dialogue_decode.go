package tcap

import (
	wire "github.com/gomaja/go-asn1/telecom/ss7/tcap"
	"github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime"
)

// ITU-T Q.773 (06/97) clauses 3.2 and 4.2.3 identify known dialogue PDUs.
// An invalid known syntax never becomes opaque user data. Dialogue and
// UniDialogue detach the APDU graph. Consume its protocol version and
// diagnostic fields before discarding the wire model.
func decodeDialogue(dp *wire.DialoguePortion, mt MessageType) (*Dialogue, error) {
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
		v := &AUDT{ProtocolVersion: w.ProtocolVersion, ApplicationContextName: acn}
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
			v := &AARQ{ProtocolVersion: w.ProtocolVersion, ApplicationContextName: acn}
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
			v := &AARE{ProtocolVersion: w.ProtocolVersion, ApplicationContextName: acn, Result: w.Result,
				ResultSourceDiagnostic: ResultSourceDiagnostic{DialogueServiceUser: w.ResultSourceDiagnostic.DialogueServiceUser, DialogueServiceProvider: w.ResultSourceDiagnostic.DialogueServiceProvider}}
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
	if descriptor, ok := dp.DataValueDescriptor(); ok && d.Opaque == nil {
		d.DataValueDescriptor = new(descriptor)
	}
	// Q.774 Table 3 and clause 3.2.3. Sender restrictions are separate.
	if err := validateDialogue(&d, mt, false); err != nil {
		return nil, err
	}
	return &d, nil
}

// Both the detached APDU and External snapshot already own the open
// value and octet-aligned buffers. Transfer those without a second copy.
func decodeExternal(e runtime.External) (External, error) {
	if err := validateDescriptor(e.DataValueDescriptor); err != nil {
		return External{}, err
	}
	v := External{IndirectReference: cloneBigInt(e.IndirectReference), DataValueDescriptor: clonePointer(e.DataValueDescriptor), Encoding: e.Encoding,
		SingleASN1Type: e.SingleASN1Type.Bytes, OctetAligned: e.OctetAligned, Arbitrary: cloneBits(e.Arbitrary)}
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
