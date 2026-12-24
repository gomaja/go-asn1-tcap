package tcap

import (
	"fmt"
	"strings"

	"github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime"
	"github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime/ber"
)

func fieldError(path string, err error) error {
	if err == nil {
		return nil
	}
	return &FieldError{Path: path, Err: err}
}

func alternative(count int, none, multiple error) error {
	if count == 0 {
		return none
	}
	if count > 1 {
		return multiple
	}
	return nil
}

func set(v bool) int {
	if v {
		return 1
	}
	return 0
}

// ITU-T Q.774 (06/97) Table 3 governs placement; clause 3.2.3 governs versions.
func validateDialogue(d *Dialogue, mt MessageType, sender bool) error {
	if d == nil {
		return nil
	}
	count := set(d.Request != nil) + set(d.Response != nil) + set(d.Abort != nil) + set(d.Unidirectional != nil) + set(d.Opaque != nil)
	if err := alternative(count, ErrDialogueNoAlternative, ErrDialogueMultipleAlternatives); err != nil {
		return fieldError("Dialogue", err)
	}
	// ITU-T Q.774 (06/97) Table 3 and Figure A.5, sheets 3 and 7: a Begin
	// carries the AARQ, a Continue or an End an AARE, an Abort an AARE or an
	// ABRT. Another abstract syntax may appear in a Continue or an End (clause
	// 3.2.1.2) and in an Abort (Q.773 (06/97) clause 3.1, DialoguePortion).
	allowed := d.Opaque != nil
	switch mt {
	case MessageTypeBegin:
		allowed = d.Request != nil
	case MessageTypeContinue, MessageTypeEnd:
		allowed = allowed || d.Response != nil
	case MessageTypeAbort:
		allowed = allowed || d.Response != nil || d.Abort != nil
	case MessageTypeUnidirectional:
		// Q.773 clause 4.2.3 syntax restrictions belong to the codec.
		allowed = allowed || d.Unidirectional != nil
	}
	if !allowed {
		return fieldError("Dialogue", ErrUnexpectedDialoguePDU)
	}
	if d.Opaque == nil {
		if err := validateDescriptor(d.DataValueDescriptor); err != nil {
			return fieldError("Dialogue.DataValueDescriptor", err)
		}
	}
	if r := d.Response; r != nil {
		// Q.774 Table 3, Note 3 and clauses 3.2.1.2 and 3.2.3: an AARE accepts
		// the dialogue in a Continue or an End and rejects it permanently in an
		// Abort; no other result applies.
		result, fits := r.Result.AsInt64()
		accepted := result == AssociateResultAccepted
		if !fits || !accepted && result != AssociateResultRejectPermanent || (mt == MessageTypeAbort) == accepted {
			return fieldError("Dialogue.Response.Result", ErrUnexpectedDialogueResult)
		}
		if !onlyVersion1(r.ProtocolVersion) {
			return fieldError("Dialogue.Response.ProtocolVersion", ErrUnsupportedProtocolVersion)
		}
		diag := r.ResultSourceDiagnostic
		count := set(diag.DialogueServiceUser != nil) + set(diag.DialogueServiceProvider != nil)
		if err := alternative(count, ErrResultSourceDiagnosticNoAlternative, ErrResultSourceDiagnosticMultipleAlternatives); err != nil {
			return fieldError("Dialogue.Response.ResultSourceDiagnostic", err)
		}
		if sender && accepted {
			// ITU-T Q.774 (06/97) clause 3.2.1.2, dialogue confirmation and end.
			user := diag.DialogueServiceUser
			if user == nil {
				return fieldError("Dialogue.Response.ResultSourceDiagnostic", ErrUnexpectedDialogueDiagnostic)
			}
			if code, ok := user.AsInt64(); !ok || code != DialogueServiceUserNull && code != DialogueServiceUserNoReasonGiven {
				return fieldError("Dialogue.Response.ResultSourceDiagnostic", ErrUnexpectedDialogueDiagnostic)
			}
		}
		if sender && !accepted {
			// ITU-T Q.773 (06/97) Tables 58–59 define values 0..2 for both
			// dialogue-service-user and dialogue-service-provider diagnostics.
			if diag.DialogueServiceUser != nil {
				if code, ok := diag.DialogueServiceUser.AsInt64(); !ok || code < DialogueServiceUserNull || code > DialogueServiceUserApplicationContextNameNotSupported {
					return fieldError("Dialogue.Response.ResultSourceDiagnostic", ErrUnexpectedDialogueDiagnostic)
				}
			}
			if diag.DialogueServiceProvider != nil {
				if code, ok := diag.DialogueServiceProvider.AsInt64(); !ok || code < DialogueServiceProviderNull || code > DialogueServiceProviderNoCommonDialoguePortion {
					return fieldError("Dialogue.Response.ResultSourceDiagnostic", ErrUnexpectedDialogueDiagnostic)
				}
			}
		}
		// ITU-T Q.774 (06/97) clause 3.2.3 and Q.773 Table 59. Even an
		// empty user-information sequence is present.
		if sender && !accepted && diag.DialogueServiceProvider != nil && r.UserInformation != nil {
			if code, ok := diag.DialogueServiceProvider.AsInt64(); ok && code == DialogueServiceProviderNoCommonDialoguePortion {
				return fieldError("Dialogue.Response.UserInformation", ErrUnexpectedUserInformation)
			}
		}
	}
	if sender {
		if r := d.Request; r != nil && !OffersVersion1(r.ProtocolVersion) {
			return fieldError("Dialogue.Request.ProtocolVersion", ErrUnsupportedProtocolVersion)
		}
		if r := d.Unidirectional; r != nil && !OffersVersion1(r.ProtocolVersion) {
			return fieldError("Dialogue.Unidirectional.ProtocolVersion", ErrUnsupportedProtocolVersion)
		}
		if r := d.Abort; r != nil {
			// ITU-T Q.773 (06/97) Table 60 defines only these two sources.
			source, ok := r.AbortSource.AsInt64()
			if !ok || source != ABRTSourceDialogueServiceUser && source != ABRTSourceDialogueServiceProvider {
				return fieldError("Dialogue.Abort.AbortSource", ErrInvalidAbortSource)
			}
			// Q.774 clause 3.2.2.1 excludes user information on provider abort.
			if source == ABRTSourceDialogueServiceProvider && r.UserInformation != nil {
				return fieldError("Dialogue.Abort.UserInformation", ErrUnexpectedUserInformation)
			}
		}
	}
	return nil
}

// onlyVersion1 reports whether protocol-version is {version1}: bit 0 set and
// no other bit of the value set.
func onlyVersion1(v *runtime.BitString) bool {
	if v == nil {
		return true
	}
	if !OffersVersion1(v) {
		return false
	}
	// Ignore trailing zero bits and padding (X.690 §§8.6.2.2, 8.6.2.4).
	// Leave inconsistent storage lengths to the codec's BIT STRING check.
	for i, b := range v.Bytes {
		if i == 0 {
			b &^= 0x80
		}
		if i == v.BitLength/8 {
			return b>>(8-v.BitLength%8) == 0
		}
		if b != 0 {
			return false
		}
	}
	return true
}

// X.680 (02/2021) §48.3, Table 8 and X.690 (02/2021) §8.23.5,
// Table 3. GraphicString starts with ISO-IR 6 in G0 and no control set.
// Keep the encoded octets, including explicit designations, intact.
func validateDescriptor(descriptor *string) error {
	if descriptor == nil {
		return nil
	}
	s := *descriptor
	// ISO/IEC 2022:1994 §§7.3, 8.3.2. The 96 positions of ISO-IR 100
	// become available in GR only after designation and invocation.
	var latin1, invoked bool
	for i := 0; i < len(s); {
		switch {
		case s[i] >= 0x20 && s[i] <= 0x7e, invoked && s[i] >= 0xa0:
			i++
		case strings.HasPrefix(s[i:], "\x1b(B"): // explicit ISO-IR 6
			i += 3
		case strings.HasPrefix(s[i:], "\x1b-A"): // ISO-IR 100 in G1
			latin1 = true
			i += 3
		case latin1 && strings.HasPrefix(s[i:], "\x1b~"): // LS1R
			invoked = true
			i += 2
		default:
			return fmt.Errorf("%w: invalid or unsupported ObjectDescriptor octet at offset %d", ber.ErrInvalidValue, i)
		}
	}
	return nil
}
