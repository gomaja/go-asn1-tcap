package tcap

import (
	"errors"
	"fmt"
	"strings"
)

// Errors reported by Marshal and Parse. ASN.1 size and value constraints are
// reported as *ber.ValidationError instead. BER structure errors retain the
// codec's causes, including parameter and EXTERNAL single-ASN1-type errors.
// The codec checks the ASN.1 of Q.773 Annex A and X.880, the encoding rules
// of X.680 and X.690 (in the TC-user's values, only those the package doc
// describes), and Q.773 clauses 4.1.1 (in TCAP's own syntax), 4.2.2.2 and
// 4.2.3; it reports a validly encoded element that the ASN.1
// does not admit, and a missing mandatory component, with
// ber.ErrUnexpectedElement. The sentinels below report the rules this
// package applies itself: the Q.774 procedure rules and the limits of its Go
// model.
var (
	// ErrEmptyData reports that Parse received no octets.
	ErrEmptyData = errors.New("tcap: empty data")

	// ErrInvalidParseOption reports a nil ParseOption, WithTolerance(nil) or
	// decode limits that go-asn1 does not accept.
	ErrInvalidParseOption = errors.New("tcap: invalid parse option")

	// ErrNilMessage reports a Marshal call on a nil message.
	ErrNilMessage = errors.New("tcap: nil message")

	// ErrInvalidOID reports an object identifier that is not valid or not in
	// canonical dotted-decimal form.
	ErrInvalidOID = errors.New("tcap: invalid object identifier")

	// ErrUnrepresentableValue reports a valid value that does not fit its Go
	// type, such as a local code outside the int64 range.
	ErrUnrepresentableValue = errors.New("tcap: value cannot be represented")

	// ErrUnrecognizedMessageType reports a message tag that is not a TCAP
	// message type (ITU-T Q.773 (06/97) Table 8).
	ErrUnrecognizedMessageType = errors.New("tcap: unrecognized message type")

	// ErrUnrecognizedComponent reports a component tag that is not a TCAP
	// component type (Q.773 Table 19).
	ErrUnrecognizedComponent = errors.New("tcap: unrecognized component type")

	// ErrComponentNoAlternative and ErrComponentMultipleAlternatives report a
	// Component with no field or more than one field set.
	ErrComponentNoAlternative        = errors.New("tcap: component has no alternative")
	ErrComponentMultipleAlternatives = errors.New("tcap: component has multiple alternatives")

	// ErrCodeNoAlternative reports a missing operation or error code.
	ErrCodeNoAlternative = errors.New("tcap: code has no alternative")

	// ErrProblemNoAlternative and ErrProblemMultipleAlternatives report a
	// Problem with no field or more than one field set.
	ErrProblemNoAlternative        = errors.New("tcap: problem has no alternative")
	ErrProblemMultipleAlternatives = errors.New("tcap: problem has multiple alternatives")

	// ErrResultSourceDiagnosticNoAlternative and
	// ErrResultSourceDiagnosticMultipleAlternatives report a
	// ResultSourceDiagnostic with no field or more than one field set.
	ErrResultSourceDiagnosticNoAlternative        = errors.New("tcap: result-source-diagnostic has no alternative")
	ErrResultSourceDiagnosticMultipleAlternatives = errors.New("tcap: result-source-diagnostic has multiple alternatives")

	// ErrDialogueNoAlternative and ErrDialogueMultipleAlternatives report a
	// Dialogue with no field or more than one field set.
	ErrDialogueNoAlternative        = errors.New("tcap: dialogue has no alternative")
	ErrDialogueMultipleAlternatives = errors.New("tcap: dialogue has multiple alternatives")

	// ErrUnexpectedDialoguePDU reports a dialogue PDU that the message type
	// cannot carry (ITU-T Q.774 (06/97) Table 3), or a dialogue portion with
	// the dialogue-as or uniDialogue-as direct-reference and no decoded PDU.
	// Marshal returns it for an otherwise valid Opaque with either name. Parse returns it
	// under WithTolerance for an EXTERNAL that also carries an
	// indirect-reference, whose PDU the codec leaves undecoded (Q.773 clause
	// 4.2.3).
	ErrUnexpectedDialoguePDU = errors.New("tcap: unexpected dialogue PDU")

	// ErrUnexpectedDialogueResult reports an AARE whose result does not suit
	// the message: a Continue or an End carries one with result accepted, an
	// Abort one with result reject-permanent, and no message one with another
	// result (ITU-T Q.774 (06/97) Table 3, Note 3; clauses 3.2.1.2 and 3.2.3).
	ErrUnexpectedDialogueResult = errors.New("tcap: unexpected dialogue result")

	// ErrUnexpectedDialogueDescriptor reports a descriptor set outside
	// the Opaque EXTERNAL, which has its own descriptor field.
	ErrUnexpectedDialogueDescriptor = errors.New("tcap: set the descriptor on Dialogue.Opaque")

	// ErrUnexpectedDialogueDiagnostic reports an invalid diagnostic on an
	// outgoing AARE (ITU-T Q.773 Tables 58–59 and Q.774 §§3.2.1.2, 3.2.3).
	ErrUnexpectedDialogueDiagnostic = errors.New("tcap: unexpected dialogue diagnostic")

	// ErrInvalidAbortSource reports an outgoing ABRT with an undefined
	// abort source (ITU-T Q.773 (06/97) Table 60).
	ErrInvalidAbortSource = errors.New("tcap: invalid abort source")

	// ErrUnexpectedUserInformation reports user information sent in a
	// provider ABRT or a version refusal (Q.774 clauses 3.2.2.1 and 3.2.3).
	ErrUnexpectedUserInformation = errors.New("tcap: unexpected user information")

	// ErrUnsupportedProtocolVersion reports a protocol-version that does not
	// offer version1 in an AARQ or an AUDT to be marshalled, or that is not
	// exactly version1 in an AARE (Q.774 clause 3.2.3).
	ErrUnsupportedProtocolVersion = errors.New("tcap: unsupported protocol version")

	// ErrAbortMultipleReasons reports an Abort with both PAbortCause and
	// Dialogue set.
	ErrAbortMultipleReasons = errors.New("tcap: abort has multiple reasons")

	// ErrMissingInvokeID reports a tolerated NULL component ID that the
	// required int64 field cannot represent. Strict decoding reports the
	// codec's *ber.ValidationError (Q.773 clause 4.2.2.2).
	ErrMissingInvokeID = errors.New("tcap: missing invoke ID")

	// ErrMissingResultParameter reports a Result whose Parameter is nil. Q.773
	// clause 3.1 makes the parameter mandatory in the result sequence. An empty
	// Parameter is not the encoding of a value, so the codec reports it, as
	// ber.ErrTruncated.
	ErrMissingResultParameter = errors.New("tcap: missing result parameter")

	// ErrInvalidLinkedID reports a tolerated NULL linked ID that the model
	// cannot represent (Q.773 Table 20). Strict decoding reports the codec
	// validation error.
	ErrInvalidLinkedID = errors.New("tcap: invalid linked ID")

	// ErrExternalEncoding reports an External whose Encoding is not one of
	// the three EXTERNAL encodings, or whose other encoding fields are not
	// empty.
	ErrExternalEncoding = errors.New("tcap: invalid EXTERNAL encoding")
)

// Portion names the portion of a TCAP message in which Parse failed.
type Portion string

// Message portions (ITU-T Q.773 (06/97) clause 4).
const (
	PortionTransaction Portion = "transaction"
	PortionDialogue    Portion = "dialogue"
	PortionComponent   Portion = "component"
)

// ComponentType names a component type of ITU-T Q.773 (06/97) Table 19. It
// identifies the failing component in a *ParseError.
type ComponentType string

// Component types, Q.773 Table 19.
const (
	ComponentTypeInvoke              ComponentType = "Invoke"
	ComponentTypeReturnResultLast    ComponentType = "ReturnResultLast"
	ComponentTypeReturnResultNotLast ComponentType = "ReturnResultNotLast"
	ComponentTypeReturnError         ComponentType = "ReturnError"
	ComponentTypeReject              ComponentType = "Reject"
)

// ParseError reports why Parse failed, with what a TCAP stack needs to apply
// the abnormal procedures of ITU-T Q.774 (06/97): a P-Abort for a failure in
// the transaction portion (clause 3.3.4, Table 7), an ABRT from the dialogue
// service provider for one in the dialogue portion (clause 3.2.2.1), and a
// Reject for one in the component portion (clause 3.2.2.2, Table 5), except
// a malformed Reject, which is discarded and reported only to the local user.
// PAbortCause gives the P-Abort cause for the transaction portion, which
// Parse keeps in unexported fields: compare ParseErrors by their exported
// fields.
//
// None of its fields alias the parsed data.
type ParseError struct {
	// MessageType is the type of the message, or "" when the message type is
	// not recognized or its tag cannot be decoded.
	MessageType MessageType

	// OTID and DTID are the transaction IDs derivable for the abnormal
	// procedures of ITU-T Q.774 (06/97) clauses 3.2.2 and 3.3.4 and Table 7,
	// which leaves derivability to the implementation. When the codec fails,
	// they are the IDs it accepted (wire.DecodeError.Prefix), except an OTID or
	// DTID whose tag occurs more than once among the elements of the message:
	// an Abort sent to the wrong one could end an unrelated transaction at the
	// peer. Repeats are looked for within the decode limits, and not when the
	// codec itself stopped at a limit; a malformed last element counts by its
	// tag. IDs are nil when not derivable; an empty ID accepted with
	// WithTolerance is non-nil.
	OTID TransactionID
	DTID TransactionID

	// Portion is the portion of the message that failed. A Q.773 clause 4.1.1
	// fault in the header of the dialogue portion is in PortionDialogue, since
	// that portion is decoded on its own. One in the header of the component
	// portion is in PortionTransaction, since no component is at fault. A
	// length that runs past the message is in PortionTransaction for both.
	Portion Portion

	// ComponentIndex is the position of the failing component within the
	// component portion, or -1.
	ComponentIndex int

	// ComponentType is the type of the failing component, or "" when its tag
	// is not a component type or ComponentIndex is -1. A malformed Reject
	// is discarded and reported locally; it is never answered with a Reject
	// (ITU-T Q.774 (06/97) clause 3.2.2.2 and Table 5).
	ComponentType ComponentType

	// InvokeID is the invoke ID of the failing component, when it can be
	// derived: its first element is an INTEGER from -128 to 127, or, with
	// WithTolerance, any INTEGER that fits in an int64. It is nil otherwise.
	InvokeID *int64

	// Dialogue and Components are set when ComponentIndex is nonnegative:
	// the decoded dialogue portion, and the valid components that precede
	// the failing one. Components that follow it are discarded (Q.774 clause
	// 3.2.2.2).
	Dialogue   *Dialogue
	Components []Component

	// Err is the cause. When Portion is the dialogue or component portion,
	// it is the failure of that dialogue portion or of the component that
	// ComponentIndex designates, not of anything that follows. When it is
	// the transaction portion, it is what ended the decoding of the message,
	// which can lie in any portion: the codec's *wire.DecodeError, after
	// ErrUnrecognizedMessageType and a decode limit met only while
	// inspecting the message, if any.
	Err error

	pAbortCause    int64
	pAbortCauseSet bool
}

// PAbortCause returns the P-Abort cause of ITU-T Q.773 (06/97) Table 12 that
// a failure in the transaction portion calls for. It returns false for a
// failure in another portion, a nil e, and a ParseError that Parse did not
// return. Each call returns a new value.
//
// The message type is checked first, as in Q.774 (06/97) Figure A.3: a tag
// that is not a TCAP message type gives unrecognizedMessageType. A decode
// limit that stops the decoding gives resourceLimitation, since the receiver
// lacked the resources to decode a message that may be valid; a limit met
// only while Parse inspects the failed message does not change the cause.
// A message that breaks the encoding rules of Q.773 clause 4.1.1, such as a
// truncated message, octets after it or an INTEGER without contents octets,
// gives badlyFormattedTransactionPortion. Parse also checks the encoding of
// the whole message within the decode limits, with ber.ValidateBERElement
// and the TCAP profile, so an encoding error after the first fault counts
// too where that check finds it. An IMPLICIT tag out of its place gives no
// type, so the rules of that type are not checked there: for example, the
// contents of a P-Abort cause after an unexpected element, the form of a
// repeated transaction ID, or a protocol-version in a dialogue portion that
// follows a wrong transaction ID. Lengths, and elements with a universal
// tag, are still checked. Any other failure, such as a missing, unexpected or
// misplaced element or a value outside its ASN.1 constraint, gives
// incorrectTransactionPortion.
// unrecognizedTransactionID is never returned: whether a DTID is assigned is
// transaction state.
//
// Whether to send the Abort is for Q.774 clause 3.3.4 and Table 7: only when
// the originating transaction ID is derivable, and never for a
// Unidirectional, End or Abort.
func (e *ParseError) PAbortCause() (PAbortCause, bool) {
	if e == nil || e.Portion != PortionTransaction || !e.pAbortCauseSet {
		return PAbortCause{}, false
	}
	return NewPAbortCause(e.pAbortCause), true
}

// Error describes the failure.
func (e *ParseError) Error() string {
	if e == nil {
		return "<nil>"
	}
	name := string(e.MessageType)
	if name == "" {
		name = "message"
	}
	component := ""
	if e.ComponentIndex >= 0 {
		component = fmt.Sprintf(" component %d", e.ComponentIndex)
	}
	return fmt.Sprintf("tcap: parse %s: %s portion%s: %s", name, e.Portion, component, causeText(e.Err))
}

// Unwrap returns the cause.
func (e *ParseError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// FieldError reports the field of a message that Marshal rejected, or of a
// dialogue that Parse refused under the Q.774 rules this package applies, by
// its path from the message, such as "Components[1].Invoke.Parameter".
type FieldError struct {
	Path string
	Err  error
}

// Error describes the failure.
func (e *FieldError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("tcap: %s: %s", e.Path, causeText(e.Err))
}

// causeText returns the message of a wrapped error without the package
// prefix that the enclosing message already carries.
func causeText(err error) string {
	if err == nil {
		return "<nil>"
	}
	return strings.TrimPrefix(err.Error(), "tcap: ")
}

// Unwrap returns the cause.
func (e *FieldError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

type joinedError struct{ causes []error }

func (e *joinedError) Error() string {
	messages := make([]string, len(e.causes))
	for i, err := range e.causes {
		messages[i] = err.Error()
	}
	return strings.Join(messages, "; ")
}

func (e *joinedError) Unwrap() []error { return e.causes }

func joinErrors(errs ...error) error {
	var causes []error
	for _, err := range errs {
		if err != nil {
			causes = append(causes, err)
		}
	}
	if len(causes) == 0 {
		return nil
	}
	if len(causes) == 1 {
		return causes[0]
	}
	return &joinedError{causes: causes}
}
