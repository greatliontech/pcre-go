package pcre

import (
	"bytes"
	"context"
	"fmt"
	"iter"
	"slices"

	"github.com/greatliontech/pcre-go/internal/strategy"
	"github.com/greatliontech/pcre-go/internal/ucp"
)

// Span represents a [Start, End) byte span within the subject or an unset
// capture group ({Start: -1, End: -1}).
type Span struct {
	// Start is the inclusive start byte offset in the subject, or -1 when unset.
	Start int
	// End is the exclusive end byte offset in the subject, or -1 when unset.
	End int
}

// UnsetSpan returns the canonical unset Span ({Start: -1, End: -1}).
func UnsetSpan() Span {
	return Span{Start: -1, End: -1}
}

// NewSpan returns a Span covering [start, end). A participating span requires
// start >= 0 and end >= 0.
func NewSpan(start, end int) Span {
	return Span{Start: start, End: end}
}

// IsSet reports whether s participated in the match (Start >= 0 && End >= 0).
// An empty participating group has IsSet() == true and Start == End >= 0,
// whereas UnsetSpan() ({Start: -1, End: -1}) has IsSet() == false.
func (s Span) IsSet() bool {
	return s.Start >= 0 && s.End >= 0
}

// Len returns the byte length End - Start when s is set and non-retrograde
// (End >= Start), or 0 otherwise.
func (s Span) Len() int {
	if !s.IsSet() || s.End < s.Start {
		return 0
	}
	return s.End - s.Start
}

// SliceString extracts subject[s.Start:s.End] and returns true when s is set,
// non-retrograde, and within [0, len(subject)].
func (s Span) SliceString(subject string) (string, bool) {
	return sliceSpanString(subject, s, s.IsSet())
}

// SliceBytes returns a capacity-restricted view subject[s.Start:s.End:s.End]
// and true when s is set, non-retrograde, and within [0, len(subject)].
func (s Span) SliceBytes(subject []byte) ([]byte, bool) {
	return sliceSpanBytes(subject, s, s.IsSet())
}

const inlineMatchSpans = 8

type matchExtras struct {
	mark               []byte
	copiedSubjectBytes []byte
	hasMark            bool
	hasCopiedSubject   bool
}

// Match is an independently owned value representing a completed match.
// It never retains a reference to the caller's subject buffer (storing an
// independent byte copy only when [MatchConfig.CopyMatchedSubject] was requested)
// or engine scratch storage, and copying a Match by value is safe.
type Match struct {
	pattern   *Pattern
	groups    []Span
	extras    *matchExtras
	startChar int
	numGroups int
	// When numGroups <= inlineMatchSpans, groups is nil and inlineGroups holds
	// all capture spans directly so copying Match by value never aliases
	// self-referential slice storage.
	inlineGroups [inlineMatchSpans]Span
}

func (m *Match) groupAtPtr(index int) Span {
	if m.groups != nil {
		return m.groups[index]
	}
	return m.inlineGroups[index]
}

func (m *Match) spanPtr() Span {
	if m.numGroups == 0 {
		return UnsetSpan()
	}
	sp := m.groupAtPtr(0)
	if !sp.IsSet() {
		return UnsetSpan()
	}
	return sp
}

func (m *Match) groupPtr(index int) (Span, bool) {
	if index < 0 || index >= m.numGroups {
		return UnsetSpan(), false
	}
	sp := m.groupAtPtr(index)
	if !sp.IsSet() {
		return UnsetSpan(), false
	}
	return sp, true
}

func (m *Match) clearHeader() {
	m.pattern = nil
	m.groups = nil
	m.extras = nil
	m.startChar = 0
	m.numGroups = 0
}

func (m *Match) heapBytesPtr() uint64 {
	total := mulUint64Sat(uint64(cap(m.groups)), bytesPerSpan)
	if m.extras != nil {
		total = addUint64Sat(
			total,
			addUint64Sat(
				bytesPerMatchExtras,
				addUint64Sat(uint64(cap(m.extras.mark)), uint64(cap(m.extras.copiedSubjectBytes))),
			),
		)
	}
	return total
}

func (m Match) heapBytes() uint64 {
	return m.heapBytesPtr()
}

// Pattern returns the compiled *Pattern that produced m, or nil on a zero-value Match.
func (m Match) Pattern() *Pattern {
	return m.pattern
}

// StartChar returns the byte offset where the winning match attempt started
// (before any \K reset).
func (m Match) StartChar() int {
	return m.startChar
}

// Span returns the overall match byte span (group 0).
func (m Match) Span() Span {
	return m.spanPtr()
}

// GroupCount returns the total number of group slots (1 + CaptureCount).
func (m Match) GroupCount() int {
	return m.numGroups
}

// Group returns the byte span and participation status of capturing group index
// (0 for the overall match, 1..N for numbered capturing groups).
func (m Match) Group(index int) (Span, bool) {
	return m.groupPtr(index)
}

// Groups returns a copy of all group spans (0..GroupCount()-1), or nil on a
// zero-value Match.
func (m Match) Groups() []Span {
	if m.numGroups == 0 {
		return nil
	}
	if m.groups != nil {
		return slices.Clone(m.groups[:m.numGroups])
	}
	return slices.Clone(m.inlineGroups[:m.numGroups])
}

// Text extracts the substring of subject for the overall match (group 0). It
// returns ("", false) on a zero-value Match, an out-of-bounds span, or a
// retrograde span (Start > End).
func (m Match) Text(subject string) (string, bool) {
	return m.GroupString(subject, 0)
}

// Bytes returns a capacity-restricted view subject[Start:End:End] for the
// overall match (group 0). It returns (nil, false) on a zero-value Match, an
// out-of-bounds span, or a retrograde span (Start > End).
func (m Match) Bytes(subject []byte) ([]byte, bool) {
	return m.GroupBytes(subject, 0)
}

// GroupByName returns the span and true for the first set capturing group
// associated with name in definition order, or ({-1, -1}, false) if name is
// unknown or all groups with that name are unset.
func (m Match) GroupByName(name string) (Span, bool) {
	if m.pattern == nil || m.pattern.nameToGroups == nil {
		return UnsetSpan(), false
	}
	nums, ok := m.pattern.nameToGroups[name]
	if !ok {
		return UnsetSpan(), false
	}
	for _, n := range nums {
		if int(n) < m.numGroups {
			if sp := m.groupAtPtr(int(n)); sp.IsSet() {
				return sp, true
			}
		}
	}
	return UnsetSpan(), false
}

// GroupsByName returns a slice of spans for all capturing group numbers
// associated with name in definition order, or nil if name is not declared.
func (m Match) GroupsByName(name string) []Span {
	if m.pattern == nil || m.pattern.nameToGroups == nil {
		return nil
	}
	nums, ok := m.pattern.nameToGroups[name]
	if !ok {
		return nil
	}
	out := make([]Span, len(nums))
	for i, n := range nums {
		if int(n) < m.numGroups {
			if sp := m.groupAtPtr(int(n)); sp.IsSet() {
				out[i] = sp
				continue
			}
		}
		out[i] = UnsetSpan()
	}
	return out
}

// GroupString extracts the substring of subject for group index. It returns
// ("", false) if the group is unset, out of range, or has a retrograde span
// (Start > End).
func (m Match) GroupString(subject string, index int) (string, bool) {
	sp, ok := m.Group(index)
	return sliceSpanString(subject, sp, ok)
}

// GroupBytes returns a capacity-restricted slice view subject[Start:End:End]
// for group index so appending to the returned slice cannot overwrite adjacent
// subject bytes. It returns (nil, false) if the group is unset, out of range,
// or has a retrograde span (Start > End).
func (m Match) GroupBytes(subject []byte, index int) ([]byte, bool) {
	sp, ok := m.Group(index)
	return sliceSpanBytes(subject, sp, ok)
}

// GroupByNameString extracts the substring of subject for the first set
// capturing group associated with name in definition order, or ("", false) if
// name is unknown, unset, or out of bounds for subject.
func (m Match) GroupByNameString(subject string, name string) (string, bool) {
	sp, ok := m.GroupByName(name)
	return sliceSpanString(subject, sp, ok)
}

// GroupByNameBytes returns a capacity-restricted slice view
// subject[Start:End:End] for the first set capturing group associated with
// name in definition order, or (nil, false) if name is unknown, unset, or out
// of bounds for subject.
func (m Match) GroupByNameBytes(subject []byte, name string) ([]byte, bool) {
	sp, ok := m.GroupByName(name)
	return sliceSpanBytes(subject, sp, ok)
}

func sliceSpanString(subject string, sp Span, ok bool) (string, bool) {
	if !ok || sp.Start < 0 || sp.End < sp.Start || sp.End > len(subject) {
		return "", false
	}
	return subject[sp.Start:sp.End], true
}

func sliceSpanBytes(subject []byte, sp Span, ok bool) ([]byte, bool) {
	if !ok || sp.Start < 0 || sp.End < sp.Start || sp.End > len(subject) {
		return nil, false
	}
	return subject[sp.Start:sp.End:sp.End], true
}

// Mark returns the last (*MARK) name encountered on the winning match path.
func (m Match) Mark() (string, bool) {
	if m.extras == nil || !m.extras.hasMark {
		return "", false
	}
	return string(m.extras.mark), true
}

// MarkBytes returns a copy of the last (*MARK) name bytes encountered on the
// winning match path.
func (m Match) MarkBytes() ([]byte, bool) {
	if m.extras == nil {
		return nil, false
	}
	return cloneCopiedSubject(m.extras.mark, m.extras.hasMark)
}

func (m *Match) rawMarkBytesPtr() ([]byte, bool) {
	if m.extras == nil || !m.extras.hasMark {
		return nil, false
	}
	return m.extras.mark, true
}

func cloneCopiedSubject(b []byte, has bool) ([]byte, bool) {
	if !has {
		return nil, false
	}
	if len(b) == 0 {
		return []byte{}, true
	}
	cp := bytes.Clone(b)
	return cp[:len(cp):len(cp)], true
}

// CopiedSubject returns a copy of the matched subject bytes when
// CopyMatchedSubject was specified and the match succeeded.
func (m Match) CopiedSubject() ([]byte, bool) {
	if m.extras == nil {
		return nil, false
	}
	return cloneCopiedSubject(m.extras.copiedSubjectBytes, m.extras.hasCopiedSubject)
}

// CopiedSubjectString returns the matched subject as a string when
// CopyMatchedSubject was specified and the match succeeded.
func (m Match) CopiedSubjectString() (string, bool) {
	if m.extras == nil || !m.extras.hasCopiedSubject {
		return "", false
	}
	return string(m.extras.copiedSubjectBytes), true
}

// DefaultCalloutAbortCode is the default non-zero abort code (-37, matching
// PCRE2_ERROR_CALLOUT) used when CalloutAbort(0) or CalloutAbortError is called.
const DefaultCalloutAbortCode = -37

const (
	minCalloutAbortCode = -1 << 31
	maxCalloutAbortCode = (1 << 31) - 1
)

type calloutCause struct {
	err error
}

type calloutActionKind uint8

const (
	calloutActionPass  calloutActionKind = 0
	calloutActionFail  calloutActionKind = 1
	calloutActionAbort calloutActionKind = 2
)

// CalloutAction specifies how the matching engine should proceed after a
// CalloutHandler invocation. Its zero value is [CalloutPass].
type CalloutAction struct {
	cause *calloutCause
	code  int32
	kind  calloutActionKind
}

// CalloutPass returns the CalloutAction instructing the engine to continue
// matching past the callout.
func CalloutPass() CalloutAction {
	return CalloutAction{}
}

// CalloutFail returns the CalloutAction instructing the engine to treat the
// callout as a local failure and backtrack.
func CalloutFail() CalloutAction {
	return CalloutAction{kind: calloutActionFail}
}

// CalloutAbort instructs the engine to abort the entire match immediately and
// return a *CalloutError with a non-zero AbortCode. A code of 0 is normalized
// to DefaultCalloutAbortCode (-37), and values outside 32-bit signed range are
// clamped to [-2147483648, 2147483647].
func CalloutAbort(code int) CalloutAction {
	if code == 0 {
		code = DefaultCalloutAbortCode
	} else if code < minCalloutAbortCode {
		code = minCalloutAbortCode
	} else if code > maxCalloutAbortCode {
		code = maxCalloutAbortCode
	}
	return CalloutAction{
		code: int32(code),
		kind: calloutActionAbort,
	}
}

// CalloutAbortError instructs the engine to abort the entire match immediately
// and return a *CalloutError with AbortCode DefaultCalloutAbortCode (-37) and
// Cause set to err (unwrapped by errors.Is and errors.As).
func CalloutAbortError(err error) CalloutAction {
	var cause *calloutCause
	if err != nil {
		cause = &calloutCause{err: err}
	}
	return CalloutAction{
		cause: cause,
		code:  DefaultCalloutAbortCode,
		kind:  calloutActionAbort,
	}
}

// IsPass reports whether a is [CalloutPass].
func (a CalloutAction) IsPass() bool {
	return a.kind == calloutActionPass
}

// IsFail reports whether a is [CalloutFail].
func (a CalloutAction) IsFail() bool {
	return a.kind == calloutActionFail
}

// AbortCode returns the non-zero abort code and true when a is an abort action,
// or (0, false) for [CalloutPass] and [CalloutFail].
func (a CalloutAction) AbortCode() (int, bool) {
	if a.kind != calloutActionAbort {
		return 0, false
	}
	return int(a.code), true
}

// AbortError returns the underlying error supplied to [CalloutAbortError], or
// nil when none was supplied or a is not an abort action.
func (a CalloutAction) AbortError() error {
	if a.kind != calloutActionAbort || a.cause == nil {
		return nil
	}
	return a.cause.err
}

// String returns the human-readable representation of a ("pass", "fail", or "abort(...)").
func (a CalloutAction) String() string {
	switch a.kind {
	case calloutActionPass:
		return "pass"
	case calloutActionFail:
		return "fail"
	default:
		code, _ := a.AbortCode()
		if err := a.AbortError(); err != nil {
			return fmt.Sprintf("abort(%d: %v)", code, err)
		}
		return fmt.Sprintf("abort(%d)", code)
	}
}

// CalloutHandler is invoked synchronously at each active callout point during
// matching when configured on [MatchConfig], [PartialMatchConfig],
// [DFAMatchConfig], [DFAPartialMatchConfig], [SubstituteConfig], or
// [SubstituteFuncConfig].
type CalloutHandler func(CalloutView) CalloutAction

type calloutData struct {
	calloutNumber       uint32
	hasCalloutString    bool
	calloutStringBytes  []byte
	calloutStringOffset int
	captureTop          int
	captureLast         int
	captures            []Span
	startMatch          int
	currentPosition     int
	patternPosition     int
	nextItemLength      int
	markBytes           []byte
	hasMark             bool
	neverBacktrack      bool
	backtrackOccurred   bool
	startMatchChanged   bool
}

func (d *calloutData) calloutString() (string, bool) {
	if !d.hasCalloutString {
		return "", false
	}
	return string(d.calloutStringBytes), true
}

func (d *calloutData) cloneCalloutStringBytes() ([]byte, bool) {
	return cloneCopiedSubject(d.calloutStringBytes, d.hasCalloutString)
}

func (d *calloutData) capture(group int) (Span, bool) {
	if group <= 0 || group >= d.captureTop || group >= len(d.captures) {
		return UnsetSpan(), false
	}
	sp := d.captures[group]
	if !sp.IsSet() {
		return UnsetSpan(), false
	}
	return sp, true
}

func (d *calloutData) mark() (string, bool) {
	if !d.hasMark {
		return "", false
	}
	return string(d.markBytes), true
}

func (d *calloutData) cloneMarkBytes() ([]byte, bool) {
	return cloneCopiedSubject(d.markBytes, d.hasMark)
}

// CalloutSnapshot is a deep-copied, heap-owned snapshot of a CalloutView that
// remains valid after the CalloutHandler returns.
type CalloutSnapshot struct {
	data calloutData
}

// CalloutNumber returns the numeric callout ID (0..255, or 255 for auto-callouts,
// or 0 for string callouts).
func (s CalloutSnapshot) CalloutNumber() uint32 {
	return s.data.calloutNumber
}

// CalloutString returns the callout string payload and true for a string
// callout (?C'...'), or ("", false) for a numeric callout.
func (s CalloutSnapshot) CalloutString() (string, bool) {
	return s.data.calloutString()
}

// CalloutStringBytes returns a copy of the callout string payload bytes and
// true for a string callout (?C'...'), or (nil, false) for a numeric callout.
func (s CalloutSnapshot) CalloutStringBytes() ([]byte, bool) {
	return s.data.cloneCalloutStringBytes()
}

// CalloutStringOffset returns the byte offset within the pattern where the
// callout string payload begins, or 0 for numeric callouts.
func (s CalloutSnapshot) CalloutStringOffset() int {
	return s.data.calloutStringOffset
}

// CaptureTop returns 1 plus the highest capturing group index set so far on
// the active match path (minimum 1).
func (s CalloutSnapshot) CaptureTop() int {
	return s.data.captureTop
}

// CaptureLast returns the index of the most recently closed capturing group on
// the active match path, or 0 if none has closed.
func (s CalloutSnapshot) CaptureLast() int {
	return s.data.captureLast
}

// Capture returns the byte span and participation status of capturing group
// index (1..CaptureTop()-1) on the active match path. Group 0 is always unset
// during a callout.
func (s CalloutSnapshot) Capture(group int) (Span, bool) {
	return s.data.capture(group)
}

// Captures returns a copy of the active capture spans (length CaptureTop(),
// with index 0 unset).
func (s CalloutSnapshot) Captures() []Span {
	if s.data.captures == nil {
		return nil
	}
	return slices.Clone(s.data.captures)
}

// StartMatch returns the byte offset in the subject where the current match
// attempt started.
func (s CalloutSnapshot) StartMatch() int {
	return s.data.startMatch
}

// CurrentPosition returns the current subject byte offset at the callout point.
func (s CalloutSnapshot) CurrentPosition() int {
	return s.data.currentPosition
}

// PatternPosition returns the byte offset in the pattern of the item following
// the callout.
func (s CalloutSnapshot) PatternPosition() int {
	return s.data.patternPosition
}

// NextItemLength returns the byte length in the pattern of the next item to be
// processed.
func (s CalloutSnapshot) NextItemLength() int {
	return s.data.nextItemLength
}

// Mark returns the most recently passed (*MARK), (*COMMIT), (*PRUNE), or
// (*THEN) name in the current match search and true if present.
func (s CalloutSnapshot) Mark() (string, bool) {
	return s.data.mark()
}

// MarkBytes returns a copy of the most recently passed (*MARK), (*COMMIT),
// (*PRUNE), or (*THEN) name bytes in the current match search and true if
// present.
func (s CalloutSnapshot) MarkBytes() ([]byte, bool) {
	return s.data.cloneMarkBytes()
}

// NeverBacktrack reports whether (*COMMIT) or an atomic group prevents
// backtracking past this point.
func (s CalloutSnapshot) NeverBacktrack() bool {
	return s.data.neverBacktrack
}

// BacktrackOccurred reports whether at least one backtrack step has occurred
// since the start of the match search or the previous callout (PCRE2_CALLOUT_BACKTRACK).
func (s CalloutSnapshot) BacktrackOccurred() bool {
	return s.data.backtrackOccurred
}

// StartMatchChanged reports whether this is the first callout after the start
// of matching or after a bump-along advance of the match start offset
// (PCRE2_CALLOUT_STARTMATCH).
func (s CalloutSnapshot) StartMatchChanged() bool {
	return s.data.startMatchChanged
}

func advanceCalloutGen(gen *uint64) uint64 {
	*gen++
	if *gen == 0 {
		*gen = 1
	}
	return *gen
}

type calloutFrameState struct {
	gen uint64
	calloutData
}

func (s *calloutFrameState) invoke(ctx context.Context, handler CalloutHandler, spec calloutSpec, startMatch, currentPos int) (CalloutAction, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return CalloutPass(), err
		}
	}
	callGen := advanceCalloutGen(&s.gen)
	s.calloutNumber = spec.number
	s.hasCalloutString = spec.hasString
	s.calloutStringBytes = spec.str
	s.calloutStringOffset = spec.stringOffset
	s.startMatch = startMatch
	s.currentPosition = currentPos
	s.patternPosition = spec.patternPos
	s.nextItemLength = spec.nextItemLen

	view := CalloutView{
		state: s,
		gen:   callGen,
	}
	action := func() CalloutAction {
		defer func() {
			s.captures = nil
			advanceCalloutGen(&s.gen)
		}()
		return handler(view)
	}()
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return CalloutPass(), err
		}
	}
	if abortCode, ok := action.AbortCode(); ok {
		return action, &CalloutError{
			CalloutNumber:   spec.number,
			AbortCode:       abortCode,
			Cause:           action.AbortError(),
			SubjectOffset:   currentPos,
			PatternPosition: spec.patternPos,
			Message:         "callout requested match abort",
		}
	}
	return action, nil
}

func (s *substituteCalloutFrameState) invoke(ctx context.Context, handler SubstituteCalloutHandler, subsCount int, match Match, outputSpan Span, output []byte) (SubstituteCalloutAction, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return SubstituteCalloutAccept, err
		}
	}
	callGen := advanceCalloutGen(&s.gen)
	s.subsCount = subsCount
	s.match = match
	s.outputSpan = outputSpan
	s.output = output
	action := func() SubstituteCalloutAction {
		defer func() {
			s.match.clearHeader()
			s.output = nil
			advanceCalloutGen(&s.gen)
		}()
		return handler(SubstituteCalloutView{
			state: s,
			gen:   callGen,
		})
	}()
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return SubstituteCalloutAccept, err
		}
	}
	return action, nil
}

// CalloutView provides zero-allocation, generation-checked read-only access to
// the active match frame during a CalloutHandler invocation. Retaining a
// CalloutView and calling any method on it after the CalloutHandler returns
// (or unwinds via panic) panics deterministically.
type CalloutView struct {
	state *calloutFrameState
	gen   uint64
}

func (v CalloutView) checkValid() {
	if v.state == nil || v.state.gen == 0 || v.state.gen != v.gen {
		panic("pcre: CalloutView accessed after CalloutHandler returned")
	}
}

// CalloutNumber returns the numeric callout ID (0..255, or 255 for auto-callouts,
// or 0 for string callouts).
func (v CalloutView) CalloutNumber() uint32 {
	v.checkValid()
	return v.state.calloutNumber
}

// CalloutString returns the callout string payload and true for a string
// callout (?C'...'), or ("", false) for a numeric callout.
func (v CalloutView) CalloutString() (string, bool) {
	v.checkValid()
	return v.state.calloutData.calloutString()
}

// CalloutStringBytes returns a copy of the callout string payload bytes and
// true for a string callout (?C'...'), or (nil, false) for a numeric callout.
func (v CalloutView) CalloutStringBytes() ([]byte, bool) {
	v.checkValid()
	return v.state.calloutData.cloneCalloutStringBytes()
}

// CalloutStringOffset returns the byte offset within the pattern where the
// callout string payload begins, or 0 for numeric callouts.
func (v CalloutView) CalloutStringOffset() int {
	v.checkValid()
	return v.state.calloutStringOffset
}

// CaptureTop returns 1 plus the highest capturing group index set so far on
// the active match path (minimum 1).
func (v CalloutView) CaptureTop() int {
	v.checkValid()
	return v.state.captureTop
}

// CaptureLast returns the index of the most recently closed capturing group on
// the active match path, or 0 if none has closed.
func (v CalloutView) CaptureLast() int {
	v.checkValid()
	return v.state.captureLast
}

// Capture returns the byte span and participation status of capturing group
// index (1..CaptureTop()-1) on the active match path. Group 0 is always unset
// during a callout.
func (v CalloutView) Capture(group int) (Span, bool) {
	v.checkValid()
	return v.state.calloutData.capture(group)
}

// Captures returns a copy of the active capture spans (length CaptureTop(),
// with index 0 unset).
func (v CalloutView) Captures() []Span {
	v.checkValid()
	return cloneCalloutCaptures(v.state.captureTop, v.state.captures)
}

func cloneCalloutCaptures(captureTop int, raw []Span) []Span {
	if captureTop <= 0 {
		return nil
	}
	caps := make([]Span, captureTop)
	caps[0] = UnsetSpan()
	for i := 1; i < captureTop; i++ {
		if i < len(raw) && raw[i].IsSet() {
			caps[i] = raw[i]
		} else {
			caps[i] = UnsetSpan()
		}
	}
	return caps
}

// StartMatch returns the byte offset in the subject where the current match
// attempt started.
func (v CalloutView) StartMatch() int {
	v.checkValid()
	return v.state.startMatch
}

// CurrentPosition returns the current subject byte offset at the callout point.
func (v CalloutView) CurrentPosition() int {
	v.checkValid()
	return v.state.currentPosition
}

// PatternPosition returns the byte offset in the pattern of the item following
// the callout.
func (v CalloutView) PatternPosition() int {
	v.checkValid()
	return v.state.patternPosition
}

// NextItemLength returns the byte length in the pattern of the next item
// following the callout.
func (v CalloutView) NextItemLength() int {
	v.checkValid()
	return v.state.nextItemLength
}

// Mark returns the most recently passed (*MARK), (*COMMIT), (*PRUNE), or
// (*THEN) name in the current match search, if any.
func (v CalloutView) Mark() (string, bool) {
	v.checkValid()
	return v.state.calloutData.mark()
}

// MarkBytes returns a copy of the most recently passed (*MARK), (*COMMIT),
// (*PRUNE), or (*THEN) name bytes in the current match search, if any.
func (v CalloutView) MarkBytes() ([]byte, bool) {
	v.checkValid()
	return v.state.calloutData.cloneMarkBytes()
}

// NeverBacktrack reports whether there are no remaining backtrack points in the
// current match scope.
func (v CalloutView) NeverBacktrack() bool {
	v.checkValid()
	return v.state.neverBacktrack
}

// BacktrackOccurred reports whether at least one backtrack has occurred since
// the start of the match search or the previous callout (PCRE2_CALLOUT_BACKTRACK).
func (v CalloutView) BacktrackOccurred() bool {
	v.checkValid()
	return v.state.backtrackOccurred
}

// StartMatchChanged reports whether this is the first callout after the start
// of matching or after a bump-along advance of the match start offset
// (PCRE2_CALLOUT_STARTMATCH).
func (v CalloutView) StartMatchChanged() bool {
	v.checkValid()
	return v.state.startMatchChanged
}

// Snapshot returns an independently owned deep copy of the callout state that
// may be retained after the CalloutHandler returns.
func (v CalloutView) Snapshot() CalloutSnapshot {
	v.checkValid()
	data := v.state.calloutData
	data.calloutStringBytes, _ = cloneCopiedSubject(data.calloutStringBytes, data.hasCalloutString)
	data.markBytes, _ = cloneCopiedSubject(data.markBytes, data.hasMark)
	data.captures = cloneCalloutCaptures(data.captureTop, v.state.captures)
	return CalloutSnapshot{data: data}
}

// subjectView provides zero-copy byte and rune access over either a string or
// a []byte subject.
type subjectView struct {
	s       string
	b       []byte
	end     int
	isBytes bool
}

func newStringSubject(s string) subjectView {
	return subjectView{s: s, end: len(s), isBytes: false}
}

func newBytesSubject(b []byte) subjectView {
	return subjectView{b: b, end: len(b), isBytes: true}
}

func (v subjectView) len() int {
	return v.end
}

func (v subjectView) fullLen() int {
	if v.isBytes {
		return len(v.b)
	}
	return len(v.s)
}

func (v subjectView) at(i int) byte {
	if v.isBytes {
		return v.b[i]
	}
	return v.s[i]
}

func (v subjectView) toUCPSubject(utf bool) ucp.Subject {
	if v.isBytes {
		return ucp.NewBytesSubject(v.b[:v.end], utf)
	}
	return ucp.NewStringSubject(v.s[:v.end], utf)
}

//go:noinline
func (v *subjectView) decodeMultiByteRuneInSpan(i, end int) (rune, int) {
	if v.isBytes {
		s := v.b[i:end]
		return ucp.DecodeMultiByteRune(s, s[0])
	}
	s := v.s[i:end]
	return ucp.DecodeMultiByteRune(s, s[0])
}

func (v *subjectView) decodeRuneInSpan(i, end int) (rune, int) {
	if uint(i) < uint(end) {
		if b0 := v.at(i); b0 < 0x80 {
			return rune(b0), 1
		}
	}
	return v.decodeMultiByteRuneInSpan(i, end)
}

func (v *subjectView) decodeRuneAt(i int) (rune, int) {
	return v.decodeRuneInSpan(i, v.end)
}

//go:noinline
func (v *subjectView) decodeLastMultiByteRuneInSpan(minPos, i int) (rune, int) {
	if v.isBytes {
		return ucp.DecodeLastMultiByteRune(v.b[minPos:i])
	}
	return ucp.DecodeLastMultiByteRune(v.s[minPos:i])
}

func (v *subjectView) decodeLastRuneInSpan(minPos, i int) (rune, int) {
	if uint(minPos) < uint(i) {
		if b0 := v.at(i - 1); b0 < 0x80 {
			return rune(b0), 1
		}
	}
	return v.decodeLastMultiByteRuneInSpan(minPos, i)
}

func (v *subjectView) decodeLastRuneBefore(i int) (rune, int) {
	return v.decodeLastRuneInSpan(0, i)
}

func (v subjectView) decodeByteAt(i int) (rune, int) {
	return rune(v.at(i)), 1
}

func (v subjectView) decodeByteBefore(i int) (rune, int) {
	return rune(v.at(i - 1)), 1
}

func utfValidationWorkMsg(phase OperationPhase) string {
	if phase == PhaseSubstitute {
		return "substitute work step limit exceeded"
	}
	return "match work step limit exceeded"
}

func (v subjectView) validateUTF8(startOffset int) (int, bool) {
	badOff, _, ok := v.validateUTF8Subject(startOffset, 0)
	return badOff, ok
}

func (v subjectView) validateUTF8Span(from, to int) (int, bool) {
	badOff, ok, _ := v.validateUTF8SpanBudget(from, to, nil)
	return badOff, ok
}

func (v subjectView) validateUTF8FullBudget(b *execBudget, invalidMsg string) error {
	badOff, ok, err := v.validateUTF8SpanBudget(0, v.len(), b)
	if err != nil {
		return err
	}
	if !ok {
		return &ConfigError{
			Kind:    ConfigErrorInvalidUTF8,
			Offset:  badOff,
			Message: invalidMsg,
		}
	}
	return nil
}

const (
	utf8ASCIIMask64 = uint64(0x8080808080808080)

	// Per-byte overlong 2-byte lead test across all 8 bytes simultaneously:
	// adding 0x7E to (b & 0x1E) produces [0x7E, 0x9C] with zero cross-byte
	// carry, setting bit 7 (0x80) iff (b & 0x1E) != 0 (excluding 0xC0/0xC1).
	utf8Low1E64 = uint64(0x1E1E1E1E1E1E1E1E)
	utf8Add7E64 = uint64(0x7E7E7E7E7E7E7E7E)

	// Two 3-byte UTF-8 runes in bytes 0..5 of a little-endian uint64:
	// [0xE0..0xEF][0x80..0xBF][0x80..0xBF] x 2.
	utf8ThreeByteMask64 = uint64(0x0000C0C0F0C0C0F0)
	utf8ThreeByteWant64 = uint64(0x00008080E08080E0)

	// Two 4-byte UTF-8 runes in a little-endian uint64:
	// [0xF0..0xF7][0x80..0xBF][0x80..0xBF][0x80..0xBF] x 2.
	utf8FourByteMask64 = uint64(0xC0C0C0F8C0C0C0F8)
	utf8FourByteWant64 = uint64(0x808080F0808080F0)
)

func readLE64At[S ~[]byte | ~string](s S, i int) uint64 {
	return uint64(s[i]) | uint64(s[i+1])<<8 | uint64(s[i+2])<<16 | uint64(s[i+3])<<24 |
		uint64(s[i+4])<<32 | uint64(s[i+5])<<40 | uint64(s[i+6])<<48 | uint64(s[i+7])<<56
}

// clampUTF8ChunkEnd adjusts a non-final chunk boundary limit
// (3 <= limit < len(s), and i+4 <= limit < to for callers advancing from i so
// forward progress limit > i is guaranteed) so it never splits a valid
// multi-byte UTF-8 sequence. If s[limit] is a continuation byte, stepping back
// up to 3 bytes to the first non-continuation byte places the straddling
// sequence at the start of the next chunk; if all 4 bytes s[limit-3..limit]
// are continuations, no valid UTF-8 sequence can straddle limit and keeping
// limit unchanged preserves exact error offsets.
func clampUTF8ChunkEnd[S ~[]byte | ~string](s S, limit int) int {
	if (s[limit] & 0xC0) != 0x80 {
		return limit
	}
	if (s[limit-1] & 0xC0) != 0x80 {
		return limit - 1
	}
	if (s[limit-2] & 0xC0) != 0x80 {
		return limit - 2
	}
	if (s[limit-3] & 0xC0) != 0x80 {
		return limit - 3
	}
	return limit
}

// scanUTF8ThreeByteFrom advances i past valid 3-byte UTF-8 sequences starting at
// sub[i] (0xE0 <= sub[i] < 0xF0), returning the next index (stopping at the
// first non-3-byte byte or invalid sequence) and whether an invalid 3-byte
// sequence was encountered at the returned index.
//
//go:noinline
func scanUTF8ThreeByteFrom[S ~[]byte | ~string](sub S, i int) (int, bool) {
	n := len(sub)
	for i <= n-8 {
		w := readLE64At(sub, i)
		if (w & utf8ThreeByteMask64) != utf8ThreeByteWant64 {
			break
		}
		// For b0 in [0xE0, 0xEF] and b1 in [0x80, 0xBF], (b0&0x0F)|(b1&0x20)<<8
		// is 0x0000 iff overlong (0xE0 0x80..0x9F) and 0x200D iff surrogate (0xED 0xA0..0xBF).
		m0 := w & 0x200F
		m1 := (w >> 24) & 0x200F
		if m0 == 0 || m0 == 0x200D || m1 == 0 || m1 == 0x200D {
			break
		}
		i += 6
	}
	for i < n {
		b0 := sub[i]
		if b0 < 0xE0 || b0 >= 0xF0 {
			return i, true
		}
		if i+2 >= n {
			return i, false
		}
		b1, b2 := sub[i+1], sub[i+2]
		if (b1&0xC0) != 0x80 || (b2&0xC0) != 0x80 {
			return i, false
		}
		p := uint32(b0&0x0F) | uint32(b1&0x20)<<8
		if p == 0 || p == 0x200D {
			return i, false
		}
		i += 3
	}
	return i, true
}

// scanUTF8FourByteFrom advances i past valid 4-byte UTF-8 sequences starting at
// sub[i] (0xF0 <= sub[i] <= 0xF4), returning the next index and whether valid.
//
//go:noinline
func scanUTF8FourByteFrom[S ~[]byte | ~string](sub S, i int) (int, bool) {
	n := len(sub)
	for i <= n-8 {
		w := readLE64At(sub, i)
		if (w & utf8FourByteMask64) != utf8FourByteWant64 {
			break
		}
		// For b0 in [0xF0, 0xF7] and b1 in [0x80, 0xBF], ((b0&7)<<2)|((b1&0x30)>>4)
		// lies in [1, 16] iff the sequence is in U+10000..U+10FFFF.
		v0 := ((w & 0x07) << 2) | ((w >> 12) & 0x03)
		v1 := (((w >> 32) & 0x07) << 2) | ((w >> 44) & 0x03)
		if v0-1 >= 16 || v1-1 >= 16 {
			break
		}
		i += 8
	}
	for i < n {
		b0 := sub[i]
		if b0 < 0xF0 || b0 > 0xF4 {
			return i, true
		}
		if i+3 >= n {
			return i, false
		}
		b1, b2, b3 := sub[i+1], sub[i+2], sub[i+3]
		if (b1&0xC0) != 0x80 || (b2&0xC0) != 0x80 || (b3&0xC0) != 0x80 {
			return i, false
		}
		v := uint32(b0&0x07)<<2 | uint32(b1&0x30)>>4
		if v-1 >= 16 {
			return i, false
		}
		i += 4
	}
	return i, true
}

// utf8CheckWordASCII2 validates an 8-byte little-endian word w under the
// invariant that prevLead is 0x80 iff the byte immediately preceding w was a
// valid 2-byte UTF-8 lead [0xC2..0xDF] (otherwise 0). It returns bad == 0 iff
// w consists solely of ASCII and valid 2-byte UTF-8 (with any trailing 2-byte
// lead in byte 7 returned as nextLead == 0x80):
//  1. continuation bytes occur iff preceded by a lead byte: cont == (lead<<8)|prevLead
//  2. no 3-/4-byte or invalid lead >= 0xE0: lead&(w<<2) == 0
//  3. no overlong 0xC0/0xC1 leads: (lead &^ (((w&0x1E...)+0x7E...)&0x80...)) == 0
//
// nextLead depends only on w (not prevLead), breaking the loop-carried
// dependency chain across unrolled words.
func utf8CheckWordASCII2(w, prevLead uint64) (bad, nextLead uint64) {
	hi := w & utf8ASCIIMask64
	lead := hi & (w << 1)
	cont := hi &^ lead
	bad = (cont ^ ((lead << 8) | prevLead)) |
		(lead & (w << 2)) |
		(lead &^ (((w & utf8Low1E64) + utf8Add7E64) & utf8ASCIIMask64))
	return bad, lead >> 56
}

// validateUTF8FastFrom validates s[from:to] according to RFC 3629 using a
// branch-free fixed-stride 16-byte (2x unrolled) + 8-byte SWAR loop for
// arbitrary mixes of ASCII and 2-byte UTF-8 (carrying only the trailing
// lead-byte bit across words), plus 3-byte and 4-byte SWAR helpers for
// BMP/astral runs. When invalid UTF-8 is present, it returns the exact byte
// offset of the first invalid sequence.
func validateUTF8FastFrom[S ~[]byte | ~string](s S, from, to int) (int, bool) {
	sub := s[from:to]
	n := len(sub)
	i := 0
	for i < n {
		// Fixed-stride 16-byte + 8-byte SWAR loop for pure ASCII and mixed ASCII + 2-byte UTF-8.
		// Invariant: if prevLead == 0, sub[0:i] is complete valid UTF-8;
		// if prevLead == 0x80, sub[0:i-1] is complete valid UTF-8 and sub[i-1] is
		// a valid 2-byte lead byte [0xC2..0xDF] requiring a continuation at sub[i].
		var prevLead uint64
		for i <= n-16 {
			w0 := readLE64At(sub, i)
			w1 := readLE64At(sub, i+8)
			bad0, p1 := utf8CheckWordASCII2(w0, prevLead)
			bad1, p2 := utf8CheckWordASCII2(w1, p1)
			if (bad0 | bad1) != 0 {
				break
			}
			prevLead = p2
			i += 16
		}
		for i <= n-8 {
			w := readLE64At(sub, i)
			bad, nextLead := utf8CheckWordASCII2(w, prevLead)
			if bad != 0 {
				break
			}
			prevLead = nextLead
			i += 8
		}
		if prevLead != 0 {
			i--
		}
		// Drain the tail (< 8 bytes) or step across 3-byte / 4-byte runs and any
		// invalid sequence at exact byte offset.
		for i < n {
			b0 := sub[i]
			if b0 < 0x80 {
				i++
				continue
			}
			if b0 < 0xE0 {
				if b0 < 0xC2 || i+1 >= n || (sub[i+1]&0xC0) != 0x80 {
					return from + i, false
				}
				i += 2
				continue
			}
			if b0 < 0xF0 {
				nextI, ok := scanUTF8ThreeByteFrom(sub, i)
				if !ok {
					return from + nextI, false
				}
				i = nextI
				if i <= n-8 && sub[i] < 0xE0 && sub[i+1] < 0xE0 {
					break
				}
				continue
			}
			if b0 <= 0xF4 {
				nextI, ok := scanUTF8FourByteFrom(sub, i)
				if !ok {
					return from + nextI, false
				}
				i = nextI
				if i <= n-8 && sub[i] < 0xE0 && sub[i+1] < 0xE0 {
					break
				}
				continue
			}
			return from + i, false
		}
	}
	return 0, true
}

func validateUTF8SpanFrom[S ~[]byte | ~string](s S, from, to int, b *execBudget, msg string) (int, bool, error) {
	const chunkBytes = 64
	i := from
	for i < to {
		limit := i + chunkBytes
		if limit >= to {
			limit = to
		} else {
			limit = clampUTF8ChunkEnd(s, limit)
		}
		if badOff, ok := validateUTF8FastFrom(s, i, limit); !ok {
			if err := b.scanTicksN(uint32(badOff-i+1), msg); err != nil {
				return 0, false, err
			}
			return badOff, false, nil
		}
		if err := b.scanTicksN(uint32(limit-i), msg); err != nil {
			return 0, false, err
		}
		i = limit
	}
	return 0, true, nil
}

func (v subjectView) validateUTF8SpanBudget(from, to int, b *execBudget) (int, bool, error) {
	if b == nil || b.unlimited {
		if v.isBytes {
			badOff, ok := validateUTF8FastFrom(v.b, from, to)
			return badOff, ok, nil
		}
		badOff, ok := validateUTF8FastFrom(v.s, from, to)
		return badOff, ok, nil
	}
	msg := utfValidationWorkMsg(b.phase)
	if v.isBytes {
		return validateUTF8SpanFrom(v.b, from, to, b, msg)
	}
	return validateUTF8SpanFrom(v.s, from, to, b, msg)
}

func (v subjectView) computeCheckSubjectOffset(startOffset, maxLookbehind int) int {
	off, _ := v.computeCheckSubjectOffsetBudget(startOffset, maxLookbehind, nil)
	return off
}

func (v subjectView) computeCheckSubjectOffsetBudget(startOffset, maxLookbehind int, b *execBudget) (int, error) {
	n := v.len()
	checkOff := startOffset
	if checkOff < 0 {
		checkOff = 0
	}
	if checkOff > n {
		checkOff = n
	}
	var msg string
	if b != nil {
		msg = utfValidationWorkMsg(b.phase)
	}
	for k := maxLookbehind; k > 0 && checkOff > 0; k-- {
		if b != nil {
			if err := b.scanTick(msg); err != nil {
				return 0, err
			}
		}
		checkOff--
		for checkOff > 0 && (v.at(checkOff)&0xC0) == 0x80 {
			if b != nil {
				if err := b.scanTick(msg); err != nil {
					return 0, err
				}
			}
			checkOff--
		}
	}
	return checkOff, nil
}

func (v subjectView) validateUTF8Subject(startOffset, maxLookbehind int) (int, int, bool) {
	badOff, checkOff, ok, _ := v.validateUTF8SubjectBudget(startOffset, maxLookbehind, nil)
	return badOff, checkOff, ok
}

func (v subjectView) validateUTF8SubjectBudget(startOffset, maxLookbehind int, b *execBudget) (int, int, bool, error) {
	n := v.len()
	if startOffset > 0 && startOffset < n {
		// Check if startOffset lands in the middle of a multi-byte UTF-8 sequence.
		ch := v.at(startOffset)
		if (ch & 0xC0) == 0x80 {
			return startOffset, 0, false, nil
		}
	}
	checkOff, err := v.computeCheckSubjectOffsetBudget(startOffset, maxLookbehind, b)
	if err != nil {
		return 0, 0, false, err
	}
	badOff, ok, err := v.validateUTF8SpanBudget(checkOff, n, b)
	if err != nil {
		return 0, 0, false, err
	}
	if !ok {
		return badOff, 0, false, nil
	}
	return 0, checkOff, true, nil
}

func validatePatternAndPolicy(pat *Pattern, policy ExecPolicy) error {
	if !pat.isInitialized() {
		return &ConfigError{
			Kind:    ConfigErrorInvalidOption,
			Message: "Pattern is nil or uninitialized",
		}
	}
	if !policy.IsInitialized() {
		return &ConfigError{
			Kind:    ConfigErrorInvalidPolicy,
			Message: "ExecPolicy is uninitialized; use DefaultExecPolicy, UnlimitedExecPolicy, or NewExecPolicy",
		}
	}
	return nil
}

func validateMatchCallPrefix(ctx context.Context, pat *Pattern, policy ExecPolicy) error {
	if !isSentinelContext(ctx) {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return validatePatternAndPolicy(pat, policy)
}

func validateStartOffset(startOffset, subjLen int) error {
	if startOffset < 0 || startOffset > subjLen {
		return &ConfigError{
			Kind:    ConfigErrorInvalidOffset,
			Offset:  startOffset,
			Message: fmt.Sprintf("StartOffset %d out of range [0, %d]", startOffset, subjLen),
		}
	}
	return nil
}

func validateOffsetLimit(pat *Pattern, offsetLimit OptInt) error {
	lim, ok := offsetLimit.Get()
	if !ok {
		return nil
	}
	if (pat.effOpts & optUseOffsetLimit) == 0 {
		return &ConfigError{
			Kind:    ConfigErrorInvalidOffset,
			Offset:  lim,
			Message: "OffsetLimit requires UseOffsetLimit at compilation",
		}
	}
	if lim < 0 {
		return &ConfigError{
			Kind:    ConfigErrorInvalidOffset,
			Offset:  lim,
			Message: fmt.Sprintf("OffsetLimit %d must be non-negative", lim),
		}
	}
	return nil
}

func initExecBudgetInto(dst *execBudget, cctx context.Context, forced strategy.Mode, pat *Pattern, policy ExecPolicy, phase OperationPhase) error {
	if !pat.hasPatLimits {
		if !policy.unlimitedWork {
			if policy.maxWork == 0 {
				return checkInitialZeroLimits(phase, effectiveExecLimits{workLimited: true})
			}
			dst.eff.workLimited = true
			dst.eff.maxWork = policy.maxWork
		}
		if !policy.unlimitedDepth {
			if policy.maxDepth == 0 {
				return checkInitialZeroLimits(phase, effectiveExecLimits{depthLimited: true})
			}
			dst.eff.depthLimited = true
			dst.eff.maxDepth = policy.maxDepth
		}
		if !policy.unlimitedMemory {
			if policy.maxMemoryBytes == 0 {
				return checkInitialZeroLimits(phase, effectiveExecLimits{memLimited: true})
			}
			dst.eff.memLimited = true
			dst.eff.maxMem = policy.maxMemoryBytes
		}
	} else {
		eff := computeEffectiveExecLimits(policy, pat.patLimits)
		if err := checkInitialZeroLimits(phase, eff); err != nil {
			return err
		}
		dst.eff = eff
	}
	dst.ctx = cctx
	dst.phase = phase
	dst.unlimited = cctx == nil && !dst.eff.workLimited
	dst.forced = forced
	return nil
}

func initExecBudget(dst *execBudget, ctx context.Context, pat *Pattern, policy ExecPolicy, phase OperationPhase) error {
	cctx, forced := splitMatchContext(ctx)
	return initExecBudgetInto(dst, cctx, forced, pat, policy, phase)
}

func validateSubjectUTF8Entry(pat *Pattern, subj subjectView, startOffset int, effMatchOpts matchOption, budget *execBudget) (int, error) {
	if (pat.effOpts&optUTF) != 0 && (pat.effOpts&optMatchInvalidUTF) == 0 && (effMatchOpts&matchNoUTFCheck) == 0 {
		badOff, checkOff, ok, err := subj.validateUTF8SubjectBudget(startOffset, int(pat.maxLookbehind), budget)
		if err != nil {
			return 0, err
		}
		if !ok {
			return 0, &ConfigError{
				Kind:    ConfigErrorInvalidUTF8,
				Offset:  badOff,
				Message: "invalid UTF-8 byte sequence in subject",
			}
		}
		return checkOff, nil
	}
	return 0, nil
}

func validateMatchEntryInto(
	budget *execBudget,
	ctx context.Context,
	pat *Pattern,
	policy *ExecPolicy,
	subj *subjectView,
	cfg *MatchConfig,
	phase OperationPhase,
	partial bool,
) (matchOption, int, error) {
	cctx, forced, err := unwrapMatchContext(ctx)
	if err != nil {
		return 0, 0, err
	}
	if err := validatePatternAndPolicy(pat, *policy); err != nil {
		return 0, 0, err
	}
	if cfg.StartOffset != 0 {
		if err := validateStartOffset(cfg.StartOffset, subj.len()); err != nil {
			return 0, 0, err
		}
	}
	effMatchOpts := cfg.toInternalMask() | pat.patMatchOpts
	if partial && (pat.effOpts&optEndAnchored) != 0 {
		return 0, 0, &ConfigError{
			Kind:    ConfigErrorInvalidOption,
			Message: "partial matching is incompatible with EndAnchored",
		}
	}
	if cfg.OffsetLimit.IsSet() {
		if err := validateOffsetLimit(pat, cfg.OffsetLimit); err != nil {
			return 0, 0, err
		}
	}
	if err := initExecBudgetInto(budget, cctx, forced, pat, *policy, phase); err != nil {
		return 0, 0, err
	}
	checkSubjOff, err := validateSubjectUTF8Entry(pat, *subj, cfg.StartOffset, effMatchOpts, budget)
	if err != nil {
		return 0, 0, err
	}
	return effMatchOpts, checkSubjOff, nil
}

// Matches reports whether p matches subject under policy and cfg without
// constructing a returned Match value.
func (p *Pattern) Matches(ctx context.Context, policy ExecPolicy, subject string, cfg MatchConfig) (bool, error) {
	return p.runSingleMatch(ctx, &policy, subject, nil, false, &cfg, nil)
}

// MatchesBytes reports whether p matches subject byte slice under policy and
// cfg without constructing a returned Match value.
func (p *Pattern) MatchesBytes(ctx context.Context, policy ExecPolicy, subject []byte, cfg MatchConfig) (bool, error) {
	return p.runSingleMatch(ctx, &policy, "", subject, true, &cfg, nil)
}

// Find returns the first Match of p in subject under policy and cfg.
func (p *Pattern) Find(ctx context.Context, policy ExecPolicy, subject string, cfg MatchConfig) (m Match, ok bool, err error) {
	ok, err = p.runSingleMatch(ctx, &policy, subject, nil, false, &cfg, &m)
	return
}

// FindBytes returns the first Match of p in subject byte slice under policy and cfg.
func (p *Pattern) FindBytes(ctx context.Context, policy ExecPolicy, subject []byte, cfg MatchConfig) (m Match, ok bool, err error) {
	ok, err = p.runSingleMatch(ctx, &policy, "", subject, true, &cfg, &m)
	return
}

func (p *Pattern) acquireVMExec(
	subj subjectView,
	budget *execBudget,
	effMatchOpts matchOption,
	startOffset int,
	checkSubjOff int,
	offsetLimit OptInt,
	callout CalloutHandler,
	errMsg string,
) (*vmExec, error) {
	numGroups := int(p.captureCount) + 1
	numLoops := int(p.loopCount)
	numSR := int(p.scriptRunCount)
	baseMem := p.baseMem

	var sc *vmScratch
	forced := strategy.Auto
	if budget == nil {
		sc = scratchPool.Get().(*vmScratch)
		sc.fixedSlackBytes = 0
		sc.frames = sc.frames[:0]
		sc.initUnlimitedSlices(numGroups, numLoops, numSR)
		sc.vm.budget = execBudget{
			phase:     PhaseMatch,
			baseMem:   baseMem,
			sc:        sc,
			unlimited: true,
		}
	} else {
		var liveBase uint64
		if budget.eff.memLimited {
			if err := budget.checkCanAllocate(baseMem, errMsg); err != nil {
				return nil, err
			}
			liveBase = addUint64Sat(budget.liveMemory(), baseMem)
		}
		sc = acquireScratch(numGroups, numLoops, numSR, budget.eff, liveBase)
		sc.vm.budget = *budget
		sc.vm.budget.baseMem = baseMem
		sc.vm.budget.sc = sc
		forced = sc.vm.budget.forced
	}

	vm := &sc.vm
	var cs *calloutFrameState
	if callout != nil {
		if sc.calloutState == nil {
			sc.calloutState = new(calloutFrameState)
		}
		cs = sc.calloutState
	}
	offsetLim, hasOffLim := offsetLimit.Get()
	vm.ctx = vm.budget.ctx
	vm.pat = p
	vm.subj = subj
	vm.matchOpts = effMatchOpts
	vm.startOff = startOffset
	vm.checkSubjOff = checkSubjOff
	vm.offsetLim = offsetLim
	vm.hasOffLim = hasOffLim
	vm.sc = sc
	vm.calloutHandler = callout
	vm.calloutState = cs
	vm.activeMark = -1
	vm.forced = forced
	vm.nextUndoEpoch()
	vm.dirtyCaptures = numGroups
	vm.dirtyGroupStarts = numGroups
	vm.dirtyLoops = numLoops
	vm.dirtySR = numSR
	vm.vmRunState = vmRunState{}
	return vm, nil
}

// detachBudget copies vm's accumulated work and output ledger into dst with
// VM-owned baseMem and scratch charges retired, then returns vm.sc via release
// so pooled VM state is never read or mutated after returning to scratchPool.
func (vm *vmExec) detachBudget(dst *execBudget, release func(*vmScratch)) {
	sc := vm.sc
	*dst = vm.budget
	dst.sc = nil
	dst.baseMem = 0
	if sc != nil {
		release(sc)
	}
}

func (p *Pattern) runPureLiteralFast(
	subj subjectView,
	budget *execBudget,
	effMatchOpts matchOption,
	startOffset int,
	offsetLimit OptInt,
	dst *Match,
) (bool, error) {
	if budget != nil && budget.eff.memLimited {
		var needBase uint64
		if budget.baseMem < p.baseMem {
			needBase = p.baseMem - budget.baseMem
		}
		if err := budget.checkCanAllocate(needBase, "execution memory limit exceeded by initial match frame"); err != nil {
			return false, err
		}
		budget.baseMem = p.baseMem
	}
	subjLen := subj.len()
	s := &p.study
	// extractPureLiteral guarantees len(pureLiteralBytes) > 0 whenever isPureLiteral is true.
	needle := s.pureLiteralBytes
	litLen := len(needle)
	maxStart := subjLen
	if offLim, ok := offsetLimit.Get(); ok && offLim < maxStart {
		maxStart = offLim
	}
	if subjLen-litLen < maxStart {
		maxStart = subjLen - litLen
	}
	if startOffset > maxStart {
		return false, nil
	}

	anchored := (p.effOpts&optAnchored) != 0 || (effMatchOpts&matchAnchored) != 0 || s.isAnchored
	endAnchored := (p.effOpts&optEndAnchored) != 0 || (effMatchOpts&matchEndAnchored) != 0
	caseless := s.pureLiteralCaseless

	matchPos := -1
	if anchored {
		if endAnchored && startOffset+litLen != subjLen {
			return false, nil
		}
		if matchPureLiteralAt(subj, startOffset, needle, caseless, p.tables) {
			matchPos = startOffset
		}
	} else if endAnchored {
		cand := subjLen - litLen
		if cand >= startOffset && cand <= maxStart && matchPureLiteralAt(subj, cand, needle, caseless, p.tables) {
			matchPos = cand
		}
	} else if !caseless {
		idx := subj.indexBetween(startOffset, maxStart+litLen, needle)
		if idx >= startOffset && idx <= maxStart {
			matchPos = idx
		}
	} else {
		matchPos = findCaselessLiteralFast(
			subj, startOffset, maxStart, needle,
			s.pureLiteralAnchorOff, s.pureLiteralAnchor0, s.pureLiteralAnchor1, p.tables,
		)
	}

	if matchPos < 0 {
		return false, nil
	}
	if dst == nil {
		return true, nil
	}
	var extras *matchExtras
	if (effMatchOpts & matchCopyMatchedSubject) != 0 {
		copiedBytes := uint64(subj.fullLen())
		extrasBytes := addUint64Sat(bytesPerMatchExtras, copiedBytes)
		if budget != nil && budget.eff.memLimited {
			if err := budget.checkCanAllocate(extrasBytes, "execution memory limit exceeded by match result"); err != nil {
				return false, err
			}
		}
		extras = &matchExtras{
			copiedSubjectBytes: copyMatchedSubjectBytes(subj),
			hasCopiedSubject:   true,
		}
	}
	dst.pattern = p
	dst.extras = extras
	dst.startChar = matchPos
	dst.numGroups = 1
	dst.groups = nil
	dst.inlineGroups[0] = Span{Start: matchPos, End: matchPos + litLen}
	return true, nil
}

func (p *Pattern) pureLiteralFitsWorkBudget(subjLen int, workUsed uint64, scanTicks uint32, maxWork uint64) bool {
	if workUsed > maxWork {
		return false
	}
	remWork := maxWork - workUsed
	if subjLen < 0 {
		subjLen = 0
	}
	n := uint64(subjLen)
	s := &p.study
	if !s.pureLiteralCaseless {
		return remWork >= 1+n/prefilterCancelWindow
	}
	m := uint64(len(s.pureLiteralBytes))
	if n > 65536 || m > 4096 {
		return false
	}
	return remWork >= 1+2*(n/prefilterCancelWindow)+(uint64(scanTicks&63)+n*m)/64
}

func (p *Pattern) pureLiteralFitsExecLimits(subjLen int, eff *effectiveExecLimits, workUsed uint64, scanTicks uint32) bool {
	return !eff.workLimited || p.pureLiteralFitsWorkBudget(subjLen, workUsed, scanTicks, eff.maxWork)
}

func (p *Pattern) runSingleMatch(ctx context.Context, policy *ExecPolicy, s string, b []byte, isBytes bool, cfg *MatchConfig, dst *Match) (bool, error) {
	var cctx context.Context
	forced := strategy.Auto
	if !isSentinelContext(ctx) {
		var err error
		cctx, forced, err = unwrapMatchContext(ctx)
		if err != nil {
			return false, err
		}
	}
	if !p.isInitialized() || !policy.IsInitialized() {
		return false, validatePatternAndPolicy(p, *policy)
	}
	var subj subjectView
	if isBytes {
		subj = subjectView{b: b, end: len(b), isBytes: true}
	} else {
		subj = subjectView{s: s, end: len(s)}
	}
	if cfg.StartOffset != 0 {
		if err := validateStartOffset(cfg.StartOffset, subj.len()); err != nil {
			return false, err
		}
	}
	if cfg.OffsetLimit.IsSet() {
		if err := validateOffsetLimit(p, cfg.OffsetLimit); err != nil {
			return false, err
		}
	}
	effMatchOpts := cfg.toInternalMask() | p.patMatchOpts

	if cctx == nil && !p.hasPatLimits {
		if p.canRunPureLiteralFast(effMatchOpts, forced) &&
			((p.effOpts&optUTF) == 0 || (effMatchOpts&matchNoUTFCheck) != 0) &&
			(policy.unlimitedDepth || policy.maxDepth > 0) &&
			(policy.unlimitedMemory || (policy.maxMemoryBytes > 0 && policy.maxMemoryBytes >= p.baseMem && (dst == nil || (effMatchOpts&matchCopyMatchedSubject) == 0))) &&
			(policy.unlimitedWork || (policy.maxWork > 0 && p.pureLiteralFitsWorkBudget(subj.len(), 0, 0, policy.maxWork))) {
			return p.runPureLiteralFast(subj, nil, effMatchOpts, cfg.StartOffset, cfg.OffsetLimit, dst)
		}
		if policy.unlimitedWork && policy.unlimitedDepth && policy.unlimitedMemory {
			var checkSubjOff int
			if (p.effOpts&optUTF) != 0 && (p.effOpts&optMatchInvalidUTF) == 0 && (effMatchOpts&matchNoUTFCheck) == 0 {
				var err error
				checkSubjOff, err = validateSubjectUTF8Entry(p, subj, cfg.StartOffset, effMatchOpts, nil)
				if err != nil {
					return false, err
				}
			}
			if p.canRunPureLiteralFast(effMatchOpts, forced) {
				return p.runPureLiteralFast(subj, nil, effMatchOpts, cfg.StartOffset, cfg.OffsetLimit, dst)
			}
			vm, _ := p.acquireVMExec(subj, nil, effMatchOpts, cfg.StartOffset, checkSubjOff, cfg.OffsetLimit, cfg.Callout, "")
			if forced != strategy.Auto {
				vm.forced = forced
				vm.budget.forced = forced
			}
			needSpan := dst != nil
			if cfg.Callout != nil {
				defer releaseScratch(vm.sc)
				_, matched, err := vm.searchWithFallback(cfg.StartOffset, effMatchOpts, dst, needSpan, nil)
				return matched, err
			}
			_, matched, err := vm.searchWithFallback(cfg.StartOffset, effMatchOpts, dst, needSpan, nil)
			releaseScratch(vm.sc)
			return matched, err
		}
	}

	var budget execBudget
	if err := initExecBudgetInto(&budget, cctx, forced, p, *policy, PhaseMatch); err != nil {
		return false, err
	}
	checkSubjOff, err := validateSubjectUTF8Entry(p, subj, cfg.StartOffset, effMatchOpts, &budget)
	if err != nil {
		return false, err
	}
	if budget.ctx == nil &&
		p.canRunPureLiteralFast(effMatchOpts, budget.forced) &&
		p.pureLiteralFitsExecLimits(subj.len(), &budget.eff, budget.workUsed, budget.scanTicks) {
		return p.runPureLiteralFast(subj, &budget, effMatchOpts, cfg.StartOffset, cfg.OffsetLimit, dst)
	}

	vm, err := p.acquireVMExec(
		subj, &budget, effMatchOpts, cfg.StartOffset, checkSubjOff, cfg.OffsetLimit, cfg.Callout,
		"execution memory limit exceeded by initial match frame",
	)
	if err != nil {
		return false, err
	}
	needSpan := dst != nil
	if cfg.Callout != nil || budget.ctx != nil {
		defer releaseScratch(vm.sc)
		_, matched, err := vm.searchWithFallback(cfg.StartOffset, effMatchOpts, dst, needSpan, nil)
		return matched, err
	}
	_, matched, err := vm.searchWithFallback(cfg.StartOffset, effMatchOpts, dst, needSpan, nil)
	releaseScratch(vm.sc)
	return matched, err
}

// nextMatchState implements PCRE2's pcre2_next_match continuation state machine
// (REQ-match-empty-continuation).
func nextMatchState(
	subj subjectView,
	nl NewlineMode,
	utf bool,
	baseOpts matchOption,
	searchStart int,
	sp Span,
	b *execBudget,
) (nextOffset int, nextOpts matchOption, ok bool, err error) {
	start := sp.Start
	end := sp.End
	subjLen := subj.len()

	// Case 1: normal-advance (start != end && end != searchStart)
	if start != end && end != searchStart {
		return end, baseOpts, true, nil
	}

	// Case 2: bsk-empty-advance (start != searchStart && end == searchStart)
	if start != searchStart && end == searchStart {
		if searchStart >= subjLen {
			return 0, 0, false, nil
		}
		step := 1
		if (nl == NewlineCRLF || nl == NewlineAny || nl == NewlineAnyCRLF) &&
			end+1 < subjLen && subj.at(end) == '\r' && subj.at(end+1) == '\n' {
			step = 2
		} else if utf {
			msg := "match work step limit exceeded"
			if b != nil && b.phase == PhaseSubstitute {
				msg = "substitute work step limit exceeded"
			}
			for end+step < subjLen && (subj.at(end+step)&0xC0) == 0x80 {
				if b != nil {
					if err := b.scanTick(msg); err != nil {
						return 0, 0, false, err
					}
				}
				step++
			}
		}
		return end + step, baseOpts, true, nil
	}

	// Case 3: empty-retry (start == end)
	if end >= subjLen {
		return 0, 0, false, nil
	}
	return end, baseOpts | matchNotEmptyAtStart, true, nil
}

// Iterator is a synchronous lazy pull iterator over matches in a string or
// []byte subject. An Iterator must not be copied after creation or shared
// concurrently across goroutines; always call Close (typically via defer) when
// stopping early so pooled VM scratch state is returned promptly.
type Iterator struct {
	noCopy noCopy
	state  *iteratorState
}

type iteratorAlloc struct {
	it Iterator
	st iteratorState
}

type iteratorState struct {
	budget        execBudget
	vm            *vmExec
	baseOpts      matchOption
	nextOff       int
	nextOpts      matchOption
	curSpan       Span
	curStartChar  int
	curMatch      Match
	curMatchBytes uint64
	err           error
	started       bool
	inStep        bool
	done          bool
}

// FindIter returns a lazy pull Iterator over matches of p in subject.
func (p *Pattern) FindIter(ctx context.Context, policy ExecPolicy, subject string, cfg MatchConfig) *Iterator {
	a := &iteratorAlloc{}
	a.it.state = &a.st
	p.initIterator(&a.st, ctx, &policy, newStringSubject(subject), &cfg)
	return &a.it
}

// FindIterBytes returns a lazy pull Iterator over matches of p in subject.
func (p *Pattern) FindIterBytes(ctx context.Context, policy ExecPolicy, subject []byte, cfg MatchConfig) *Iterator {
	a := &iteratorAlloc{}
	a.it.state = &a.st
	p.initIterator(&a.st, ctx, &policy, newBytesSubject(subject), &cfg)
	return &a.it
}

func (p *Pattern) initIterator(it *iteratorState, ctx context.Context, policy *ExecPolicy, subj subjectView, cfg *MatchConfig) {
	var budget execBudget
	effMatchOpts, checkSubjOff, err := validateMatchEntryInto(&budget, ctx, p, policy, &subj, cfg, PhaseMatch, false)
	if err != nil {
		it.err = err
		it.done = true
		return
	}
	p.attachIteratorVM(it, subj, &budget, effMatchOpts, checkSubjOff, cfg)
}

func (p *Pattern) attachIteratorVM(
	it *iteratorState,
	subj subjectView,
	budget *execBudget,
	effMatchOpts matchOption,
	checkSubjOff int,
	cfg *MatchConfig,
) {
	it.budget = *budget
	vm, err := p.acquireVMExec(
		subj, budget, effMatchOpts, cfg.StartOffset, checkSubjOff, cfg.OffsetLimit, cfg.Callout,
		"execution memory limit exceeded by initial iterator frame",
	)
	if err != nil {
		it.err = err
		it.done = true
		return
	}
	it.vm = vm
	it.baseOpts = effMatchOpts
	it.nextOff = cfg.StartOffset
	it.nextOpts = effMatchOpts
}

func (it *iteratorState) activeBudget() *execBudget {
	if it.vm != nil {
		return &it.vm.budget
	}
	return &it.budget
}

// Next advances the iterator to the next match. It returns false when
// iteration completes or encounters an error.
func (it *Iterator) Next() bool {
	if it == nil || it.state == nil {
		return false
	}
	return it.state.step(true)
}

func (it *iteratorState) nextSpan() (Span, bool) {
	if !it.step(false) {
		return UnsetSpan(), false
	}
	return it.curSpan, true
}

//go:noinline
func (it *iteratorState) searchWithCalloutGuard() (int, bool, error) {
	var nextMatch Match
	startChar, matched, err := it.vm.searchWithFallback(it.nextOff, it.nextOpts, &nextMatch, true, nil)
	if err == nil && matched && !it.done {
		it.curMatch = nextMatch
	}
	return startChar, matched, err
}

//go:noinline
func (it *iteratorState) stepSearchGuarded(buildResult bool) (startChar int, matched bool, err error) {
	unwound := true
	defer func() {
		it.inStep = false
		if unwound || it.done {
			it.done = true
			it.releaseVM()
		}
	}()
	if buildResult && it.vm.calloutHandler != nil {
		startChar, matched, err = it.searchWithCalloutGuard()
	} else {
		var dst *Match
		if buildResult {
			dst = &it.curMatch
		}
		startChar, matched, err = it.vm.searchWithFallback(it.nextOff, it.nextOpts, dst, true, nil)
	}
	unwound = false
	return startChar, matched, err
}

func (it *iteratorState) step(buildResult bool) bool {
	if it == nil || it.done || it.inStep || it.vm == nil {
		return false
	}
	if it.vm.ctx != nil {
		if err := it.vm.ctx.Err(); err != nil {
			it.err = err
			it.Close()
			return false
		}
	}
	if it.started {
		nextOff, nextOpts, ok, err := nextMatchState(
			it.vm.subj,
			it.vm.pat.effNewline,
			(it.vm.pat.effOpts&optUTF) != 0,
			it.baseOpts,
			it.nextOff,
			it.curSpan,
			&it.vm.budget,
		)
		if err != nil {
			it.err = err
			it.Close()
			return false
		}
		if !ok {
			it.Close()
			return false
		}
		it.nextOff = nextOff
		it.nextOpts = nextOpts
		if (it.vm.pat.effOpts&optUTF) != 0 && (it.vm.pat.effOpts&optMatchInvalidUTF) == 0 && (it.nextOpts&matchNoUTFCheck) == 0 {
			if it.nextOff > 0 && it.nextOff < it.vm.subj.len() && (it.vm.subj.at(it.nextOff)&0xC0) == 0x80 {
				it.err = &ConfigError{
					Kind:    ConfigErrorInvalidUTF8,
					Offset:  it.nextOff,
					Message: "invalid UTF-8 byte sequence in subject",
				}
				it.Close()
				return false
			}
			checkOff, err := it.vm.subj.computeCheckSubjectOffsetBudget(it.nextOff, int(it.vm.pat.maxLookbehind), &it.vm.budget)
			if err != nil {
				it.err = err
				it.Close()
				return false
			}
			it.vm.checkSubjOff = checkOff
		}
	}
	it.started = true

	it.inStep = true
	var startChar int
	var matched bool
	var err error
	if it.vm.calloutHandler != nil || it.vm.ctx != nil {
		startChar, matched, err = it.stepSearchGuarded(buildResult)
	} else {
		var dst *Match
		if buildResult {
			dst = &it.curMatch
		}
		startChar, matched, err = it.vm.searchWithFallback(it.nextOff, it.nextOpts, dst, true, nil)
		it.inStep = false
	}
	if err != nil {
		it.err = err
		it.Close()
		return false
	}
	if !matched || it.done {
		it.Close()
		return false
	}
	if !buildResult {
		it.curSpan = it.vm.sc.captures[0]
		it.curStartChar = startChar
		return true
	}
	it.vm.budget.releaseMemory(it.curMatchBytes)
	mBytes := it.curMatch.heapBytesPtr()
	it.vm.budget.extraMem = addUint64Sat(it.vm.budget.extraMem, mBytes)
	it.curMatchBytes = mBytes
	it.curSpan = it.curMatch.spanPtr()
	return true
}

func (it *iteratorState) discardCurMatch() {
	it.curMatch.clearHeader()
	it.activeBudget().releaseMemory(it.curMatchBytes)
	it.curMatchBytes = 0
}

// Match returns the current Match from the most recent true call to Next.
func (it *Iterator) Match() Match {
	if it == nil || it.state == nil {
		return Match{}
	}
	return it.state.curMatch
}

// Err returns any error that terminated iteration.
func (it *Iterator) Err() error {
	if it == nil || it.state == nil {
		return nil
	}
	return it.state.err
}

func (it *iteratorState) releaseVM() {
	if it.vm != nil {
		vm := it.vm
		it.vm = nil
		vm.detachBudget(&it.budget, releaseScratch)
	} else {
		it.budget.baseMem = 0
		it.budget.sc = nil
	}
}

func (it *iteratorState) Close() {
	if it == nil {
		return
	}
	it.done = true
	if !it.inStep {
		it.releaseVM()
	}
}

// Close releases pooled scratch storage and detaches borrowed execution state
// held by the iterator while preserving Match() and Err() from the most recent
// step.
func (it *Iterator) Close() {
	if it == nil || it.state == nil {
		return
	}
	it.state.Close()
}

// All returns a standard Go range-over-function sequence over matches in subject.
func (p *Pattern) All(ctx context.Context, policy ExecPolicy, subject string, cfg MatchConfig) iter.Seq2[Match, error] {
	return p.allSeq(ctx, policy, newStringSubject(subject), cfg)
}

// AllBytes returns a standard Go range-over-function sequence over matches in subject.
func (p *Pattern) AllBytes(ctx context.Context, policy ExecPolicy, subject []byte, cfg MatchConfig) iter.Seq2[Match, error] {
	return p.allSeq(ctx, policy, newBytesSubject(subject), cfg)
}

func (p *Pattern) allSeq(ctx context.Context, policy ExecPolicy, subj subjectView, cfg MatchConfig) iter.Seq2[Match, error] {
	return func(yield func(Match, error) bool) {
		var it iteratorState
		p.initIterator(&it, ctx, &policy, subj, &cfg)
		defer it.Close()
		for it.step(true) {
			if !yield(it.curMatch, nil) {
				return
			}
			it.discardCurMatch()
		}
		if it.err != nil {
			yield(Match{}, it.err)
		}
	}
}

// FindAll collects up to n matches (or all matches when n < 0) of p in subject.
func (p *Pattern) FindAll(ctx context.Context, policy ExecPolicy, subject string, n int, cfg MatchConfig) ([]Match, error) {
	return p.collectAll(ctx, &policy, subject, nil, false, n, &cfg)
}

// FindAllBytes collects up to n matches (or all matches when n < 0) of p in subject.
func (p *Pattern) FindAllBytes(ctx context.Context, policy ExecPolicy, subject []byte, n int, cfg MatchConfig) ([]Match, error) {
	return p.collectAll(ctx, &policy, "", subject, true, n, &cfg)
}

func (p *Pattern) collectAll(ctx context.Context, policy *ExecPolicy, s string, b []byte, isBytes bool, n int, cfg *MatchConfig) ([]Match, error) {
	var subj subjectView
	if isBytes {
		subj = subjectView{b: b, end: len(b), isBytes: true}
	} else {
		subj = subjectView{s: s, end: len(s)}
	}
	var budget execBudget
	effMatchOpts, checkSubjOff, err := validateMatchEntryInto(&budget, ctx, p, policy, &subj, cfg, PhaseMatch, false)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}

	var it iteratorState
	p.attachIteratorVM(&it, subj, &budget, effMatchOpts, checkSubjOff, cfg)
	defer it.Close()
	if it.err != nil {
		return nil, it.err
	}

	maxCap := 0
	if n > 0 {
		maxCap = n
	}
	numGroups := 1 + int(p.captureCount)
	packSpans := numGroups > inlineMatchSpans && !it.activeBudget().eff.memLimited
	var out []Match
	var spanSlab []Span
	slabPos := 0
	slabChunkMatches := 8
	for n < 0 || len(out) < n {
		if packSpans {
			if !it.step(false) {
				break
			}
			b := it.activeBudget()
			if slabPos+numGroups > len(spanSlab) {
				chunk := slabChunkMatches
				if maxCap > 0 {
					rem := maxCap - len(out)
					if rem < chunk {
						chunk = rem
					}
				}
				if maxPerSlab := maxInt / numGroups; chunk > maxPerSlab {
					chunk = maxPerSlab
				}
				if chunk < 1 {
					chunk = 1
				}
				slabLen := chunk * numGroups
				spanSlab = make([]Span, slabLen)
				slabPos = 0
				b.extraMem = addUint64Sat(b.extraMem, mulUint64Sat(uint64(slabLen), bytesPerSpan))
				if slabChunkMatches < 64 {
					slabChunkMatches *= 2
				}
			}
			groups := spanSlab[slabPos : slabPos+numGroups : slabPos+numGroups]
			slabPos += numGroups
			var err error
			out, err = growAccountedSliceHinted(b, out, 1, maxCap, 8, bytesPerMatchStruct, "execution memory limit exceeded while collecting matches")
			if err != nil {
				return nil, err
			}
			idx := len(out)
			out = out[:idx+1]
			extrasBytes, err := it.vm.populateMatch(it.curStartChar, it.curSpan.Start, it.curSpan.End, &out[idx], groups)
			if err != nil {
				return nil, err
			}
			if extrasBytes > 0 {
				b.extraMem = addUint64Sat(b.extraMem, extrasBytes)
			}
		} else {
			if !it.step(true) {
				break
			}
			var err error
			out, err = growAccountedSliceHinted(it.activeBudget(), out, 1, maxCap, 8, bytesPerMatchStruct, "execution memory limit exceeded while collecting matches")
			if err != nil {
				return nil, err
			}
			out = append(out, it.curMatch)
			it.curMatch.clearHeader()
			it.curMatchBytes = 0
		}
	}
	if it.err != nil {
		return nil, it.err
	}
	return out, nil
}

// Split partitions subject around matches of p under policy and cfg.
func (p *Pattern) Split(ctx context.Context, policy ExecPolicy, subject string, n int, cfg MatchConfig) ([]string, error) {
	return splitCollect(
		ctx,
		p,
		policy,
		newStringSubject(subject),
		n,
		cfg,
		2*wordBytes,
		func(start, end int) string {
			return subject[start:end]
		},
	)
}

// SplitBytes partitions subject around matches of p under policy and cfg,
// returning capacity-restricted views subject[start:end:end].
func (p *Pattern) SplitBytes(ctx context.Context, policy ExecPolicy, subject []byte, n int, cfg MatchConfig) ([][]byte, error) {
	return splitCollect(
		ctx,
		p,
		policy,
		newBytesSubject(subject),
		n,
		cfg,
		bytesPerSpan,
		func(start, end int) []byte {
			return subject[start:end:end]
		},
	)
}

func splitCollect[T any](
	ctx context.Context,
	p *Pattern,
	policy ExecPolicy,
	subj subjectView,
	n int,
	cfg MatchConfig,
	elemBytes uint64,
	sliceAt func(start, end int) T,
) ([]T, error) {
	cfg.CopyMatchedSubject = false
	var budget execBudget
	effMatchOpts, checkSubjOff, err := validateMatchEntryInto(&budget, ctx, p, &policy, &subj, &cfg, PhaseMatch, false)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	subjLen := subj.len()
	if n == 1 && subjLen > cfg.StartOffset {
		out, err := growAccountedSliceCapped[T](&budget, nil, 1, 1, elemBytes, "execution memory limit exceeded while splitting")
		if err != nil {
			return nil, err
		}
		return append(out, sliceAt(cfg.StartOffset, subjLen)), nil
	}

	var it iteratorState
	p.attachIteratorVM(&it, subj, &budget, effMatchOpts, checkSubjOff, &cfg)
	defer it.Close()
	if it.err != nil {
		return nil, it.err
	}

	maxCap := 0
	if n > 0 {
		maxCap = n
	}
	var fields []T
	lastEnd := cfg.StartOffset
	priorWasConsuming := false
	matchedAny := false

	for {
		sp, ok := it.nextSpan()
		if !ok {
			break
		}
		matchedAny = true
		if sp.Start > sp.End || sp.Start < lastEnd {
			return nil, &MatchSpanError{
				Start:    sp.Start,
				End:      sp.End,
				PriorEnd: lastEnd,
				Message:  "separator match span is retrograde or precedes prior separator end",
			}
		}

		// Zero-width separator at start, at end, or immediately after a consuming separator is skipped.
		if sp.Start == sp.End {
			if sp.Start == cfg.StartOffset || sp.End == subjLen || (sp.Start == lastEnd && priorWasConsuming) {
				continue
			}
		}

		var err error
		fields, err = growAccountedSliceHinted(it.activeBudget(), fields, 1, maxCap, 4, elemBytes, "execution memory limit exceeded while splitting")
		if err != nil {
			return nil, err
		}
		fields = append(fields, sliceAt(lastEnd, sp.Start))
		lastEnd = sp.End
		priorWasConsuming = sp.Start < sp.End

		if n > 0 && len(fields) == n-1 {
			break
		}
	}
	if it.err != nil {
		return nil, it.err
	}
	it.Close()

	// Empty remaining subject with a zero-width match yields zero fields [].
	if cfg.StartOffset == subjLen && matchedAny && len(fields) == 0 {
		return []T{}, nil
	}

	fields, err = growAccountedSliceCapped(it.activeBudget(), fields, 1, maxCap, elemBytes, "execution memory limit exceeded while splitting")
	if err != nil {
		return nil, err
	}
	fields = append(fields, sliceAt(lastEnd, subjLen))
	return fields, nil
}

// PartialMatchOutcome classifies the result of FindPartial / FindPartialBytes
// and DFAPartialMatch / DFAPartialMatchBytes.
type PartialMatchOutcome uint8

const (
	// PartialOutcomeNoMatch indicates neither a complete match nor a partial match occurred.
	PartialOutcomeNoMatch PartialMatchOutcome = iota
	// PartialOutcomeComplete indicates a full match succeeded (inspect via Match()).
	PartialOutcomeComplete
	// PartialOutcomePartial indicates matching reached the end of the subject with
	// a valid prefix match (inspect via PartialSpan() and LookbehindOffset()).
	PartialOutcomePartial
)

// String returns the human-readable name of o ("no-match", "complete", or "partial").
func (o PartialMatchOutcome) String() string {
	switch o {
	case PartialOutcomeNoMatch:
		return "no-match"
	case PartialOutcomeComplete:
		return "complete"
	case PartialOutcomePartial:
		return "partial"
	default:
		return fmt.Sprintf("PartialMatchOutcome(%d)", uint8(o))
	}
}

// PartialMatchResult holds the outcome of an explicit partial match query.
type PartialMatchResult struct {
	outcome          PartialMatchOutcome
	match            Match
	partialSpan      Span
	lookbehindOffset int
}

// Outcome returns the classification of the partial match query.
func (r PartialMatchResult) Outcome() PartialMatchOutcome {
	return r.outcome
}

// Match returns the completed Match and true when Outcome() == PartialOutcomeComplete.
func (r PartialMatchResult) Match() (Match, bool) {
	if r.outcome == PartialOutcomeComplete {
		return r.match, true
	}
	return Match{}, false
}

// PartialSpan returns the partial match byte span and true when Outcome() == PartialOutcomePartial.
func (r PartialMatchResult) PartialSpan() (Span, bool) {
	if r.outcome == PartialOutcomePartial {
		return r.partialSpan, true
	}
	return UnsetSpan(), false
}

// LookbehindOffset returns the earliest inspected byte offset and true when
// Outcome() == PartialOutcomePartial.
func (r PartialMatchResult) LookbehindOffset() (int, bool) {
	if r.outcome == PartialOutcomePartial {
		return r.lookbehindOffset, true
	}
	return 0, false
}

// CopiedSubject returns a copy of the matched subject bytes when
// CopyMatchedSubject was specified and a complete match succeeded.
func (r PartialMatchResult) CopiedSubject() ([]byte, bool) {
	if r.outcome == PartialOutcomeComplete {
		return r.match.CopiedSubject()
	}
	return nil, false
}

// CopiedSubjectString returns the matched subject as a string when
// CopyMatchedSubject was specified and a complete match succeeded.
func (r PartialMatchResult) CopiedSubjectString() (string, bool) {
	if r.outcome == PartialOutcomeComplete {
		return r.match.CopiedSubjectString()
	}
	return "", false
}

// FindPartial executes an explicit partial match on subject.
func (p *Pattern) FindPartial(ctx context.Context, policy ExecPolicy, subject string, cfg PartialMatchConfig) (PartialMatchResult, error) {
	return p.runPartial(ctx, policy, newStringSubject(subject), cfg)
}

// FindPartialBytes executes an explicit partial match on subject byte slice.
func (p *Pattern) FindPartialBytes(ctx context.Context, policy ExecPolicy, subject []byte, cfg PartialMatchConfig) (PartialMatchResult, error) {
	return p.runPartial(ctx, policy, newBytesSubject(subject), cfg)
}

func (p *Pattern) runPartial(ctx context.Context, policy ExecPolicy, subj subjectView, cfg PartialMatchConfig) (PartialMatchResult, error) {
	if err := validateMatchCallPrefix(ctx, p, policy); err != nil {
		return PartialMatchResult{}, err
	}
	if cfg.Mode != PartialSoft && cfg.Mode != PartialHard {
		return PartialMatchResult{}, &ConfigError{
			Kind:    ConfigErrorInvalidOption,
			Message: "PartialMatchConfig.Mode must be PartialSoft or PartialHard",
		}
	}
	var budget execBudget
	mcfg := cfg.toMatchConfig()
	effMatchOpts, checkSubjOff, err := validateMatchEntryInto(&budget, ctx, p, &policy, &subj, &mcfg, PhaseMatch, true)
	if err != nil {
		return PartialMatchResult{}, err
	}
	if budget.forced == strategy.Literal || budget.forced == strategy.PrefilterVM {
		return PartialMatchResult{}, strategy.ErrInapplicable
	}

	vm, err := p.acquireVMExec(
		subj, &budget, effMatchOpts, cfg.StartOffset, checkSubjOff, cfg.OffsetLimit, cfg.Callout,
		"execution memory limit exceeded by initial partial match frame",
	)
	if err != nil {
		return PartialMatchResult{}, err
	}
	vm.partialMode = cfg.Mode
	vm.resetSearchState()
	defer releaseScratch(vm.sc)

	trueEnd := subj.len()
	vm.trueSubjEnd = trueEnd
	utf := (p.effOpts & optUTF) != 0
	allowInvalid := (p.effOpts & optMatchInvalidUTF) != 0
	s := &p.study
	anchored := (p.effOpts&optAnchored) != 0 || (effMatchOpts&matchAnchored) != 0 || s.isAnchored
	firstLine := !anchored && (p.effOpts&optFirstLine) != 0
	useStartLine := !anchored && s.studied && s.isStartLine
	var firstCU, firstCU2 byte
	if s.studied && s.hasFirstCU {
		firstCU = s.firstCU
		firstCU2 = s.firstCU2
	}

	fragStart := cfg.StartOffset
	fragEnd := trueEnd
	checkSubj := checkSubjOff
	fragOpts := matchOption(0)
	if allowInvalid {
		fragStart, fragEnd, checkSubj, fragOpts, err = vm.setupFirstInvalidUTFFragment(cfg.StartOffset, trueEnd)
		if err != nil {
			return PartialMatchResult{}, err
		}
	}

	for {
		vm.subj.end = fragEnd
		vm.checkSubjOff = checkSubj
		vm.matchOpts = effMatchOpts | fragOpts

		maxStart := fragEnd
		if vm.hasOffLim && vm.offsetLim < maxStart {
			maxStart = vm.offsetLim
		}

		firstPartialSet := false
		firstStart := 0
		firstLB := 0
		memchrFoundFirstCU := -1
		memchrFoundFirstCU2 := -1

		cand := fragStart
		for cand <= maxStart {
			if err := vm.checkLimitsAndCancel(1); err != nil {
				return PartialMatchResult{}, err
			}
			if s.studied {
				var ok bool
				cand, ok, err = vm.advanceStartOfMatch(
					cand, fragEnd, maxStart,
					anchored, firstLine, useStartLine, true, utf,
					firstCU, firstCU2,
					&memchrFoundFirstCU, &memchrFoundFirstCU2,
				)
				if err != nil {
					return PartialMatchResult{}, err
				}
				if !ok {
					break
				}
			}
			vm.resetAttemptState()
			endPos, matched, err := vm.runAttemptAt(0, uint32(len(p.prog)), cand, cand, 0, true)
			if err != nil {
				return PartialMatchResult{}, err
			}
			if vm.hardPartialMatched {
				if !firstPartialSet {
					firstPartialSet = true
					firstStart = cand
					firstLB = vm.earliestUsedPos
				}
				break
			}
			if matched {
				res := PartialMatchResult{outcome: PartialOutcomeComplete}
				if err := vm.makeMatchResult(cand, vm.sc.startMatch, endPos, &res.match); err != nil {
					return PartialMatchResult{}, err
				}
				return res, nil
			}
			if vm.hitEnd && !firstPartialSet {
				firstPartialSet = true
				firstStart = cand
				firstLB = vm.earliestUsedPos
			}
			if vm.committed {
				break
			}
			var ok bool
			cand, _, ok, err = vm.nextBumpalongCandidate(cand, maxStart, anchored, firstLine, utf, "match work step limit exceeded")
			if err != nil {
				return PartialMatchResult{}, err
			}
			if !ok {
				break
			}
		}

		if fragEnd == trueEnd {
			if firstPartialSet {
				return PartialMatchResult{
					outcome:          PartialOutcomePartial,
					partialSpan:      NewSpan(firstStart, trueEnd),
					lookbehindOffset: firstLB,
				}, nil
			}
			return PartialMatchResult{outcome: PartialOutcomeNoMatch}, nil
		}

		var ok bool
		fragStart, fragEnd, checkSubj, fragOpts, ok, err = vm.nextInvalidUTFFragment(fragEnd, trueEnd)
		if err != nil {
			return PartialMatchResult{}, err
		}
		if !ok {
			return PartialMatchResult{outcome: PartialOutcomeNoMatch}, nil
		}
	}
}
