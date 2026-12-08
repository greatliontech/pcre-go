package pcre

import (
	"bytes"
	"slices"
	"unicode/utf8"

	"github.com/greatliontech/pcre-go/internal/ucp"
)

type groupLenCacheEntry struct {
	minLen   uint32
	maxLen   uint32
	computed bool
	notFixed bool
}

type lookbehindValidator struct {
	c            *compilerState
	loopCount    int
	groupCache   map[uint32]groupLenCacheEntry
	activeGroups map[uint32]bool
}

// validateLookbehinds verifies that every analysed lookbehind assertion has a bounded
// maximum character length <= 65535 (and <= maxVarLookbehind for variable-length
// lookbehinds) and records per-branch (minChar, maxChar) bounds and Pattern.maxLookbehind,
// matching check_lookbehinds / set_lookbehind_lengths / get_branchlength in pcre2_compile.c.
// ACCEPT/FAIL terminate length analysis of their branch; nested assertions in
// the skipped tail keep nil bounds unless a later subroutine analysis visits
// them. Emission preserves native's no-reversal semantics for those assertions.
func (c *compilerState) validateLookbehinds(root *astNode) error {
	v := lookbehindValidator{c: c}
	return v.scanLookbehinds(root)
}

func (v *lookbehindValidator) getBranchesLen(branches []*astNode, lbOffset int) (uint32, uint32, error) {
	const unsetMinLength = ^uint32(0)
	minL := unsetMinLength
	maxL := uint32(0)
	for _, br := range branches {
		bMin, bMax, err := v.getBranchLen(br, lbOffset)
		if err != nil {
			return 0, 0, err
		}
		if bMin < minL {
			minL = bMin
		}
		if bMax > maxL {
			maxL = bMax
		}
	}
	if minL == unsetMinLength {
		minL = 0
	}
	return minL, maxL, nil
}

func (v *lookbehindValidator) getGroupLen(n *astNode, grpNum uint32, lbOffset int) (uint32, uint32, error) {
	c := v.c
	if grpNum > 0 && !c.hasDupNumbers && v.groupCache != nil {
		if ent, ok := v.groupCache[grpNum]; ok {
			if ent.notFixed {
				return 0, 0, &CompileError{
					Code:    CompileErrLookbehindNotFixedLength,
					Offset:  lbOffset,
					Message: "length of lookbehind assertion is not limited",
				}
			}
			if ent.computed {
				return ent.minLen, ent.maxLen, nil
			}
		}
	}
	var branches []*astNode
	var single [1]*astNode
	if n != nil && n.kind == astAlt {
		branches = n.children
	} else {
		single[0] = n
		branches = single[:]
	}
	minL, maxL, err := v.getBranchesLen(branches, lbOffset)
	if err != nil {
		if grpNum > 0 && !c.hasDupNumbers {
			if v.groupCache == nil {
				v.groupCache = make(map[uint32]groupLenCacheEntry)
			}
			v.groupCache[grpNum] = groupLenCacheEntry{notFixed: true}
		}
		return 0, 0, err
	}
	if grpNum > 0 && !c.hasDupNumbers {
		if v.groupCache == nil {
			v.groupCache = make(map[uint32]groupLenCacheEntry)
		}
		v.groupCache[grpNum] = groupLenCacheEntry{minLen: minL, maxLen: maxL, computed: true}
	}
	return minL, maxL, nil
}

func (v *lookbehindValidator) getItemLen(it *astNode, curBranchMax uint64, lbOffset int) (uint64, uint64, bool, error) {
	c := v.c
	switch it.kind {
	case astEmpty, astBackslashK, astCallout, astDefine:
		return 0, 0, false, nil
	case astVerb:
		return 0, 0, it.verb == verbAccept || it.verb == verbFail, nil
	case astAnchor:
		switch it.anchor {
		case anchorSOL, anchorWordBound, anchorNotWordBound, anchorUCPWordBound, anchorNotUCPWordBound:
			if c.maxLookbehind == 0 {
				c.maxLookbehind = 1
			}
		}
		return 0, 0, false, nil
	case astByte, astChar, astDot, astProp, astUCPProp, astClass, astXClass:
		return 1, 1, false, nil
	case astAnyByte:
		if (c.effOpts & optUTF) != 0 {
			return 0, 0, false, &CompileError{
				Code:    CompileErrBackslashCInLookbehind,
				Offset:  lbOffset,
				Message: `\C is not allowed in a lookbehind assertion in UTF-8 mode`,
			}
		}
		return 1, 1, false, nil
	case astBSR:
		return 1, 2, false, nil
	case astExtUni:
		return 0, 0, false, &CompileError{
			Code:    CompileErrLookbehindNotFixedLength,
			Offset:  lbOffset,
			Message: "length of lookbehind assertion is not limited",
		}
	case astGroup, astAtomic, astScriptRun:
		if it.kind == astScriptRun && (it.flags&flagPossessive) != 0 {
			if v.loopCount > 2000 {
				return 0, 0, false, &CompileError{
					Code:    CompileErrLookbehindTooComplicated,
					Offset:  lbOffset,
					Message: "lookbehind is too complicated",
				}
			}
			v.loopCount++
		}
		var inner *astNode
		if len(it.children) > 0 {
			inner = it.children[0]
		}
		gMin, gMax, err := v.getGroupLen(inner, it.groupNum, lbOffset)
		if err != nil {
			return 0, 0, false, err
		}
		return uint64(gMin), uint64(gMax), false, nil
	case astAlt:
		gMin, gMax, err := v.getGroupLen(it, 0, lbOffset)
		if err != nil {
			return 0, 0, false, err
		}
		return uint64(gMin), uint64(gMax), false, nil
	case astCond:
		if it.condAssert != nil {
			if err := v.scanLookbehinds(it.condAssert); err != nil {
				return 0, 0, false, err
			}
		}
		if len(it.children) == 0 {
			return 0, 0, false, nil
		}
		if len(it.children) == 1 {
			_, gMax, err := v.getBranchLen(it.children[0], lbOffset)
			if err != nil {
				return 0, 0, false, err
			}
			return 0, uint64(gMax), false, nil
		}
		gMin, gMax, err := v.getBranchesLen(it.children, lbOffset)
		if err != nil {
			return 0, 0, false, err
		}
		return uint64(gMin), uint64(gMax), false, nil
	case astLookaround:
		if err := v.scanLookbehinds(it); err != nil {
			return 0, 0, false, err
		}
		return 0, 0, false, nil
	case astBackref:
		var grp uint32
		if it.refName != "" {
			if (c.effOpts & optMatchUnsetBackref) != 0 {
				return 0, 0, false, &CompileError{
					Code:    CompileErrLookbehindNotFixedLength,
					Offset:  lbOffset,
					Message: "length of lookbehind assertion is not limited",
				}
			}
			nums, ok := c.nameToGroups[it.refName]
			if !ok {
				return 0, 0, false, &CompileError{
					Code:    CompileErrBadSubpatternReference,
					Offset:  it.openOffset,
					Message: "reference to non-existent named subpattern",
				}
			}
			if len(nums) != 1 || c.hasDupNumbers {
				return 0, 0, false, &CompileError{
					Code:    CompileErrLookbehindNotFixedLength,
					Offset:  lbOffset,
					Message: "length of lookbehind assertion is not limited",
				}
			}
			grp = nums[0]
		} else {
			if (c.effOpts&optMatchUnsetBackref) != 0 || c.hasDupNumbers {
				return 0, 0, false, &CompileError{
					Code:    CompileErrLookbehindNotFixedLength,
					Offset:  lbOffset,
					Message: "length of lookbehind assertion is not limited",
				}
			}
			var err error
			grp, err = c.resolveNumberedBackref(it)
			if err != nil {
				return 0, 0, false, err
			}
		}
		// Check that the backreference is not inside the referenced group or mutually recursive.
		def := c.lookupGroupDef(grp)
		if def.count != 1 || v.activeGroups[grp] ||
			(it.openOffset > def.span[0] && it.openOffset <= def.span[1]) {
			return 0, 0, false, &CompileError{
				Code:    CompileErrLookbehindNotFixedLength,
				Offset:  lbOffset,
				Message: "length of lookbehind assertion is not limited",
			}
		}
		if v.activeGroups == nil {
			v.activeGroups = make(map[uint32]bool)
		}
		v.activeGroups[grp] = true
		var grpInner *astNode
		if len(def.node.children) > 0 {
			grpInner = def.node.children[0]
		}
		gMin, gMax, err := v.getGroupLen(grpInner, grp, lbOffset)
		delete(v.activeGroups, grp)
		if err != nil {
			return 0, 0, false, err
		}
		return uint64(gMin), uint64(gMax), false, nil
	case astSubroutine:
		grp, err := c.resolveSubroutineTarget(it)
		if err != nil {
			return 0, 0, false, err
		}
		def := c.lookupGroupDef(grp)
		if grp == 0 || def.count == 0 || v.activeGroups[grp] ||
			(it.openOffset > def.span[0] && it.openOffset <= def.span[1]) {
			return 0, 0, false, &CompileError{
				Code:    CompileErrLookbehindNotFixedLength,
				Offset:  lbOffset,
				Message: "length of lookbehind assertion is not limited",
			}
		}
		if v.activeGroups == nil {
			v.activeGroups = make(map[uint32]bool)
		}
		v.activeGroups[grp] = true
		var grpInner *astNode
		if len(def.node.children) > 0 {
			grpInner = def.node.children[0]
		}
		gMin, gMax, err := v.getGroupLen(grpInner, grp, lbOffset)
		delete(v.activeGroups, grp)
		if err != nil {
			return 0, 0, false, err
		}
		if len(it.scsItems) > 0 {
			if curBranchMax+uint64(gMax) > 65535 {
				return 0, 0, false, &CompileError{
					Code:    CompileErrLookbehindTooLong,
					Offset:  lbOffset,
					Message: "lookbehind assertion is too long",
				}
			}
			return 0, 0, false, &CompileError{
				Code:    CompileErrLookbehindNotFixedLength,
				Offset:  lbOffset,
				Message: "length of lookbehind assertion is not limited",
			}
		}
		return uint64(gMin), uint64(gMax), false, nil
	case astRepeat:
		if len(it.children) == 0 {
			return 0, 0, false, nil
		}
		ch := it.children[0]
		if ch.kind == astLookaround {
			isLookahead := ch.assertKind == assertPositiveLookahead ||
				ch.assertKind == assertNegativeLookahead ||
				ch.assertKind == assertNonAtomicLookahead ||
				ch.assertKind == assertScanSubstring
			if err := v.scanLookbehinds(ch); err != nil {
				return 0, 0, false, err
			}
			if !isLookahead && it.max == unboundedRepeat {
				return 0, 0, false, &CompileError{
					Code:    CompileErrLookbehindNotFixedLength,
					Offset:  lbOffset,
					Message: "length of lookbehind assertion is not limited",
				}
			}
			return 0, 0, false, nil
		}
		cMin, cMax, _, err := v.getItemLen(ch, curBranchMax, lbOffset)
		if err != nil {
			return 0, 0, false, err
		}
		if curBranchMax+cMax > 65535 {
			return 0, 0, false, &CompileError{
				Code:    CompileErrLookbehindTooLong,
				Offset:  lbOffset,
				Message: "lookbehind assertion is too long",
			}
		}
		if it.max == unboundedRepeat {
			return 0, 0, false, &CompileError{
				Code:    CompileErrLookbehindNotFixedLength,
				Offset:  lbOffset,
				Message: "length of lookbehind assertion is not limited",
			}
		}
		return uint64(it.min) * cMin, uint64(it.max) * cMax, false, nil
	}
	return 0, 0, false, nil
}

func (v *lookbehindValidator) getBranchLen(n *astNode, lbOffset int) (uint32, uint32, error) {
	if err := v.c.chargeWork(1); err != nil {
		return 0, 0, err
	}
	if v.loopCount > 2000 {
		return 0, 0, &CompileError{
			Code:    CompileErrLookbehindTooComplicated,
			Offset:  lbOffset,
			Message: "lookbehind is too complicated",
		}
	}
	v.loopCount++
	var items []*astNode
	var single [1]*astNode
	if n == nil {
		return 0, 0, nil
	}
	if n.kind == astConcat {
		items = n.children
	} else {
		single[0] = n
		items = single[:]
	}
	var branchMin, branchMax uint64
	for _, it := range items {
		if it == nil {
			continue
		}
		itemMin, itemMax, stopBranch, err := v.getItemLen(it, branchMax, lbOffset)
		if err != nil {
			return 0, 0, err
		}
		branchMin += itemMin
		branchMax += itemMax
		if branchMax > 65535 {
			return 0, 0, &CompileError{
				Code:    CompileErrLookbehindTooLong,
				Offset:  lbOffset,
				Message: "lookbehind assertion is too long",
			}
		}
		if stopBranch {
			break
		}
	}
	return uint32(branchMin), uint32(branchMax), nil
}

func (v *lookbehindValidator) scanLookbehinds(n *astNode) error {
	if n == nil {
		return nil
	}
	c := v.c
	if err := c.chargeWork(1); err != nil {
		return err
	}
	switch n.kind {
	case astCond:
		if n.condAssert != nil {
			if err := v.scanLookbehinds(n.condAssert); err != nil {
				return err
			}
		}
		for _, ch := range n.children {
			if err := v.scanLookbehinds(ch); err != nil {
				return err
			}
		}
		return nil
	case astAnchor:
		switch n.anchor {
		case anchorSOL, anchorWordBound, anchorNotWordBound, anchorUCPWordBound, anchorNotUCPWordBound:
			if c.maxLookbehind == 0 {
				c.maxLookbehind = 1
			}
		}
		return nil
	case astLookaround:
		isLookbehind := n.assertKind == assertPositiveLookbehind ||
			n.assertKind == assertNegativeLookbehind ||
			n.assertKind == assertNonAtomicLookbehind
		if !isLookbehind {
			for _, ch := range n.children {
				if err := v.scanLookbehinds(ch); err != nil {
					return err
				}
			}
			return nil
		}
		c.hasLookbehind = true
		var inner *astNode
		if len(n.children) > 0 {
			inner = n.children[0]
		}
		var branches []*astNode
		var single [1]*astNode
		if inner != nil && inner.kind == astAlt {
			branches = inner.children
		} else {
			single[0] = inner
			branches = single[:]
		}
		if err := c.chargeMemory(mulUint64Sat(uint64(len(branches)), 8)); err != nil {
			return err
		}
		n.branchMin, n.branchMax = c.allocLBBounds(len(branches))
		variable := false
		maxLen := uint32(0)
		for i, br := range branches {
			bMin, bMax, err := v.getBranchLen(br, n.openOffset)
			if err != nil {
				return err
			}
			n.branchMin[i] = bMin
			n.branchMax[i] = bMax
			if bMin != bMax {
				variable = true
			}
			if bMax > maxLen {
				maxLen = bMax
			}
			if bMax > c.maxLookbehind {
				c.maxLookbehind = bMax
			}
		}
		if variable && maxLen > c.maxVarLookbehind {
			return &CompileError{
				Code:    CompileErrVariableLookbehindTooLong,
				Offset:  n.openOffset,
				Message: "branch too long in variable-length lookbehind assertion",
			}
		}
		return nil
	default:
		for _, ch := range n.children {
			if err := v.scanLookbehinds(ch); err != nil {
				return err
			}
		}
		return nil
	}
}

// validateBackrefs resolves all numbered and named backreferences, subroutines,
// and conditional group references in pattern order, records \K in lookarounds,
// and populates backrefMap, matching pcre2_compile.c.
func (c *compilerState) validateBackrefs(n *astNode, inLookaround bool) error {
	if n == nil {
		return nil
	}
	if err := c.chargeWork(1); err != nil {
		return err
	}
	if n.kind == astBackslashK {
		if inLookaround && (c.effExtraOpts&extraAllowLookaroundBsK) == 0 {
			return &CompileError{
				Code:    CompileErrBackslashKInLookaround,
				Offset:  len(c.pat),
				Message: `\K is not allowed in lookarounds (but see PCRE2_EXTRA_ALLOW_LOOKAROUND_BSK)`,
			}
		}
		return nil
	}
	if n.kind == astBackref {
		if n.refName != "" {
			nums, ok := c.nameToGroups[n.refName]
			if !ok {
				return &CompileError{
					Code:    CompileErrBadSubpatternReference,
					Offset:  n.openOffset,
					Message: "reference to non-existent named subpattern",
				}
			}
			n.groups = nums
		} else {
			grp, err := c.resolveNumberedBackref(n)
			if err != nil {
				return err
			}
			if err := c.chargeMemory(4); err != nil {
				return err
			}
			n.groups = []uint32{grp}
		}
		for _, grp := range n.groups {
			c.noteBackref(grp)
		}
		return nil
	}
	if n.kind == astSubroutine {
		grp, err := c.resolveSubroutineTarget(n)
		if err != nil {
			return err
		}
		n.groupNum = grp
		if len(n.scsItems) > 0 {
			groups, err := c.resolveSCSItems(n.scsItems, true)
			if err != nil {
				return err
			}
			n.groups = groups
		}
		return nil
	}
	if n.kind == astDefine {
		c.hasCondOrDefine = true
	}
	if n.kind == astCond {
		c.hasCondOrDefine = true
		switch n.condKind {
		case condKindNumber:
			if n.groupNum > c.captureCount {
				return &CompileError{
					Code:    CompileErrBadSubpatternReference,
					Offset:  n.nameOffset,
					Message: "reference to non-existent subpattern",
				}
			}
			if err := c.chargeMemory(4); err != nil {
				return err
			}
			n.groups = []uint32{n.groupNum}
		case condKindName:
			nums, ok := c.nameToGroups[n.refName]
			if !ok {
				return &CompileError{
					Code:    CompileErrBadSubpatternReference,
					Offset:  n.nameOffset,
					Message: "reference to non-existent named subpattern",
				}
			}
			n.groups = nums
		case condKindRName:
			nums, ok := c.nameToGroups[n.refName]
			if !ok {
				return &CompileError{
					Code:    CompileErrBadSubpatternReference,
					Offset:  n.nameOffset,
					Message: "reference to non-existent named subpattern",
				}
			}
			n.groups = nums
		case condKindRNumberOrName:
			if nums, ok := c.nameToGroups[n.refName]; ok {
				n.condKind = condKindName
				n.groups = nums
			} else {
				var grp uint32
				for i := 1; i < len(n.refName); i++ {
					grp = grp*10 + uint32(n.refName[i]-'0')
					if grp > 65535 {
						return &CompileError{
							Code:    CompileErrSubpatternNumberTooBig,
							Offset:  n.nameOffset + i,
							Message: "subpattern number is too big",
						}
					}
				}
				if grp > c.captureCount {
					return &CompileError{
						Code:    CompileErrBadSubpatternReference,
						Offset:  n.nameOffset,
						Message: "reference to non-existent subpattern",
					}
				}
				if len(n.refName) == 1 || grp == 0 {
					n.condKind = condKindRAny
				} else {
					if err := c.chargeMemory(4); err != nil {
						return err
					}
					n.condKind = condKindRNumber
					n.groups = []uint32{grp}
				}
			}
		case condKindAssert:
			if err := c.validateBackrefs(n.condAssert, true); err != nil {
				return err
			}
		}
		if n.condKind == condKindNumber || n.condKind == condKindName || n.condKind == condKindRName {
			isDupCond := (n.condKind == condKindName || n.condKind == condKindRName) && len(n.groups) > 1
			for _, grp := range n.groups {
				if isDupCond {
					c.noteBackref(grp)
				} else if grp > c.topBackref {
					c.topBackref = grp
				}
			}
		}
		for _, ch := range n.children {
			if err := c.validateBackrefs(ch, inLookaround); err != nil {
				return err
			}
		}
		return nil
	}
	if n.kind == astLookaround && n.assertKind == assertScanSubstring {
		groups, err := c.resolveSCSItems(n.scsItems, false)
		if err != nil {
			return err
		}
		n.groups = groups
	}
	childInLookaround := inLookaround || n.kind == astLookaround
	for _, ch := range n.children {
		if err := c.validateBackrefs(ch, childInLookaround); err != nil {
			return err
		}
	}
	return nil
}

func (c *compilerState) resolveNumberedBackref(n *astNode) (uint32, error) {
	grp := n.groupNum
	errOff := n.openOffset
	if grp < 10 && c.smallRefOffsets[grp] >= 0 {
		errOff = c.smallRefOffsets[grp]
	}
	if grp > c.captureCount {
		return 0, &CompileError{
			Code:    CompileErrBadSubpatternReference,
			Offset:  errOff,
			Message: "reference to non-existent subpattern",
		}
	}
	return grp, nil
}

func (c *compilerState) resolveSubroutineTarget(n *astNode) (uint32, error) {
	if n.refName != "" {
		nums, ok := c.nameToGroups[n.refName]
		if !ok {
			return 0, &CompileError{
				Code:    CompileErrBadSubpatternReference,
				Offset:  n.openOffset,
				Message: "subroutine reference to non-existent named subpattern",
			}
		}
		return nums[0], nil
	}
	if n.groupNum > c.captureCount {
		return 0, &CompileError{
			Code:    CompileErrBadSubpatternReference,
			Offset:  n.openOffset,
			Message: "reference to non-existent subpattern",
		}
	}
	return n.groupNum, nil
}

// validateCondBranches checks DEFINE and conditional branch counts in
// post-order after lookbehind and backreference/subroutine/lookaround-\K
// validation, tracking compile_branch's branch-local error offset from the
// real-compile pass (lengthptr == NULL) in pcre2_compile.c.
func (c *compilerState) validateCondBranches(root *astNode) error {
	return c.validateCondRegex(root)
}

func (c *compilerState) validateCondRegex(n *astNode) error {
	if n == nil {
		return nil
	}
	if n.kind == astAlt {
		if err := c.chargeWork(1); err != nil {
			return err
		}
		for _, br := range n.children {
			if _, err := c.validateCondBranch(br, 0); err != nil {
				return err
			}
		}
		return nil
	}
	_, err := c.validateCondBranch(n, 0)
	return err
}

func (c *compilerState) validateCondBranch(n *astNode, branchOff int) (int, error) {
	if n == nil {
		return branchOff, nil
	}
	if err := c.chargeWork(1); err != nil {
		return branchOff, err
	}
	switch n.kind {
	case astConcat, astRepeat:
		for _, ch := range n.children {
			var err error
			branchOff, err = c.validateCondBranch(ch, branchOff)
			if err != nil {
				return branchOff, err
			}
		}
		return branchOff, nil
	case astBackref:
		if n.refName != "" {
			return n.openOffset, nil
		}
		if n.groupNum < 10 && c.smallRefOffsets[n.groupNum] >= 0 {
			return c.smallRefOffsets[n.groupNum], nil
		}
		return n.openOffset, nil
	case astSubroutine:
		return n.openOffset, nil
	case astCallout:
		if n.hasCalloutStr {
			return n.stringOffset - 1, nil
		}
		return branchOff, nil
	case astDefine:
		branchOff = n.nameOffset
		for _, ch := range n.children {
			if err := c.validateCondRegex(ch); err != nil {
				return branchOff, err
			}
		}
		if len(n.children) > 0 && n.children[0] != nil && n.children[0].kind == astAlt {
			return branchOff, &CompileError{
				Code:    CompileErrSubroutineMustBeSingle,
				Offset:  branchOff,
				Message: "DEFINE group contains more than one branch",
			}
		}
		return branchOff, nil
	case astCond:
		if n.condKind == condKindNumber {
			branchOff = n.nameOffset - 2
		}
		b0Off := 0
		if n.condCallout != nil && n.condCallout.hasCalloutStr {
			b0Off = n.condCallout.stringOffset - 1
		}
		if n.condAssert != nil {
			if err := c.validateCondRegex(n.condAssert); err != nil {
				return branchOff, err
			}
		}
		for i, ch := range n.children {
			initOff := 0
			if i == 0 {
				initOff = b0Off
			}
			if _, err := c.validateCondBranch(ch, initOff); err != nil {
				return branchOff, err
			}
		}
		if len(n.children) > 2 {
			return branchOff, &CompileError{
				Code:    CompileErrTooManyConditionBranches,
				Offset:  branchOff,
				Message: "conditional group contains more than two branches",
			}
		}
		return branchOff, nil
	default:
		for _, ch := range n.children {
			if err := c.validateCondRegex(ch); err != nil {
				return branchOff, err
			}
		}
		return branchOff, nil
	}
}

func (c *compilerState) noteBackref(grp uint32) {
	if grp < 32 {
		c.backrefMap |= 1 << grp
	} else {
		c.backrefMap |= 1
	}
	if grp > c.topBackref {
		c.topBackref = grp
	}
}

func (c *compilerState) resolveSCSItems(items []scsCaptureItem, sortGroups bool) ([]uint32, error) {
	if err := c.chargeMemory(mulUint64Sat(uint64(len(items)), 4)); err != nil {
		return nil, err
	}
	groups := make([]uint32, 0, len(items))
	seen := make(map[uint32]bool, len(items))
	for _, item := range items {
		if !item.isName {
			if item.num > c.captureCount {
				return nil, &CompileError{
					Code:    CompileErrBadSubpatternReference,
					Offset:  item.offset,
					Message: "reference to non-existent subpattern",
				}
			}
			if item.num > c.topBackref {
				c.topBackref = item.num
			}
			if !seen[item.num] {
				if len(groups) >= len(items) {
					if err := c.chargeMemory(4); err != nil {
						return nil, err
					}
				}
				seen[item.num] = true
				groups = append(groups, item.num)
			}
		} else {
			nums, ok := c.nameToGroups[item.name]
			if !ok {
				return nil, &CompileError{
					Code:    CompileErrBadSubpatternReference,
					Offset:  item.offset,
					Message: "reference to non-existent named subpattern",
				}
			}
			// Non-duplicated capture names in (*scs:...) and subroutine capture lists
			// ((?1:(...)) / (?&name:(...))) are lowered to META_CAPTURE_NUMBER in
			// compile_process_capture_list without going through the explicit-number
			// top_backref check, so only explicit numbers or (*scs:...) duplicate-name
			// table lookups update topBackref.
			anyUnseen := false
			for _, g := range nums {
				if err := c.chargeWork(1); err != nil {
					return nil, err
				}
				if !seen[g] {
					anyUnseen = true
					if len(groups) >= len(items) {
						if err := c.chargeMemory(4); err != nil {
							return nil, err
						}
					}
					seen[g] = true
					groups = append(groups, g)
				}
			}
			if !sortGroups && len(nums) > 1 && anyUnseen {
				for _, g := range nums {
					c.noteBackref(g)
				}
			}
		}
	}
	if sortGroups {
		slices.Sort(groups)
	}
	return groups, nil
}

const maxStudyMinLength = 65535

func (c *compilerState) computeMinLength(n *astNode) int {
	if n == nil {
		return 0
	}
	switch n.kind {
	case astEmpty, astAnchor, astLookaround, astBackslashK, astBackref, astDefine, astVerb, astSubroutine, astCallout:
		return 0
	case astByte, astAnyByte, astDot, astBSR, astProp, astUCPProp, astClass, astXClass, astExtUni:
		return 1
	case astChar:
		return c.minCharByteLen(n)
	case astConcat:
		sum := 0
		for _, ch := range n.children {
			sum += c.computeMinLength(ch)
			if sum > maxStudyMinLength {
				return maxStudyMinLength
			}
		}
		return sum
	case astAlt:
		if len(n.children) == 0 {
			return 0
		}
		best := c.computeMinLength(n.children[0])
		for i := 1; i < len(n.children); i++ {
			if m := c.computeMinLength(n.children[i]); m < best {
				best = m
			}
		}
		return best
	case astCond:
		if n.condKind == condKindTrue && len(n.children) >= 1 {
			return c.computeMinLength(n.children[0])
		}
		if n.condKind == condKindFalse {
			if len(n.children) == 2 {
				return c.computeMinLength(n.children[1])
			}
			return 0
		}
		if len(n.children) == 2 {
			return min(c.computeMinLength(n.children[0]), c.computeMinLength(n.children[1]))
		}
		return 0
	case astGroup, astScriptRun, astAtomic:
		if len(n.children) == 0 {
			return 0
		}
		return c.computeMinLength(n.children[0])
	case astRepeat:
		if n.min == 0 || len(n.children) == 0 {
			return 0
		}
		childMin := c.computeMinLength(n.children[0])
		if childMin == 0 {
			return 0
		}
		if int(n.min) >= maxStudyMinLength/childMin {
			return maxStudyMinLength
		}
		return int(n.min) * childMin
	default:
		return 0
	}
}

func (c *compilerState) byteHasTableCasePartner(b byte) bool {
	// NewTables enforces reciprocal 2-element case pairs for all valid *Tables,
	// so b has a distinct table case partner iff FlipCase(b) != b.
	return c.tables.FlipCase(b) != b
}

func (c *compilerState) forEachCasePartner(n *astNode, visit func(r rune)) {
	switch n.kind {
	case astByte:
		visit(rune(n.ch))
		if (n.flags & flagCaseless) != 0 {
			if partner := c.tables.FlipCase(n.ch); partner != n.ch {
				visit(rune(partner))
			}
		}
	case astChar:
		visit(n.chRune)
		if (n.flags & flagCaseless) != 0 {
			if n.chRune < 128 {
				b := byte(n.chRune)
				if partner := c.tables.FlipCase(b); partner != b {
					visit(rune(partner))
				}
			} else if oc := ucp.OtherCase(n.chRune); oc != n.chRune && ((c.effOpts&optUTF) != 0 || oc < 256) {
				visit(oc)
			}
		}
	}
}

func encodeRuneUTF8(buf []byte, r rune) int {
	if r >= 0xD800 && r <= 0xDFFF {
		buf[0] = 0xE0 | byte(r>>12)
		buf[1] = 0x80 | byte((r>>6)&0x3F)
		buf[2] = 0x80 | byte(r&0x3F)
		return 3
	}
	return utf8.EncodeRune(buf, r)
}

func runeLenUTF8(r rune) int {
	if r >= 0xD800 && r <= 0xDFFF {
		return 3
	}
	return utf8.RuneLen(r)
}

func (c *compilerState) minCharByteLen(n *astNode) int {
	if (c.effOpts & optUTF) == 0 {
		return 1
	}
	best := maxStudyMinLength
	c.forEachCasePartner(n, func(cand rune) {
		if l := runeLenUTF8(cand); l > 0 && l < best {
			best = l
		}
	})
	if best == maxStudyMinLength {
		return 1
	}
	return best
}

func (c *compilerState) canMatchEmpty(n *astNode) bool {
	return c.computeMinLength(n) == 0
}

type propAtom struct {
	op       dfaOp
	flag     bool // greedy for the base quantifier, or optional (min == 0) for a following item
	nChars   uint8
	propType uint16
	propData uint16
	classIdx uint32
	chars    [5]uint32
}

const (
	dfaFirstAutotabOp     = dfaOpNotDigit
	dfaLastAutotabLeftOp  = dfaOpExtUni
	dfaLastAutotabRightOp = dfaOpDollM
)

var dfaAutoPossTab = [17][21]uint8{
	// \D \d \S \s \W \w  . .+ \C \P \p \R \H \h \V \v \X \Z \z  $ $M
	{0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0}, // \D
	{1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 1, 1, 1}, // \d
	{0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 1, 1, 1}, // \S
	{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0}, // \s
	{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0}, // \W
	{0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 1, 1, 1}, // \w
	{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0}, // .
	{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0}, // .+
	{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0}, // \C
	{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // \P
	{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // \p
	{0, 1, 0, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0}, // \R
	{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0}, // \H
	{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 0, 0, 1, 0, 0, 1, 0, 0}, // \h
	{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 1, 0, 0}, // \V
	{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0}, // \v
	{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0}, // \X
}

// pcre2CalloutPropPossTab and pcre2CalloutPossPropsTab encode PCRE2 10.49's
// propposstab[0..12][0..12] and posspropstab[0..2][0..3] eligibility rules
// (pcre2_auto_possess.c:892-966) so auto-possessification when callouts are
// present accepts the exact intersection of PCRE2 10.49's table predicate and
// ucp.PropertiesDisjoint(..., utf).
var pcre2CalloutPropPossTab = [13][13]uint8{
	// LAMP GC  PC  SC  SCX ALNUM SPACE PXSPACE WORD CLIST UCNC BIDICL BOOL
	{3, 0, 0, 0, 0, 3, 1, 1, 0, 0, 0, 0, 0},     // PT_LAMP
	{0, 2, 4, 0, 0, 9, 10, 10, 11, 0, 0, 0, 0},  // PT_GC
	{0, 5, 2, 0, 0, 15, 16, 16, 17, 0, 0, 0, 0}, // PT_PC
	{0, 0, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0},     // PT_SC
	{0, 0, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0},     // PT_SCX
	{3, 6, 12, 0, 0, 3, 1, 1, 0, 0, 0, 0, 0},    // PT_ALNUM
	{1, 7, 13, 0, 0, 1, 3, 3, 1, 0, 0, 0, 0},    // PT_SPACE
	{1, 7, 13, 0, 0, 1, 3, 3, 1, 0, 0, 0, 0},    // PT_PXSPACE
	{0, 8, 14, 0, 0, 0, 1, 1, 3, 0, 0, 0, 0},    // PT_WORD
	{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},     // PT_CLIST
	{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0},     // PT_UCNC
	{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},     // PT_BIDICL
	{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},     // PT_BOOL
}

var pcre2CalloutPossPropsTab = [3][4]uint16{
	{ucp.UcpL, ucp.UcpN, ucp.UcpN, ucp.UcpNl},
	{ucp.UcpZ, ucp.UcpZ, ucp.UcpC, ucp.UcpCc},
	{ucp.UcpL, ucp.UcpN, ucp.UcpP, ucp.UcpPo},
}

func pcre2CatDisjoint(gc, pc uint16) bool {
	return int(pc) < len(ucp.GenType) && uint16(ucp.GenType[pc]) != gc
}

func pcre2AllowsCalloutPropPair(p1, d1 uint16, neg1 bool, p2, d2 uint16, neg2 bool) bool {
	if p1 >= 13 || p2 >= 13 {
		return false
	}
	same := neg1 == neg2
	lIsProp := !neg1
	rIsProp := !neg2
	switch n := pcre2CalloutPropPossTab[p1][p2]; n {
	case 0:
		return false
	case 1:
		return lIsProp && rIsProp
	case 2:
		return (d1 == d2) != same
	case 3:
		return !same
	case 4:
		return rIsProp && int(d2) < len(ucp.GenType) && pcre2CatDisjoint(d1, d2) == same
	case 5:
		return lIsProp && int(d1) < len(ucp.GenType) && pcre2CatDisjoint(d2, d1) == same
	case 6, 7, 8:
		p := pcre2CalloutPossPropsTab[n-6]
		return rIsProp && lIsProp == (d2 != p[0] && d2 != p[1] && (d2 != p[2] || !lIsProp))
	case 9, 10, 11:
		p := pcre2CalloutPossPropsTab[n-9]
		return lIsProp && rIsProp == (d1 != p[0] && d1 != p[1] && (d1 != p[2] || !rIsProp))
	case 12, 13, 14:
		p := pcre2CalloutPossPropsTab[n-12]
		return rIsProp && int(d2) < len(ucp.GenType) &&
			lIsProp == (pcre2CatDisjoint(p[0], d2) && pcre2CatDisjoint(p[1], d2) && (d2 != p[3] || !lIsProp))
	case 15, 16, 17:
		p := pcre2CalloutPossPropsTab[n-15]
		return lIsProp && int(d1) < len(ucp.GenType) &&
			rIsProp == (pcre2CatDisjoint(p[0], d1) && pcre2CatDisjoint(p[1], d1) && (d1 != p[3] || !rIsProp))
	default:
		return false
	}
}

func dfaCheckCharProp(c uint32, ptype, pdata uint16, negated bool) bool {
	if c > ucp.MaxCodePoint {
		return false
	}
	return ucp.MatchProperty(rune(c), ptype, pdata) == negated
}

func (c *compilerState) propDisjointFromCharOp(ptype, pdata uint16, propNegated bool, otherOp dfaOp, utf bool) bool {
	var cbitIdx int
	negatedTable := false
	switch otherOp {
	case dfaOpNotDigit:
		if utf {
			return false
		}
		cbitIdx = cbitDigit
		negatedTable = true
	case dfaOpDigit:
		cbitIdx = cbitDigit
	case dfaOpNotWhitespace:
		if utf {
			return false
		}
		cbitIdx = cbitSpace
		negatedTable = true
	case dfaOpWhitespace:
		cbitIdx = cbitSpace
	case dfaOpNotWordchar:
		if utf {
			return false
		}
		cbitIdx = cbitWord
		negatedTable = true
	case dfaOpWordchar:
		cbitIdx = cbitWord
	case dfaOpHSpace:
		return ucp.HSpaceDisjointFromProp(ptype, pdata, propNegated, utf)
	case dfaOpVSpace:
		return ucp.VSpaceDisjointFromProp(ptype, pdata, propNegated, utf)
	default:
		return false
	}

	var propBM [32]byte
	ucp.OrLatin1PropertyBitmap(&propBM, ptype, pdata, propNegated)
	tblBM := c.tables.cbitsBitmap(cbitIdx)
	if negatedTable {
		for i := 0; i < 32; i++ {
			if (propBM[i] & ^tblBM[i]) != 0 {
				return false
			}
		}
		return true
	}
	for i := 0; i < 32; i++ {
		if (propBM[i] & tblBM[i]) != 0 {
			return false
		}
	}
	return true
}

func (c *compilerState) fillCharPropAtom(op dfaOp, chr uint32, caseless, utf, ucpMode bool, out *propAtom) {
	*out = propAtom{op: op, nChars: 1}
	out.chars[0] = chr
	if !caseless {
		return
	}
	var other uint32
	if chr < 128 || (chr < 256 && !utf && !ucpMode) {
		other = uint32(c.tables.FlipCase(byte(chr)))
	} else {
		other = uint32(ucp.OtherCase(rune(chr)))
	}
	if chr != other {
		out.chars[1] = other
		out.nChars = 2
	}
}

func fillClistPropAtom(negated bool, caseset uint32, out *propAtom) {
	set := ucp.CaselessSet(caseset)
	if len(set) > len(out.chars) {
		op := dfaOpProp
		if negated {
			op = dfaOpNotProp
		}
		*out = propAtom{op: op, propType: ucp.PTClist, propData: uint16(caseset)}
		return
	}
	op := dfaOpChar
	if negated {
		op = dfaOpNot
	}
	*out = propAtom{op: op, nChars: uint8(len(set))}
	copy(out.chars[:], set)
}

func (c *compilerState) astChrPropertyAtom(n *astNode, utf, ucpMode bool, out *propAtom) bool {
	if n == nil {
		return false
	}
	switch n.kind {
	case astByte:
		c.fillCharPropAtom(dfaOpChar, uint32(n.ch), (n.flags&flagCaseless) != 0, utf, ucpMode, out)
		return true

	case astChar:
		c.fillCharPropAtom(dfaOpChar, uint32(n.chRune), (n.flags&flagCaseless) != 0, utf, ucpMode, out)
		return true

	case astAnyByte:
		if utf {
			return false
		}
		*out = propAtom{op: dfaOpAllAny}
		return true

	case astDot:
		if (n.flags & flagDotAll) != 0 {
			*out = propAtom{op: dfaOpAllAny}
		} else {
			*out = propAtom{op: dfaOpAny}
		}
		return true

	case astBSR:
		*out = propAtom{op: dfaOpAnyNL}
		return true

	case astExtUni:
		*out = propAtom{op: dfaOpExtUni}
		return true

	case astProp:
		neg := (n.flags & flagNegated) != 0
		var op dfaOp
		switch n.prop {
		case propDigit:
			if neg {
				op = dfaOpNotDigit
			} else {
				op = dfaOpDigit
			}
		case propSpace:
			if neg {
				op = dfaOpNotWhitespace
			} else {
				op = dfaOpWhitespace
			}
		case propWord:
			if neg {
				op = dfaOpNotWordchar
			} else {
				op = dfaOpWordchar
			}
		case propHSpace:
			if neg {
				op = dfaOpNotHSpace
			} else {
				op = dfaOpHSpace
			}
		case propVSpace:
			if neg {
				op = dfaOpNotVSpace
			} else {
				op = dfaOpVSpace
			}
		default:
			return false
		}
		*out = propAtom{op: op}
		return true

	case astUCPProp:
		neg := (n.flags & flagNegated) != 0
		if n.prop == ucp.PTClist {
			fillClistPropAtom(neg, uint32(n.propVal), out)
			return true
		}
		op := dfaOpProp
		if neg {
			op = dfaOpNotProp
		}
		*out = propAtom{op: op, propType: n.prop, propData: n.propVal}
		return true

	case astClass, astXClass:
		if n.hasSingleChar {
			r := n.singleChar
			caseless := n.singleCharCaseless
			var caseset uint32
			if (utf || ucpMode) && caseless {
				caseset = lookupCaseset(r, n.singleCharTurkish, n.singleCharRestrict)
			}
			if caseset != 0 {
				fillClistPropAtom(n.singleCharNeg, caseset, out)
				return true
			}
			op := dfaOpChar
			if n.singleCharNeg {
				op = dfaOpNot
			}
			c.fillCharPropAtom(op, uint32(r), caseless, utf, ucpMode, out)
			return true
		}
		if n.kind == astClass {
			bits := &c.classes[n.classIdx]
			allFF := true
			for _, v := range bits {
				if v != 0xFF {
					allFF = false
					break
				}
			}
			if allFF && (!utf || (n.flags&flagNegated) != 0) {
				*out = propAtom{op: dfaOpAllAny}
				return true
			}
			op := dfaOpClass
			if (n.flags & flagNegated) != 0 {
				op = dfaOpNClass
			}
			*out = propAtom{op: op, classIdx: n.classIdx}
			return true
		}
		xc := &c.xclasses[n.classIdx]
		op := dfaOpXClass
		if len(xc.rpn) > 1 || (len(xc.rpn) == 1 && xc.rpn[0].kind != eclassOpLeaf) {
			op = dfaOpEClass
		}
		*out = propAtom{op: op, classIdx: n.classIdx}
		return true

	case astAnchor:
		switch n.anchor {
		case anchorEOS:
			*out = propAtom{op: dfaOpEOD}
			return true
		case anchorEODN:
			*out = propAtom{op: dfaOpEODN}
			return true
		case anchorEOL:
			if (n.flags & flagMultiline) != 0 {
				*out = propAtom{op: dfaOpDollM}
			} else {
				*out = propAtom{op: dfaOpDoll}
			}
			return true
		}
	}
	return false
}

// compareSinglePropAtoms compares a repeated item's property atom (base)
// against one following item's property atom (next), returning (disjoint, stop)
// where stop is true when disjoint is true and !next.flag.
func (c *compilerState) compareSinglePropAtoms(base, next *propAtom, utf, ucpMode bool) (bool, bool) {
	var chrAtom, otherAtom *propAtom

	if base.op == dfaOpChar {
		chrAtom = base
		otherAtom = next
	} else if next.op == dfaOpChar {
		chrAtom = next
		otherAtom = base
	} else if base.op == dfaOpClass || next.op == dfaOpClass ||
		(!utf && (base.op == dfaOpNClass || next.op == dfaOpNClass)) {
		var set1 [32]byte
		if base.op == dfaOpClass || (!utf && base.op == dfaOpNClass) {
			set1 = c.classes[base.classIdx]
			otherAtom = next
		} else {
			set1 = c.classes[next.classIdx]
			otherAtom = base
		}

		var set2 [32]byte
		invertBits := false
		switch otherAtom.op {
		case dfaOpClass, dfaOpNClass:
			set2 = c.classes[otherAtom.classIdx]
		case dfaOpXClass:
			xc := &c.xclasses[otherAtom.classIdx]
			if len(xc.leaves) != 1 || len(xc.leaves[0].props) != 0 {
				return false, false
			}
			hasMap := false
			for _, v := range xc.bitset {
				if v != 0 {
					hasMap = true
					break
				}
			}
			if !hasMap {
				if !next.flag {
					return !xc.leaves[0].negated, true
				}
				return true, false
			}
			set2 = xc.bitset
		case dfaOpNotDigit:
			invertBits = true
			fallthrough
		case dfaOpDigit:
			set2 = *c.tables.cbitsBitmap(cbitDigit)
		case dfaOpNotWhitespace:
			invertBits = true
			fallthrough
		case dfaOpWhitespace:
			set2 = *c.tables.cbitsBitmap(cbitSpace)
		case dfaOpNotWordchar:
			invertBits = true
			fallthrough
		case dfaOpWordchar:
			set2 = *c.tables.cbitsBitmap(cbitWord)
		case dfaOpProp, dfaOpNotProp:
			if c.hasCallout {
				return false, false
			}
			ucp.OrLatin1PropertyBitmap(&set2, otherAtom.propType, otherAtom.propData, otherAtom.op == dfaOpNotProp)
		default:
			return false, false
		}

		if invertBits {
			for i := 0; i < 32; i++ {
				if (set1[i] & ^set2[i]) != 0 {
					return false, false
				}
			}
		} else {
			for i := 0; i < 32; i++ {
				if (set1[i] & set2[i]) != 0 {
					return false, false
				}
			}
		}
		return true, !next.flag
	} else {
		leftOp := base.op
		rightOp := next.op
		accepted := false
		lProp := leftOp == dfaOpProp || leftOp == dfaOpNotProp
		rProp := rightOp == dfaOpProp || rightOp == dfaOpNotProp
		if lProp && rProp {
			p1, d1, neg1 := base.propType, base.propData, leftOp == dfaOpNotProp
			p2, d2, neg2 := next.propType, next.propData, rightOp == dfaOpNotProp
			if c.hasCallout {
				accepted = pcre2AllowsCalloutPropPair(p1, d1, neg1, p2, d2, neg2) &&
					ucp.PropertiesDisjoint(p1, d1, neg1, p2, d2, neg2, utf)
			} else {
				accepted = ucp.PropertiesDisjoint(p1, d1, neg1, p2, d2, neg2, utf)
			}
		} else if lProp {
			if rightOp == dfaOpEOD {
				accepted = true
			} else if !c.hasCallout {
				accepted = c.propDisjointFromCharOp(base.propType, base.propData, leftOp == dfaOpNotProp, rightOp, utf)
			}
		} else if rProp {
			if !c.hasCallout {
				accepted = c.propDisjointFromCharOp(next.propType, next.propData, rightOp == dfaOpNotProp, leftOp, utf)
			}
		} else {
			accepted = leftOp >= dfaFirstAutotabOp && leftOp <= dfaLastAutotabLeftOp &&
				rightOp >= dfaFirstAutotabOp && rightOp <= dfaLastAutotabRightOp &&
				dfaAutoPossTab[leftOp-dfaFirstAutotabOp][rightOp-dfaFirstAutotabOp] != 0
		}
		if !accepted {
			return false, false
		}
		return true, !next.flag
	}

	for _, chr := range chrAtom.chars[:chrAtom.nChars] {
		switch otherAtom.op {
		case dfaOpChar:
			for _, ochr := range otherAtom.chars[:otherAtom.nChars] {
				if chr == ochr {
					return false, false
				}
			}
		case dfaOpNot:
			found := false
			for _, ochr := range otherAtom.chars[:otherAtom.nChars] {
				if chr == ochr {
					found = true
					break
				}
			}
			if !found {
				return false, false
			}
		case dfaOpDigit:
			if chr < 256 && (c.tables.rawProps(byte(chr))&charDigit) != 0 {
				return false, false
			}
		case dfaOpNotDigit:
			if chr > 255 || (c.tables.rawProps(byte(chr))&charDigit) == 0 {
				return false, false
			}
		case dfaOpWhitespace:
			if chr < 256 && (c.tables.rawProps(byte(chr))&charSpace) != 0 {
				return false, false
			}
		case dfaOpNotWhitespace:
			if chr > 255 || (c.tables.rawProps(byte(chr))&charSpace) == 0 {
				return false, false
			}
		case dfaOpWordchar:
			if chr < 256 && (c.tables.rawProps(byte(chr))&charWord) != 0 {
				return false, false
			}
		case dfaOpNotWordchar:
			if chr > 255 || (c.tables.rawProps(byte(chr))&charWord) == 0 {
				return false, false
			}
		case dfaOpHSpace:
			if ucp.IsHSpace(rune(chr)) {
				return false, false
			}
		case dfaOpNotHSpace:
			if !ucp.IsHSpace(rune(chr)) {
				return false, false
			}
		case dfaOpAnyNL, dfaOpVSpace:
			if ucp.IsVSpace(rune(chr)) {
				return false, false
			}
		case dfaOpNotVSpace:
			if !ucp.IsVSpace(rune(chr)) {
				return false, false
			}
		case dfaOpDoll, dfaOpEODN:
			if ucp.IsVSpace(rune(chr)) {
				return false, false
			}
		case dfaOpEOD:
			// Can always possessify before \z.
		case dfaOpProp, dfaOpNotProp:
			if c.hasCallout && otherAtom.propType > ucp.PTClist {
				return false, false
			}
			if !dfaCheckCharProp(chr, otherAtom.propType, otherAtom.propData, otherAtom.op == dfaOpNotProp) {
				return false, false
			}
		case dfaOpNClass:
			if chr > 255 {
				return false, false
			}
			bits := &c.classes[otherAtom.classIdx]
			if (bits[chr>>3] & (1 << (chr & 7))) != 0 {
				return false, false
			}
		case dfaOpClass:
			if chr <= 255 {
				bits := &c.classes[otherAtom.classIdx]
				if (bits[chr>>3] & (1 << (chr & 7))) != 0 {
					return false, false
				}
			}
		case dfaOpXClass, dfaOpEClass:
			xc := &c.xclasses[otherAtom.classIdx]
			if xc.matches(rune(chr)) {
				return false, false
			}
		default:
			return false, false
		}
	}

	return true, !next.flag
}

type autoPossessFrameKind uint8

const (
	apFrameEnd autoPossessFrameKind = iota
	apFrameKet
	apFrameScriptRunKet
	apFrameAssertOrOnceKet
	apFrameSeq
)

type autoPossessFrame struct {
	kind   autoPossessFrameKind
	single *astNode
	items  []*astNode
	next   *autoPossessFrame
}

var (
	apEndFrame             = autoPossessFrame{kind: apFrameEnd}
	apAssertOrOnceKetFrame = autoPossessFrame{kind: apFrameAssertOrOnceKet}
)

func (c *compilerState) compareASTGroupBody(body *astNode, endCont *autoPossessFrame, base *propAtom, utf, ucpMode bool, recLimit *int) (bool, error) {
	if body == nil || body.kind == astEmpty {
		return c.compareASTCont(endCont, base, true, utf, ucpMode, recLimit)
	}
	if body.kind == astAlt {
		if len(body.children) == 0 {
			return c.compareASTCont(endCont, base, true, utf, ucpMode, recLimit)
		}
		for _, br := range body.children {
			branchCont := endCont
			if br != nil && br.kind != astEmpty {
				branchCont = c.newAPFrame(autoPossessFrame{kind: apFrameSeq, single: br, next: endCont})
			}
			ok, err := c.compareASTCont(branchCont, base, true, utf, ucpMode, recLimit)
			if err != nil || !ok {
				return false, err
			}
		}
		return true, nil
	}
	return c.compareASTCont(c.newAPFrame(autoPossessFrame{kind: apFrameSeq, single: body, next: endCont}), base, true, utf, ucpMode, recLimit)
}

func (c *compilerState) compareASTCont(cont *autoPossessFrame, base *propAtom, enteredAGroup, utf, ucpMode bool, recLimit *int) (bool, error) {
	*recLimit--
	if *recLimit <= 0 {
		return false, nil
	}
	if err := c.chargeWork(1); err != nil {
		return false, err
	}

	for cont != nil {
		switch cont.kind {
		case apFrameEnd:
			return base.flag, nil

		case apFrameKet:
			if !base.flag {
				return false, nil
			}
			cont = cont.next
			continue

		case apFrameScriptRunKet:
			if !base.flag {
				return false, nil
			}
			if base.op != dfaOpChar && base.op != dfaOpChari {
				return false, nil
			}
			cont = cont.next
			continue

		case apFrameAssertOrOnceKet:
			if !base.flag {
				return false, nil
			}
			return !enteredAGroup, nil

		case apFrameSeq:
			if cont.single == nil && len(cont.items) == 0 {
				cont = cont.next
				continue
			}
			if err := c.chargeWork(1); err != nil {
				return false, err
			}
			var nd *astNode
			var restCont *autoPossessFrame
			if cont.single != nil {
				nd = cont.single
				restCont = cont.next
			} else {
				nd = cont.items[0]
				if len(cont.items) > 1 {
					restCont = c.newAPFrame(autoPossessFrame{kind: apFrameSeq, items: cont.items[1:], next: cont.next})
				} else {
					restCont = cont.next
				}
			}

			if nd == nil || nd.kind == astEmpty || nd.kind == astCallout {
				cont = restCont
				continue
			}

			if nd.kind == astConcat {
				if len(nd.children) == 0 {
					cont = restCont
				} else {
					cont = c.newAPFrame(autoPossessFrame{kind: apFrameSeq, items: nd.children, next: restCont})
				}
				continue
			}

			if nd.kind == astAlt {
				if len(nd.children) == 0 {
					cont = restCont
					continue
				}
				for _, br := range nd.children {
					branchCont := restCont
					if br != nil && br.kind != astEmpty {
						branchCont = c.newAPFrame(autoPossessFrame{kind: apFrameSeq, single: br, next: restCont})
					}
					ok, err := c.compareASTCont(branchCont, base, enteredAGroup, utf, ucpMode, recLimit)
					if err != nil || !ok {
						return false, err
					}
				}
				return true, nil
			}

			if nd.kind == astGroup || nd.kind == astAtomic {
				var endFrame *autoPossessFrame
				if nd.kind == astAtomic {
					endFrame = &apAssertOrOnceKetFrame
				} else if !(nd.groupNum > 0 && c.hasSubroutine) {
					endFrame = c.newAPFrame(autoPossessFrame{kind: apFrameKet, next: restCont})
				}
				var body *astNode
				if len(nd.children) > 0 {
					body = nd.children[0]
				}
				return c.compareASTGroupBody(body, endFrame, base, utf, ucpMode, recLimit)
			}

			if nd.kind == astRepeat {
				if nd.max == 0 || len(nd.children) == 0 {
					return false, nil
				}
				sub := nd.children[0]
				var next propAtom
				if c.astChrPropertyAtom(sub, utf, ucpMode, &next) {
					next.flag = nd.min == 0
					disjoint, stop := c.compareSinglePropAtoms(base, &next, utf, ucpMode)
					if !disjoint {
						return false, nil
					}
					if stop {
						return true, nil
					}
					cont = restCont
					continue
				}
				if sub != nil && (sub.kind == astGroup || sub.kind == astAtomic) {
					if nd.min == 0 {
						if nd.poss {
							return false, nil
						}
						ok, err := c.compareASTCont(restCont, base, enteredAGroup, utf, ucpMode, recLimit)
						if err != nil || !ok {
							return false, err
						}
						var endFrame *autoPossessFrame
						if sub.kind == astAtomic {
							endFrame = &apAssertOrOnceKetFrame
						} else if !(sub.groupNum > 0 && c.hasSubroutine) && nd.max != unboundedRepeat {
							endFrame = c.newAPFrame(autoPossessFrame{kind: apFrameKet, next: restCont})
						}
						var body *astNode
						if len(sub.children) > 0 {
							body = sub.children[0]
						}
						return c.compareASTGroupBody(body, endFrame, base, utf, ucpMode, recLimit)
					}
					if nd.poss && nd.min == 1 && nd.max == unboundedRepeat {
						return false, nil
					}
					var endFrame *autoPossessFrame
					if sub.kind == astAtomic || nd.poss {
						endFrame = &apAssertOrOnceKetFrame
					} else if !(sub.groupNum > 0 && c.hasSubroutine) && nd.max != unboundedRepeat {
						endFrame = c.newAPFrame(autoPossessFrame{kind: apFrameKet, next: restCont})
					}
					var body *astNode
					if len(sub.children) > 0 {
						body = sub.children[0]
					}
					return c.compareASTGroupBody(body, endFrame, base, utf, ucpMode, recLimit)
				}
				return false, nil
			}

			var next propAtom
			if !c.astChrPropertyAtom(nd, utf, ucpMode, &next) {
				return false, nil
			}
			disjoint, stop := c.compareSinglePropAtoms(base, &next, utf, ucpMode)
			if !disjoint {
				return false, nil
			}
			if stop {
				return true, nil
			}
			cont = restCont
		}
	}
	return false, nil
}

// autoPossessify rewrites greedy and lazy single-item quantifiers into possessive
// equivalents whenever the quantified subexpression cannot match the starter set
// of the following required expression or reaches a greedy end-of-scope boundary
// (REQ-compile-auto-possessification).
func (c *compilerState) autoPossessify(root *astNode) error {
	return c.autoPossessifyAST(root, &apEndFrame)
}

func (c *compilerState) autoPossessifyAST(n *astNode, cont *autoPossessFrame) error {
	if n == nil {
		return nil
	}
	if err := c.chargeWork(1); err != nil {
		return err
	}
	savedEntryAP := c.apSlab

	switch n.kind {
	case astConcat:
		for i, ch := range n.children {
			savedAP := c.apSlab
			var childCont *autoPossessFrame
			if i+1 < len(n.children) {
				childCont = c.newAPFrame(autoPossessFrame{kind: apFrameSeq, items: n.children[i+1:], next: cont})
			} else {
				childCont = cont
			}
			err := c.autoPossessifyAST(ch, childCont)
			c.restoreAPSlab(savedAP)
			if err != nil {
				return err
			}
		}

	case astGroup:
		if len(n.children) > 0 {
			if n.groupNum > 0 && c.hasSubroutine {
				return c.autoPossessifyAST(n.children[0], nil)
			}
			err := c.autoPossessifyAST(n.children[0], c.newAPFrame(autoPossessFrame{kind: apFrameKet, next: cont}))
			c.restoreAPSlab(savedEntryAP)
			return err
		}

	case astScriptRun:
		if len(n.children) > 0 {
			if (n.flags & flagPossessive) != 0 {
				return c.autoPossessifyAST(n.children[0], &apAssertOrOnceKetFrame)
			}
			err := c.autoPossessifyAST(n.children[0], c.newAPFrame(autoPossessFrame{kind: apFrameScriptRunKet, next: cont}))
			c.restoreAPSlab(savedEntryAP)
			return err
		}

	case astAtomic:
		if len(n.children) > 0 {
			return c.autoPossessifyAST(n.children[0], &apAssertOrOnceKetFrame)
		}

	case astLookaround:
		if len(n.children) > 0 {
			var innerCont *autoPossessFrame
			switch n.assertKind {
			case assertPositiveLookahead, assertNegativeLookahead:
				innerCont = &apAssertOrOnceKetFrame
			case assertPositiveLookbehind, assertNegativeLookbehind:
				fixed := len(n.branchMin) == len(n.branchMax)
				for i := 0; fixed && i < len(n.branchMin); i++ {
					if n.branchMin[i] != n.branchMax[i] {
						fixed = false
					}
				}
				if fixed {
					innerCont = &apAssertOrOnceKetFrame
				}
			}
			return c.autoPossessifyAST(n.children[0], innerCont)
		}

	case astDefine:
		if len(n.children) > 0 {
			err := c.autoPossessifyAST(n.children[0], c.newAPFrame(autoPossessFrame{kind: apFrameKet, next: cont}))
			c.restoreAPSlab(savedEntryAP)
			return err
		}

	case astCond:
		if n.condAssert != nil {
			if err := c.autoPossessifyAST(n.condAssert, nil); err != nil {
				return err
			}
		}
		ketCont := c.newAPFrame(autoPossessFrame{kind: apFrameKet, next: cont})
		for _, br := range n.children {
			if err := c.autoPossessifyAST(br, ketCont); err != nil {
				return err
			}
		}
		c.restoreAPSlab(savedEntryAP)

	case astAlt:
		for _, br := range n.children {
			if err := c.autoPossessifyAST(br, cont); err != nil {
				return err
			}
		}

	case astRepeat:
		if len(n.children) == 0 {
			return nil
		}
		child := n.children[0]
		if err := c.autoPossessifyRepeatChild(n, child, cont); err != nil {
			return err
		}
		if !n.poss && n.max > n.min && cont != nil {
			utf := (c.effOpts & optUTF) != 0
			ucpMode := (c.effOpts & optUCP) != 0
			var base propAtom
			if c.astChrPropertyAtom(child, utf, ucpMode, &base) {
				base.flag = !n.lazy
				recLimit := 1000
				savedAP := c.apSlab
				ok, err := c.compareASTCont(cont, &base, false, utf, ucpMode, &recLimit)
				c.restoreAPSlab(savedAP)
				if err != nil {
					return err
				}
				if ok {
					n.poss = true
					n.lazy = false
					c.autoPossessedCount++
				}
			}
		}
	}
	return nil
}

func isGroupLikeRepeatChild(n *astNode) bool {
	if n == nil {
		return false
	}
	switch n.kind {
	case astGroup, astAtomic, astScriptRun:
		return true
	case astCond:
		return !isIgnoredFalseCondRepeat(n)
	default:
		return false
	}
}

func (c *compilerState) cloneASTSubtree(src *astNode) (*astNode, error) {
	if src == nil {
		return nil, nil
	}
	if err := c.chargeWork(1); err != nil {
		return nil, err
	}
	mem := addUint64Sat(astNodeBytes, mulUint64Sat(uint64(len(src.children)), wordBytes))
	if err := c.chargeMemory(mem); err != nil {
		return nil, err
	}
	if src.kind == astCallout {
		if _, err := c.registerCallout(src); err != nil {
			return nil, err
		}
	}
	dst := c.allocASTNode()
	*dst = *src
	dst.repCopies = nil
	if src.condAssert != nil {
		ca, err := c.cloneASTSubtree(src.condAssert)
		if err != nil {
			return nil, err
		}
		dst.condAssert = ca
	}
	if src.condCallout != nil {
		cc, err := c.cloneASTSubtree(src.condCallout)
		if err != nil {
			return nil, err
		}
		dst.condCallout = cc
	}
	if len(src.children) > 0 {
		kids := c.allocChildSlice(len(src.children))
		for i, ch := range src.children {
			clonedCh, err := c.cloneASTSubtree(ch)
			if err != nil {
				return nil, err
			}
			kids[i] = clonedCh
		}
		dst.children = kids
	}
	return dst, nil
}

func astPossessEqual(a, b *astNode) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if a.poss != b.poss || a.lazy != b.lazy || (a.repCopies == nil) != (b.repCopies == nil) {
		return false
	}
	if a.repCopies != nil {
		ra, rb := a.repCopies, b.repCopies
		if !astPossessEqual(ra.earlyChild, rb.earlyChild) ||
			!astPossessEqual(ra.preTailChild, rb.preTailChild) ||
			!astPossessEqual(ra.tailChild, rb.tailChild) ||
			!astPossessEqual(ra.mandChild, rb.mandChild) ||
			!astPossessEqual(ra.optChild, rb.optChild) ||
			!astPossessEqual(ra.finalChild, rb.finalChild) {
			return false
		}
	}
	if !astPossessEqual(a.condAssert, b.condAssert) || len(a.children) != len(b.children) {
		return false
	}
	for i := range a.children {
		if !astPossessEqual(a.children[i], b.children[i]) {
			return false
		}
	}
	return true
}

func (c *compilerState) autoPossessifySingleCopyRepeatChild(child *astNode, repMin, repMax uint32, poss bool, cont *autoPossessFrame) error {
	if isIgnoredFalseCondRepeat(child) {
		return c.autoPossessifyAST(child, cont)
	}
	if repMax == 0 {
		return c.autoPossessifyAST(child, nil)
	}
	if repMax == 1 {
		innerCont := cont
		if poss {
			innerCont = &apAssertOrOnceKetFrame
		}
		return c.autoPossessifyAST(child, innerCont)
	}
	if repMax == unboundedRepeat && repMin <= 1 {
		savedAP := c.apSlab
		switch child.kind {
		case astGroup, astCond:
			if poss {
				return c.autoPossessifyAST(child, cont)
			}
			return c.autoPossessifyAST(child, nil)
		case astAtomic:
			if len(child.children) == 0 {
				return nil
			}
			if poss {
				err := c.autoPossessifyAST(child.children[0], c.newAPFrame(autoPossessFrame{kind: apFrameKet, next: cont}))
				c.restoreAPSlab(savedAP)
				return err
			}
			return c.autoPossessifyAST(child.children[0], nil)
		case astScriptRun:
			if len(child.children) == 0 {
				return nil
			}
			if (child.flags & flagPossessive) != 0 {
				return c.autoPossessifyAST(child.children[0], &apAssertOrOnceKetFrame)
			}
			return c.autoPossessifyAST(child.children[0], nil)
		default:
			return c.autoPossessifyAST(child, nil)
		}
	}
	return c.autoPossessifyAST(child, nil)
}

func (c *compilerState) autoPossessifyRepeatChild(n *astNode, child *astNode, cont *autoPossessFrame) error {
	if isIgnoredFalseCondRepeat(child) || n.max <= 1 || (n.max == unboundedRepeat && n.min <= 1) {
		return c.autoPossessifySingleCopyRepeatChild(child, n.min, n.max, n.poss, cont)
	}
	if !c.hasCallout || !isGroupLikeRepeatChild(child) {
		return c.autoPossessifyAST(child, nil)
	}

	// Multi-copy group repeat with callouts active: PCRE2 expands mandatory,
	// optional, and final copies before running pcre2_auto_possess, so inner
	// quantifiers at the tail of each copy observe their position-specific
	// continuation while keeping AST size O(|child|) independent of min/max.
	rawSnap, err := c.cloneASTSubtree(child)
	if err != nil {
		return err
	}
	var rawSnapKids [1]*astNode
	rawSnapKids[0] = rawSnap

	outerEnd := cont
	if n.poss {
		outerEnd = &apAssertOrOnceKetFrame
	}
	savedAP := c.apSlab

	if n.max == unboundedRepeat {
		tailChild, err := c.cloneASTSubtree(rawSnap)
		if err != nil {
			return err
		}
		var earlyChild, preTailChild *astNode
		if n.min >= 3 {
			earlyChild = child
			preTailChild, err = c.cloneASTSubtree(rawSnap)
			if err != nil {
				return err
			}
			earlyCont := c.newAPFrame(autoPossessFrame{kind: apFrameSeq, single: rawSnap, next: outerEnd})
			if err := c.autoPossessifyAST(earlyChild, earlyCont); err != nil {
				c.restoreAPSlab(savedAP)
				return err
			}
		} else {
			preTailChild = child
		}

		tailStub := astNode{
			kind:     astRepeat,
			min:      1,
			max:      unboundedRepeat,
			lazy:     n.lazy && !n.poss,
			poss:     n.poss,
			children: rawSnapKids[:],
		}
		preTailCont := c.newAPFrame(autoPossessFrame{kind: apFrameSeq, single: &tailStub, next: outerEnd})
		if err := c.autoPossessifyAST(preTailChild, preTailCont); err != nil {
			c.restoreAPSlab(savedAP)
			return err
		}
		c.restoreAPSlab(savedAP)

		if err := c.autoPossessifySingleCopyRepeatChild(tailChild, 1, unboundedRepeat, n.poss, outerEnd); err != nil {
			return err
		}
		if !astPossessEqual(preTailChild, tailChild) || (n.min >= 3 && !astPossessEqual(earlyChild, preTailChild)) {
			if err := c.chargeMemory(bytesPerRepeatCopies); err != nil {
				return err
			}
			n.repCopies = &repeatCopies{
				earlyChild:   earlyChild,
				preTailChild: preTailChild,
				tailChild:    tailChild,
			}
		}
		return nil
	}

	finalChild, err := c.cloneASTSubtree(rawSnap)
	if err != nil {
		return err
	}
	if n.min == n.max {
		mandChild := child
		mandCont := c.newAPFrame(autoPossessFrame{kind: apFrameSeq, single: rawSnap, next: outerEnd})
		err = c.autoPossessifyAST(mandChild, mandCont)
		c.restoreAPSlab(savedAP)
		if err != nil {
			return err
		}
		if err := c.autoPossessifyAST(finalChild, outerEnd); err != nil {
			return err
		}
		if !astPossessEqual(mandChild, finalChild) {
			if err := c.chargeMemory(bytesPerRepeatCopies); err != nil {
				return err
			}
			n.repCopies = &repeatCopies{
				mandChild:  mandChild,
				finalChild: finalChild,
			}
		}
		return nil
	}

	var mandChild, optChild *astNode
	if n.min >= 2 {
		mandChild = child
		optChild, err = c.cloneASTSubtree(rawSnap)
		if err != nil {
			return err
		}
		mandCont := c.newAPFrame(autoPossessFrame{kind: apFrameSeq, single: rawSnap, next: outerEnd})
		if err := c.autoPossessifyAST(mandChild, mandCont); err != nil {
			c.restoreAPSlab(savedAP)
			return err
		}
	} else {
		optChild = child
	}

	optStub := astNode{
		kind:     astRepeat,
		min:      0,
		max:      1,
		lazy:     n.lazy && !n.poss,
		poss:     false,
		children: rawSnapKids[:],
	}
	optCont := c.newAPFrame(autoPossessFrame{kind: apFrameSeq, single: &optStub, next: outerEnd})
	err = c.autoPossessifyAST(optChild, optCont)
	c.restoreAPSlab(savedAP)
	if err != nil {
		return err
	}
	if err := c.autoPossessifyAST(finalChild, outerEnd); err != nil {
		return err
	}
	if !astPossessEqual(optChild, finalChild) || (n.min >= 2 && !astPossessEqual(mandChild, optChild)) {
		if err := c.chargeMemory(bytesPerRepeatCopies); err != nil {
			return err
		}
		n.repCopies = &repeatCopies{
			mandChild:  mandChild,
			optChild:   optChild,
			finalChild: finalChild,
		}
	}
	return nil
}

// analyzeStudy derives candidate-acceleration and structural metadata for the
// compiled pattern unless disabled by optNoStartOptimize (REQ-compile-study-analysis).
func (c *compilerState) analyzeStudy(root *astNode, minLen int, dfaProg *dfaProgram, out *studySummary) error {
	if err := c.chargeWork(1); err != nil {
		return err
	}
	var isAnchored, hasDotStar bool
	if dfaProg != nil {
		isAnchored = dfaProg.isAnchored
		hasDotStar = dfaProg.hasDotStarAnchor
	}
	if (c.effOpts & optAnchored) != 0 {
		isAnchored = true
	}
	if (c.effOpts & optNoStartOptimize) != 0 {
		out.studied = false
		out.isAnchored = isAnchored
		out.hasDotStarAnchor = hasDotStar
		return nil
	}

	studyMinLen := minLen
	if dfaProg != nil {
		out.isStartLine = !isAnchored && dfaProg.isStartLine
		out.hasFirstCU = dfaProg.hasFirstCU
		out.firstCU = dfaProg.firstCU
		out.firstCU2 = dfaProg.firstCU2
		out.hasReqCU = dfaProg.hasReqCU
		out.reqCU = dfaProg.reqCU
		out.reqCU2 = dfaProg.reqCU2
		out.hasStartBits = dfaProg.hasStartBits
		out.startBitsCount = dfaProg.startBitsCount
		out.startBitsBytes = dfaProg.startBitsBytes
		out.startBits = dfaProg.startBits
		if c.hasCallout || c.hasSubroutine {
			studyMinLen = dfaProg.minLen
		} else if dfaProg.minLen > studyMinLen {
			studyMinLen = dfaProg.minLen
		}
	}

	st := &c.study
	var rawPrefix, rawSubstr, rawPure, pureOverflow []byte
	var subMinOff, subMaxOff int
	var pureCaseless, isPure bool

	pushAnchored := isAnchored && !hasDotStar && (c.effOpts&optMatchInvalidUTF) == 0
	var pushPure, pushASCIIPure bool
	var rawPushPrefix, rawPushSubstr []byte
	var pushSubMinOff int
	pushSubMaxOff := -1
	var rawFoldedPrefix, rawFoldedSubstr []byte
	var foldedSubMinOff int
	foldedSubMaxOff := -1
	var reqAnyOf [][]byte
	var reqAnyOfFolded bool
	var disjMem uint64

	if root != nil && root.hasLit && !c.hasAccept && !c.hasSubroutine {
		items := c.flattenRoot(root)
		flatEnd := len(items)
		if !c.hasCallout {
			var pureLen int
			pureLen, pureOverflow, pureCaseless, isPure = c.extractPureLiteralFromItems(items, &st.pureBuf)
			if isPure {
				if pureOverflow != nil {
					rawPure = pureOverflow
				} else {
					rawPure = st.pureBuf[:pureLen]
				}
			}
			pushPure = isPure && !pureCaseless && !isAnchored && c.patMatchOpts == 0 &&
				(c.effOpts&(optAnchored|optEndAnchored|optFirstLine|optMatchInvalidUTF)) == 0
			if isPure && !pureCaseless {
				// A case-exact pure literal is its own exact prefix with no distinct inner substring.
				rawPrefix = rawPure
				if isAllASCIIBytes(rawPure) {
					pushASCIIPure = true
				}
			}
		}

		if !pushASCIIPure {
			var prefixLen int
			if !c.hasCallout && (!isPure || pureCaseless) {
				var err error
				prefixLen, err = c.extractLiteralPrefixInto(root, &st.prefixBuf)
				if err != nil {
					return err
				}
				if prefixLen > 0 {
					rawPrefix = st.prefixBuf[:prefixLen]
				}
			}

			pushPrefLen, foldedPrefLen, err := c.extractPushdownPrefixesInto(root, &st.pushPrefixBuf, &st.foldedPrefixBuf)
			if err != nil {
				return err
			}
			if pushPrefLen > 0 {
				rawPushPrefix = st.pushPrefixBuf[:pushPrefLen]
			}
			if foldedPrefLen > 0 {
				rawFoldedPrefix = st.foldedPrefixBuf[:foldedPrefLen]
			}

			var exMeta, foMeta pushdownSubstrMeta
			if !c.hasCallout && (!isPure || pureCaseless) && !c.hasScriptRun {
				var substrLen int
				substrLen, subMinOff, subMaxOff, exMeta, foMeta, err = c.extractAllSubstrsFromItems(flatEnd, prefixLen > 0, &st.substrBuf)
				if err != nil {
					return err
				}
				if substrLen > prefixLen || subMinOff > 0 {
					if substrLen > 0 {
						rawSubstr = st.substrBuf[:substrLen]
					}
				} else {
					subMinOff = 0
					subMaxOff = 0
				}
			} else {
				if !c.hasCallout && (!isPure || pureCaseless) {
					var substrLen int
					substrLen, subMinOff, subMaxOff, err = c.extractLiteralSubstrFromItems(items, prefixLen > 0, &st.substrBuf)
					if err != nil {
						return err
					}
					if substrLen > prefixLen || subMinOff > 0 {
						if substrLen > 0 {
							rawSubstr = st.substrBuf[:substrLen]
						}
					} else {
						subMinOff = 0
						subMaxOff = 0
					}
				}
				exMeta, foMeta, err = c.extractPushdownSubstrs(root, 0)
				if err != nil {
					return err
				}
			}

			pushSubMinOff = exMeta.minOff
			pushSubMaxOff = exMeta.maxOff
			if exMeta.n > 0 {
				n := copy(st.pushSubstrBuf[:], st.depth[0].bestEx[:exMeta.n])
				rawPushSubstr = st.pushSubstrBuf[:n]
			}
			foldedSubMinOff = foMeta.minOff
			foldedSubMaxOff = foMeta.maxOff
			if foMeta.n > 0 {
				n := copy(st.foldedSubstrBuf[:], st.depth[0].bestFo[:foMeta.n])
				rawFoldedSubstr = st.foldedSubstrBuf[:n]
			}

			if (c.hasAlt || c.hasCondOrDefine) && hasDisjunctionCandidate(root) {
				var exactDisj, foldedDisj [][]byte
				exactDisj, err = c.extractPushdownDisjunction(root, false)
				if err != nil {
					return err
				}
				asciiFoldIsBijective := !c.hasASCIIFoldBenefit && !c.hasNonASCIILit && !(c.hasASCIIUpperLit && c.hasASCIILowerLit)
				if asciiFoldIsBijective {
					if len(exactDisj) == 1 {
						foldedDisj = [][]byte{cloneASCIIFoldedBytes(exactDisj[0])}
					}
				} else {
					foldedDisj, err = c.extractPushdownDisjunction(root, true)
					if err != nil {
						return err
					}
				}
				if len(exactDisj) == 1 && len(exactDisj[0]) > len(rawPushSubstr) {
					rawPushSubstr = exactDisj[0]
					pushSubMinOff = 0
					pushSubMaxOff = -1
				}
				if len(foldedDisj) == 1 && len(foldedDisj[0]) > len(rawFoldedSubstr) {
					rawFoldedSubstr = foldedDisj[0]
					foldedSubMinOff = 0
					foldedSubMaxOff = -1
				}
				exactMin := disjMinBranchLen(exactDisj)
				foldedMin := disjMinBranchLen(foldedDisj)
				if len(exactDisj) >= 2 && exactMin >= foldedMin {
					reqAnyOf = exactDisj
					reqAnyOfFolded = false
				} else if len(foldedDisj) >= 2 && foldedMin > 0 {
					reqAnyOf = foldedDisj
					reqAnyOfFolded = true
				}
			}

			if len(reqAnyOf) > 0 {
				disjMem = addUint64Sat(disjMem, mulUint64Sat(uint64(len(reqAnyOf)), 3*wordBytes))
				for _, br := range reqAnyOf {
					disjMem = addUint64Sat(disjMem, uint64(len(br)))
				}
			}
		}
	}

	type studyArenaSpan struct {
		start int
		end   int
		ext   []byte
	}
	arenaStage := &st.arenaStage
	arenaLen := 0
	var extMem uint64
	if pureOverflow != nil {
		extMem = addUint64Sat(extMem, uint64(len(pureOverflow)))
	}
	stageSlice := func(s []byte) studyArenaSpan {
		if len(s) == 0 {
			return studyArenaSpan{}
		}
		if pureOverflow != nil && bytes.Equal(s, pureOverflow) {
			return studyArenaSpan{ext: pureOverflow}
		}
		if len(s) > maxPushdownLiteralLen {
			cloned := bytes.Clone(s)
			extMem = addUint64Sat(extMem, uint64(len(cloned)))
			return studyArenaSpan{ext: cloned}
		}
		if idx := bytes.Index(arenaStage[:arenaLen], s); idx >= 0 {
			return studyArenaSpan{start: idx, end: idx + len(s)}
		}
		start := arenaLen
		arenaLen += copy(arenaStage[arenaLen:], s)
		return studyArenaSpan{start: start, end: arenaLen}
	}

	spPure := stageSlice(rawPure)
	spPrefix := stageSlice(rawPrefix)
	spSubstr := stageSlice(rawSubstr)
	spPushPrefix := stageSlice(rawPushPrefix)
	spPushSubstr := stageSlice(rawPushSubstr)
	spFoldedPrefix := stageSlice(rawFoldedPrefix)
	spFoldedSubstr := stageSlice(rawFoldedSubstr)

	memBytes := addUint64Sat(uint64(arenaLen), addUint64Sat(extMem, disjMem))
	if memBytes > 0 {
		if err := c.chargeMemory(memBytes); err != nil {
			clear(arenaStage[:arenaLen])
			return err
		}
	}

	var arena []byte
	if arenaLen > 0 {
		arena = bytes.Clone(arenaStage[:arenaLen])
		clear(arenaStage[:arenaLen])
	}
	resolveSpan := func(sp studyArenaSpan) []byte {
		if sp.ext != nil {
			return sp.ext
		}
		if sp.end == 0 {
			return nil
		}
		return arena[sp.start:sp.end:sp.end]
	}
	pureBytes := resolveSpan(spPure)
	prefix := resolveSpan(spPrefix)
	substr := resolveSpan(spSubstr)
	toSpan16 := func(sp studyArenaSpan) studySpan16 {
		if sp.end == 0 {
			return studySpan16{}
		}
		return studySpan16{start: uint16(sp.start), end: uint16(sp.end)}
	}

	var pureAnchorOff int
	var pureAnchor0, pureAnchor1 byte
	if isPure && pureCaseless && len(pureBytes) > 0 {
		lower := &c.tables.lower
		upper := &c.tables.upper
		pureAnchor0 = lower[pureBytes[0]]
		pureAnchor1 = upper[pureAnchor0]
		for idx, b := range pureBytes {
			lo := lower[b]
			up := upper[lo]
			if lo == up {
				pureAnchorOff = idx
				pureAnchor0 = lo
				pureAnchor1 = lo
				if b != ' ' {
					break
				}
			}
		}
	}

	out.studied = true
	out.minMatchLen = studyMinLen
	out.isAnchored = isAnchored
	out.hasDotStarAnchor = hasDotStar
	out.hasLookbehind = c.hasLookbehind || c.maxLookbehind > 0
	out.hasCallout = c.hasCallout
	out.hasMark = c.hasMark
	out.hasSubroutine = c.hasSubroutine
	out.literalPrefix = prefix
	out.literalSubstr = substr
	out.literalSubstrMinOff = subMinOff
	out.literalSubstrMaxOff = subMaxOff
	out.isPureLiteral = isPure
	out.pureLiteralBytes = pureBytes
	out.pureLiteralCaseless = pureCaseless
	out.pureLiteralAnchorOff = pureAnchorOff
	out.pureLiteralAnchor0 = pureAnchor0
	out.pureLiteralAnchor1 = pureAnchor1
	out.studyArena = arena
	out.pushdownAnchored = pushAnchored
	out.pushdownPureLiteral = pushPure
	out.pushdownASCIIPure = pushASCIIPure
	out.pushdownPrefixSpan = toSpan16(spPushPrefix)
	out.pushdownSubstrSpan = toSpan16(spPushSubstr)
	out.pushdownSubstrMinOff = int32(pushSubMinOff)
	out.pushdownSubstrMaxOff = int32(pushSubMaxOff)
	out.asciiFoldedPrefixSpan = toSpan16(spFoldedPrefix)
	out.asciiFoldedSubstrSpan = toSpan16(spFoldedSubstr)
	out.asciiFoldedSubstrMinOff = int32(foldedSubMinOff)
	out.asciiFoldedSubstrMaxOff = int32(foldedSubMaxOff)
	out.requiredAnyOf = reqAnyOf
	out.requiredAnyOfFolded = reqAnyOfFolded
	return nil
}

func (c *compilerState) appendCaseExactBytes(n *astNode, dst []byte) ([]byte, bool, error) {
	if err := c.chargeWork(1); err != nil {
		return dst, false, err
	}
	if n == nil {
		return dst, true, nil
	}
	switch n.kind {
	case astEmpty, astBackslashK, astDefine:
		return dst, true, nil
	case astVerb:
		if n.verb != verbAccept && n.verb != verbFail &&
			n.verb != verbCommit && n.verb != verbSkip && len(dst) == 0 {
			return dst, true, nil
		}
		return dst, false, nil
	case astByte:
		if (n.flags&flagCaseless) != 0 && c.tables.FlipCase(n.ch) != n.ch {
			return dst, false, nil
		}
		if len(dst) >= maxPushdownLiteralLen {
			return dst, false, nil
		}
		return append(dst, n.ch), true, nil
	case astChar:
		if (n.flags & flagCaseless) != 0 {
			partners := 0
			c.forEachCasePartner(n, func(_ rune) {
				partners++
			})
			if partners != 1 {
				return dst, false, nil
			}
		}
		if (c.effOpts & optUTF) == 0 {
			if len(dst) >= maxPushdownLiteralLen {
				return dst, false, nil
			}
			return append(dst, byte(n.chRune)), true, nil
		}
		var buf [utf8.UTFMax]byte
		sz := encodeRuneUTF8(buf[:], n.chRune)
		if len(dst)+sz > maxPushdownLiteralLen {
			return dst, false, nil
		}
		return append(dst, buf[:sz]...), true, nil
	case astGroup, astScriptRun, astAtomic:
		if len(n.children) == 0 {
			return dst, true, nil
		}
		return c.appendCaseExactBytes(n.children[0], dst)
	case astConcat:
		for _, ch := range n.children {
			var ok bool
			var err error
			dst, ok, err = c.appendCaseExactBytes(ch, dst)
			if err != nil || !ok {
				return dst, false, err
			}
		}
		return dst, true, nil
	case astRepeat:
		if n.max == 0 {
			return dst, true, nil
		}
		if n.min == 0 || len(n.children) == 0 || n.min > 64 {
			return dst, false, nil
		}
		iterStart := len(dst)
		var ok bool
		var err error
		dst, ok, err = c.appendCaseExactBytes(n.children[0], dst)
		if err != nil || !ok {
			return dst, false, err
		}
		if len(dst) == iterStart {
			return dst, n.min == n.max, nil
		}
		for i := uint32(1); i < n.min; i++ {
			dst, ok, err = c.appendCaseExactBytes(n.children[0], dst)
			if err != nil || !ok {
				return dst, false, err
			}
		}
		return dst, n.min == n.max, nil
	default:
		return dst, false, nil
	}
}

func (c *compilerState) extractLiteralPrefixInto(root *astNode, dst *[maxPushdownLiteralLen]byte) (int, error) {
	out, _, err := c.appendCaseExactBytes(root, dst[:0])
	if err != nil {
		return 0, err
	}
	return len(out), nil
}

func (c *compilerState) computeASTMaxByteLen(n *astNode, forPushdown bool) int {
	if n == nil {
		return 0
	}
	utf := (c.effOpts & optUTF) != 0
	switch n.kind {
	case astEmpty, astAnchor, astBackslashK, astDefine, astCallout:
		return 0
	case astLookaround:
		if !forPushdown && c.hasSubroutine {
			return -1
		}
		return 0
	case astVerb:
		if n.verb == verbAccept || n.verb == verbFail {
			return -1
		}
		if !forPushdown && (n.verb == verbCommit || n.verb == verbSkip) {
			return -1
		}
		return 0
	case astCond:
		if len(n.children) == 0 {
			return 0
		}
		best := 0
		for _, br := range n.children {
			m := c.computeASTMaxByteLen(br, forPushdown)
			if m < 0 {
				return -1
			}
			if m > best {
				best = m
			}
		}
		return best
	case astByte, astAnyByte:
		return 1
	case astChar:
		if !utf {
			return 1
		}
		if (n.flags & flagCaseless) == 0 {
			return runeLenUTF8(n.chRune)
		}
		if forPushdown {
			best := 1
			c.forEachCasePartner(n, func(r rune) {
				if sz := runeLenUTF8(r); sz > best {
					best = sz
				}
			})
			return best
		}
		return 4
	case astUCPProp:
		if !utf {
			return 1
		}
		if forPushdown && (n.flags&flagNegated) == 0 && n.prop == ucp.PTClist {
			if set := ucp.CaselessSet(uint32(n.propVal)); len(set) > 0 {
				best := 1
				for _, cp := range set {
					if sz := runeLenUTF8(rune(cp)); sz > best {
						best = sz
					}
				}
				return best
			}
		}
		return 4
	case astDot, astProp, astClass, astXClass:
		if !utf {
			return 1
		}
		return 4
	case astBSR:
		if !utf {
			return 2
		}
		return 3
	case astGroup, astScriptRun, astAtomic:
		if len(n.children) == 0 {
			return 0
		}
		return c.computeASTMaxByteLen(n.children[0], forPushdown)
	case astConcat:
		sum := 0
		for _, ch := range n.children {
			m := c.computeASTMaxByteLen(ch, forPushdown)
			if m < 0 {
				return -1
			}
			sum += m
			if sum > maxStudyMinLength {
				return -1
			}
		}
		return sum
	case astAlt:
		if len(n.children) == 0 {
			return 0
		}
		best := 0
		for _, br := range n.children {
			m := c.computeASTMaxByteLen(br, forPushdown)
			if m < 0 {
				return -1
			}
			if m > best {
				best = m
			}
		}
		return best
	case astRepeat:
		if n.max == 0 {
			return 0
		}
		if n.max == unboundedRepeat || n.max > maxStudyMinLength || len(n.children) == 0 {
			return -1
		}
		chMax := c.computeASTMaxByteLen(n.children[0], forPushdown)
		if chMax < 0 {
			return -1
		}
		if chMax == 0 {
			return 0
		}
		if int(n.max) > maxStudyMinLength/chMax {
			return -1
		}
		return int(n.max) * chMax
	default:
		return -1
	}
}

func flattenTopConcat(n *astNode, out []*astNode) []*astNode {
	if n == nil {
		return out
	}
	switch n.kind {
	case astConcat:
		for _, ch := range n.children {
			out = flattenTopConcat(ch, out)
		}
		return out
	case astGroup, astAtomic:
		if len(n.children) == 1 {
			return flattenTopConcat(n.children[0], out)
		}
		return append(out, n)
	default:
		return append(out, n)
	}
}

func (c *compilerState) flattenRoot(root *astNode) []*astNode {
	items := flattenTopConcat(root, c.flattenBuf[:0])
	c.flattenBuf = items
	if len(items) > c.flattenHigh {
		c.flattenHigh = len(items)
	}
	return items
}

func (c *compilerState) extractLiteralSubstrFromItems(items []*astNode, hasPrefix bool, dst *[maxPushdownLiteralLen]byte) (bestLen int, bestMinOff int, bestMaxOff int, err error) {
	minOff := 0
	maxOff := 0
	curRun := c.study.curRunBuf[:0]
	curMinOff := 0
	curMaxOff := 0

	flushRun := func() {
		if (curMinOff > 0 || !hasPrefix) && len(curRun) > bestLen {
			bestLen = copy(dst[:], curRun)
			bestMinOff = curMinOff
			bestMaxOff = curMaxOff
		}
		curRun = curRun[:0]
	}

	for _, it := range items {
		if err = c.chargeWork(1); err != nil {
			return 0, 0, 0, err
		}
		if it == nil || it.kind == astEmpty || it.kind == astBackslashK || it.kind == astDefine {
			continue
		}
		if !it.hasLit {
			flushRun()
			minOff += c.computeMinLength(it)
			if maxOff >= 0 {
				m := c.computeASTMaxByteLen(it, false)
				if m < 0 {
					maxOff = -1
				} else {
					maxOff += m
				}
			}
			continue
		}
		if len(curRun) == 0 {
			curMinOff = minOff
			curMaxOff = maxOff
		}
		prevLen := len(curRun)
		nextRun, fullExact, appendErr := c.appendCaseExactBytes(it, curRun)
		if appendErr != nil {
			return 0, 0, 0, appendErr
		}
		if len(nextRun) > prevLen {
			added := len(nextRun) - prevLen
			curRun = nextRun
			if !fullExact {
				flushRun()
			}
			minOff += max(added, c.computeMinLength(it))
			if maxOff >= 0 {
				m := c.computeASTMaxByteLen(it, false)
				if m < 0 {
					maxOff = -1
				} else {
					maxOff += m
				}
			}
			continue
		}
		flushRun()
		minOff += c.computeMinLength(it)
		if maxOff >= 0 {
			m := c.computeASTMaxByteLen(it, false)
			if m < 0 {
				maxOff = -1
			} else {
				maxOff += m
			}
		}
	}
	flushRun()
	if bestLen == 0 {
		return 0, 0, 0, nil
	}
	return bestLen, bestMinOff, bestMaxOff, nil
}

func (c *compilerState) extractPureLiteralFromItems(items []*astNode, dst *[maxPushdownLiteralLen]byte) (int, []byte, bool, bool) {
	if c.captureCount > 0 || c.hasBsK || c.hasMark || c.hasAccept || (c.effOpts&optFirstLine) != 0 || (c.effExtraOpts&(extraMatchWord|extraMatchLine)) != 0 {
		return 0, nil, false, false
	}
	if len(items) == 0 {
		return 0, nil, false, false
	}
	utf := (c.effOpts & optUTF) != 0

	nBytes := 0
	var overflow []byte
	hasCaseless := false
	cannotMixWithCaseless := false

	writeByte := func(b byte) {
		if overflow != nil {
			overflow = append(overflow, b)
			return
		}
		if nBytes < maxPushdownLiteralLen {
			dst[nBytes] = b
			nBytes++
			return
		}
		overflow = make([]byte, nBytes+1, maxPushdownLiteralLen*2)
		copy(overflow, dst[:nBytes])
		overflow[nBytes] = b
	}

	appendItem := func(n *astNode) bool {
		switch n.kind {
		case astEmpty:
			return true
		case astByte, astChar:
			partners := 1
			allPartnersASCII := true
			if (n.flags & flagCaseless) != 0 {
				partners = 0
				c.forEachCasePartner(n, func(r rune) {
					partners++
					if r >= 128 {
						allPartnersASCII = false
					}
				})
			}
			if partners > 1 {
				if utf {
					if n.kind != astChar || n.chRune >= 128 || !allPartnersASCII {
						return false
					}
				} else if n.kind != astByte {
					return false
				}
				hasCaseless = true
			} else {
				if utf && n.kind == astChar && n.chRune >= 128 {
					cannotMixWithCaseless = true
				} else {
					var b byte
					if n.kind == astByte {
						b = n.ch
					} else {
						b = byte(n.chRune)
					}
					if c.byteHasTableCasePartner(b) {
						cannotMixWithCaseless = true
					}
				}
			}
			if n.kind == astByte {
				writeByte(n.ch)
			} else if !utf {
				writeByte(byte(n.chRune))
			} else {
				var buf [utf8.UTFMax]byte
				sz := encodeRuneUTF8(buf[:], n.chRune)
				for k := 0; k < sz; k++ {
					writeByte(buf[k])
				}
			}
			return true
		default:
			return false
		}
	}

	for _, it := range items {
		if it == nil {
			continue
		}
		if it.kind == astGroup && it.groupNum == 0 && len(it.children) == 1 {
			it = it.children[0]
		}
		if it.kind == astRepeat && it.min == it.max && it.min > 0 && it.min <= 64 && len(it.children) == 1 {
			for i := uint32(0); i < it.min; i++ {
				if !appendItem(it.children[0]) {
					return 0, nil, false, false
				}
			}
			continue
		}
		if !appendItem(it) {
			return 0, nil, false, false
		}
	}

	if (nBytes == 0 && len(overflow) == 0) || (hasCaseless && cannotMixWithCaseless) {
		return 0, nil, false, false
	}
	if overflow != nil {
		return len(overflow), overflow, hasCaseless, true
	}
	return nBytes, nil, hasCaseless, true
}

const (
	maxPushdownDisjunctionBranches = 16
	maxPushdownLiteralLen          = 256
	maxPushdownDepth               = 64
)

func asciiFoldByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func isAllASCIIBytes(b []byte) bool {
	for _, x := range b {
		if x >= 0x80 {
			return false
		}
	}
	return true
}

func cloneASCIIFoldedBytes(src []byte) []byte {
	out := make([]byte, len(src))
	for i, b := range src {
		out[i] = asciiFoldByte(b)
	}
	return out
}

func (c *compilerState) appendPushdownBytes(n *astNode, dst []byte, asciiFolded bool) ([]byte, bool, error) {
	if err := c.chargeWork(1); err != nil {
		return dst, false, err
	}
	if n == nil {
		return dst, true, nil
	}
	utf := (c.effOpts & optUTF) != 0
	switch n.kind {
	case astEmpty, astAnchor, astLookaround, astBackslashK, astDefine, astCallout:
		return dst, true, nil
	case astVerb:
		if n.verb == verbAccept || n.verb == verbFail {
			return dst, false, nil
		}
		return dst, true, nil
	case astByte:
		if !asciiFolded {
			if (n.flags&flagCaseless) != 0 && c.tables.FlipCase(n.ch) != n.ch {
				return dst, false, nil
			}
			if len(dst) >= maxPushdownLiteralLen {
				return dst, false, nil
			}
			return append(dst, n.ch), true, nil
		}
		if n.ch >= 0x80 {
			return dst, false, nil
		}
		fb := asciiFoldByte(n.ch)
		if (n.flags & flagCaseless) != 0 {
			p := c.tables.FlipCase(n.ch)
			if p >= 0x80 || asciiFoldByte(p) != fb {
				return dst, false, nil
			}
		}
		if len(dst) >= maxPushdownLiteralLen {
			return dst, false, nil
		}
		return append(dst, fb), true, nil
	case astChar:
		if !asciiFolded {
			if (n.flags & flagCaseless) != 0 {
				partners := 0
				c.forEachCasePartner(n, func(_ rune) {
					partners++
				})
				if partners != 1 {
					return dst, false, nil
				}
			}
			if !utf {
				if n.chRune < 0 || n.chRune > 255 || len(dst) >= maxPushdownLiteralLen {
					return dst, false, nil
				}
				return append(dst, byte(n.chRune)), true, nil
			}
			var buf [utf8.UTFMax]byte
			sz := encodeRuneUTF8(buf[:], n.chRune)
			if len(dst)+sz > maxPushdownLiteralLen {
				return dst, false, nil
			}
			return append(dst, buf[:sz]...), true, nil
		}
		if n.chRune < 0 || n.chRune >= 0x80 {
			return dst, false, nil
		}
		fb := asciiFoldByte(byte(n.chRune))
		if (n.flags & flagCaseless) != 0 {
			valid := true
			c.forEachCasePartner(n, func(r rune) {
				if r < 0 || r >= 0x80 || asciiFoldByte(byte(r)) != fb {
					valid = false
				}
			})
			if !valid {
				return dst, false, nil
			}
		}
		if len(dst) >= maxPushdownLiteralLen {
			return dst, false, nil
		}
		return append(dst, fb), true, nil
	case astUCPProp:
		set := ucp.CaselessSet(uint32(n.propVal))
		if (n.flags&flagNegated) != 0 || n.prop != ucp.PTClist || len(set) == 0 {
			return dst, false, nil
		}
		if !asciiFolded {
			var onlyCP uint32
			count := 0
			for _, cp := range set {
				if !utf && cp >= 256 {
					continue
				}
				if count > 0 && cp != onlyCP {
					return dst, false, nil
				}
				onlyCP = cp
				count++
			}
			if count != 1 {
				return dst, false, nil
			}
			if !utf {
				if len(dst) >= maxPushdownLiteralLen {
					return dst, false, nil
				}
				return append(dst, byte(onlyCP)), true, nil
			}
			var buf [utf8.UTFMax]byte
			sz := encodeRuneUTF8(buf[:], rune(onlyCP))
			if len(dst)+sz > maxPushdownLiteralLen {
				return dst, false, nil
			}
			return append(dst, buf[:sz]...), true, nil
		}
		var fb byte
		count := 0
		for _, cp := range set {
			if !utf && cp >= 256 {
				continue
			}
			if cp >= 0x80 {
				return dst, false, nil
			}
			cand := asciiFoldByte(byte(cp))
			if count > 0 && cand != fb {
				return dst, false, nil
			}
			fb = cand
			count++
		}
		if count == 0 || len(dst) >= maxPushdownLiteralLen {
			return dst, false, nil
		}
		return append(dst, fb), true, nil
	case astClass:
		if !n.hasLit || (n.flags&flagNegated) != 0 || int(n.classIdx) >= len(c.classes) {
			return dst, false, nil
		}
		bm := &c.classes[n.classIdx]
		if !asciiFolded {
			onlyBit := -1
			for byteIdx := 0; byteIdx < 32; byteIdx++ {
				x := bm[byteIdx]
				if x == 0 {
					continue
				}
				if (x&(x-1)) != 0 || onlyBit >= 0 {
					return dst, false, nil
				}
				bit := 0
				for tmp := x; tmp > 1; tmp >>= 1 {
					bit++
				}
				onlyBit = byteIdx*8 + bit
			}
			if onlyBit < 0 {
				return dst, false, nil
			}
			if utf && onlyBit >= 128 {
				var buf [utf8.UTFMax]byte
				sz := encodeRuneUTF8(buf[:], rune(onlyBit))
				if len(dst)+sz > maxPushdownLiteralLen {
					return dst, false, nil
				}
				return append(dst, buf[:sz]...), true, nil
			}
			if len(dst) >= maxPushdownLiteralLen {
				return dst, false, nil
			}
			return append(dst, byte(onlyBit)), true, nil
		}
		for byteIdx := 16; byteIdx < 32; byteIdx++ {
			if bm[byteIdx] != 0 {
				return dst, false, nil
			}
		}
		var fb byte
		count := 0
		for byteIdx := 0; byteIdx < 16; byteIdx++ {
			x := bm[byteIdx]
			for x != 0 {
				lsb := x & -x
				bit := 0
				for tmp := lsb; tmp > 1; tmp >>= 1 {
					bit++
				}
				cand := asciiFoldByte(byte(byteIdx*8 + bit))
				if count > 0 && cand != fb {
					return dst, false, nil
				}
				fb = cand
				count++
				x &^= lsb
			}
		}
		if count == 0 || len(dst) >= maxPushdownLiteralLen {
			return dst, false, nil
		}
		return append(dst, fb), true, nil
	case astGroup, astScriptRun, astAtomic:
		if len(n.children) == 0 {
			return dst, true, nil
		}
		return c.appendPushdownBytes(n.children[0], dst, asciiFolded)
	case astConcat:
		for _, ch := range n.children {
			var ok bool
			var err error
			dst, ok, err = c.appendPushdownBytes(ch, dst, asciiFolded)
			if err != nil || !ok {
				return dst, false, err
			}
		}
		return dst, true, nil
	case astRepeat:
		if n.max == 0 {
			return dst, true, nil
		}
		if n.min == 0 || len(n.children) == 0 || n.min > 64 {
			return dst, false, nil
		}
		iterStart := len(dst)
		var ok bool
		var err error
		dst, ok, err = c.appendPushdownBytes(n.children[0], dst, asciiFolded)
		if err != nil || !ok {
			return dst, false, err
		}
		if len(dst) == iterStart {
			return dst, n.min == n.max, nil
		}
		for i := uint32(1); i < n.min; i++ {
			dst, ok, err = c.appendPushdownBytes(n.children[0], dst, asciiFolded)
			if err != nil || !ok {
				return dst, false, err
			}
		}
		return dst, n.min == n.max, nil
	default:
		return dst, false, nil
	}
}

func (c *compilerState) extractPushdownPrefixesInto(root *astNode, exactDst, foldedDst *[maxPushdownLiteralLen]byte) (int, int, error) {
	exactOut, fullExact, err := c.appendPushdownBytes(root, exactDst[:0], false)
	if err != nil {
		return 0, 0, err
	}
	exactLen := len(exactOut)
	var foldedLen int
	if !c.hasASCIIFoldBenefit {
		for foldedLen < exactLen && exactOut[foldedLen] < 0x80 {
			foldedDst[foldedLen] = asciiFoldByte(exactOut[foldedLen])
			foldedLen++
		}
	} else if exactLen > 0 && fullExact && isAllASCIIBytes(exactOut) {
		for i, b := range exactOut {
			foldedDst[i] = asciiFoldByte(b)
		}
		foldedLen = exactLen
	} else {
		foldedOut, _, err := c.appendPushdownBytes(root, foldedDst[:0], true)
		if err != nil {
			return 0, 0, err
		}
		foldedLen = len(foldedOut)
	}
	return exactLen, foldedLen, nil
}

func flattenPushdownConcat(n *astNode, out []*astNode) []*astNode {
	if n == nil {
		return out
	}
	switch n.kind {
	case astConcat:
		for _, ch := range n.children {
			out = flattenPushdownConcat(ch, out)
		}
		return out
	case astGroup, astAtomic, astScriptRun:
		if len(n.children) == 1 {
			return flattenPushdownConcat(n.children[0], out)
		}
		return append(out, n)
	default:
		return append(out, n)
	}
}

func (c *compilerState) pushFlattenPushdown(n *astNode, depth int) (start, end int) {
	if depth == 0 {
		c.flattenBuf = c.flattenBuf[:0]
	}
	start = len(c.flattenBuf)
	c.flattenBuf = flattenPushdownConcat(n, c.flattenBuf)
	end = len(c.flattenBuf)
	if end > c.flattenHigh {
		c.flattenHigh = end
	}
	return start, end
}

type pushdownSubstrMeta struct {
	minOff int
	maxOff int
	n      int
}

func (c *compilerState) extractPushdownSubstrSingle(n *astNode, asciiFolded bool, depth int) (best pushdownSubstrMeta, err error) {
	best.maxOff = -1
	if n == nil || depth > maxPushdownDepth {
		return best, nil
	}
	ds := &c.study.depth[depth]
	bestDst := &ds.bestEx
	curBuf := &ds.curEx
	if asciiFolded {
		bestDst = &ds.bestFo
		curBuf = &ds.curFo
	}
	flatStart, flatEnd := c.pushFlattenPushdown(n, depth)
	minOff := 0
	maxOff := 0
	curRun := curBuf[:0]
	curMinOff := 0
	curMaxOff := 0

	flushRun := func() {
		if len(curRun) > best.n {
			best.n = copy(bestDst[:], curRun)
			best.minOff = curMinOff
			best.maxOff = curMaxOff
		}
		curRun = curRun[:0]
	}

	addOffsets := func(it *astNode, minFloor int) {
		minOff += max(minFloor, c.computeMinLength(it))
		if minOff > maxStudyMinLength {
			minOff = maxStudyMinLength
		}
		if maxOff >= 0 {
			m := c.computeASTMaxByteLen(it, true)
			if m < 0 || maxOff+m > maxStudyMinLength {
				maxOff = -1
			} else {
				maxOff += m
			}
		}
	}

	for idx := flatStart; idx < flatEnd; idx++ {
		it := c.flattenBuf[idx]
		if err = c.chargeWork(1); err != nil {
			c.flattenBuf = c.flattenBuf[:flatStart]
			return pushdownSubstrMeta{maxOff: -1}, err
		}
		if it == nil || it.kind == astEmpty || it.kind == astAnchor ||
			it.kind == astLookaround || it.kind == astBackslashK ||
			it.kind == astDefine || it.kind == astCallout {
			continue
		}
		if it.kind == astVerb && it.verb != verbAccept && it.verb != verbFail {
			continue
		}
		if len(curRun) == 0 {
			curMinOff = minOff
			curMaxOff = maxOff
		}
		prevLen := len(curRun)
		nextRun, fullExact, appendErr := c.appendPushdownBytes(it, curRun, asciiFolded)
		if appendErr != nil {
			c.flattenBuf = c.flattenBuf[:flatStart]
			return pushdownSubstrMeta{maxOff: -1}, appendErr
		}
		if len(nextRun) > prevLen {
			added := len(nextRun) - prevLen
			curRun = nextRun
			if !fullExact {
				flushRun()
			}
			addOffsets(it, added)
			continue
		}
		flushRun()
		if it.kind == astRepeat && it.min >= 1 && len(it.children) == 1 && it.children[0] != nil && it.children[0].hasLit && depth < maxPushdownDepth {
			inner, innerErr := c.extractPushdownSubstrSingle(it.children[0], asciiFolded, depth+1)
			if innerErr != nil {
				c.flattenBuf = c.flattenBuf[:flatStart]
				return pushdownSubstrMeta{maxOff: -1}, innerErr
			}
			if inner.n > best.n {
				inSrc := &c.study.depth[depth+1].bestEx
				if asciiFolded {
					inSrc = &c.study.depth[depth+1].bestFo
				}
				best.n = copy(bestDst[:], inSrc[:inner.n])
				best.minOff = min(maxStudyMinLength, minOff+inner.minOff)
				if maxOff >= 0 && inner.maxOff >= 0 && maxOff+inner.maxOff <= maxStudyMinLength {
					best.maxOff = maxOff + inner.maxOff
				} else {
					best.maxOff = -1
				}
			}
		}
		addOffsets(it, 0)
	}
	c.flattenBuf = c.flattenBuf[:flatStart]
	flushRun()
	if best.n == 0 {
		best.minOff = 0
		best.maxOff = -1
	}
	return best, nil
}

func (c *compilerState) extractPushdownSubstrs(n *astNode, depth int) (bestExact, bestFolded pushdownSubstrMeta, err error) {
	bestExact.maxOff = -1
	bestFolded.maxOff = -1
	if n == nil || depth > maxPushdownDepth {
		return bestExact, bestFolded, nil
	}
	ds := &c.study.depth[depth]
	flatStart, flatEnd := c.pushFlattenPushdown(n, depth)

	exactMin := 0
	exactMax := 0
	foldedMin := 0
	foldedMax := 0
	curExact := ds.curEx[:0]
	curFolded := ds.curFo[:0]
	curExactMin := 0
	curExactMax := 0
	curFoldedMin := 0
	curFoldedMax := 0

	flushExact := func() {
		if len(curExact) > bestExact.n {
			bestExact.n = copy(ds.bestEx[:], curExact)
			bestExact.minOff = curExactMin
			bestExact.maxOff = curExactMax
		}
		curExact = curExact[:0]
	}
	flushFolded := func() {
		if len(curFolded) > bestFolded.n {
			bestFolded.n = copy(ds.bestFo[:], curFolded)
			bestFolded.minOff = curFoldedMin
			bestFolded.maxOff = curFoldedMax
		}
		curFolded = curFolded[:0]
	}

	for idx := flatStart; idx < flatEnd; idx++ {
		it := c.flattenBuf[idx]
		if err = c.chargeWork(1); err != nil {
			c.flattenBuf = c.flattenBuf[:flatStart]
			return pushdownSubstrMeta{maxOff: -1}, pushdownSubstrMeta{maxOff: -1}, err
		}
		if it == nil || it.kind == astEmpty || it.kind == astAnchor ||
			it.kind == astLookaround || it.kind == astBackslashK ||
			it.kind == astDefine || it.kind == astCallout {
			continue
		}
		if it.kind == astVerb && it.verb != verbAccept && it.verb != verbFail {
			continue
		}

		if len(curExact) == 0 {
			curExactMin = exactMin
			curExactMax = exactMax
		}
		if len(curFolded) == 0 {
			curFoldedMin = foldedMin
			curFoldedMax = foldedMax
		}

		prevExact := len(curExact)
		nextExact, fullExact, exactErr := c.appendPushdownBytes(it, curExact, false)
		if exactErr != nil {
			c.flattenBuf = c.flattenBuf[:flatStart]
			return pushdownSubstrMeta{maxOff: -1}, pushdownSubstrMeta{maxOff: -1}, exactErr
		}
		addedExact := len(nextExact) - prevExact

		nextFolded, fullFolded, foldedErr := c.appendFoldedPushdownFromExact(it, curFolded, nextExact[prevExact:], fullExact, prevExact)
		if foldedErr != nil {
			c.flattenBuf = c.flattenBuf[:flatStart]
			return pushdownSubstrMeta{maxOff: -1}, pushdownSubstrMeta{maxOff: -1}, foldedErr
		}
		addedFolded := len(nextFolded) - len(curFolded)

		if addedExact > 0 {
			curExact = nextExact
			if !fullExact {
				flushExact()
			}
		} else {
			flushExact()
		}

		if addedFolded > 0 {
			curFolded = nextFolded
			if !fullFolded {
				flushFolded()
			}
		} else {
			flushFolded()
		}

		if (addedExact == 0 || addedFolded == 0) && it.kind == astRepeat && it.min >= 1 && len(it.children) == 1 && it.children[0] != nil && it.children[0].hasLit && depth < maxPushdownDepth {
			if inErr := c.promoteInnerRepeatSubstrs(it.children[0], depth, addedExact, addedFolded, exactMin, exactMax, foldedMin, foldedMax, &bestExact, &bestFolded); inErr != nil {
				c.flattenBuf = c.flattenBuf[:flatStart]
				return pushdownSubstrMeta{maxOff: -1}, pushdownSubstrMeta{maxOff: -1}, inErr
			}
		}

		itMin := c.computeMinLength(it)
		exactMin = min(maxStudyMinLength, exactMin+max(addedExact, itMin))
		foldedMin = min(maxStudyMinLength, foldedMin+max(addedFolded, itMin))
		if exactMax >= 0 || foldedMax >= 0 {
			m := c.computeASTMaxByteLen(it, true)
			if exactMax >= 0 {
				if m < 0 || exactMax+m > maxStudyMinLength {
					exactMax = -1
				} else {
					exactMax += m
				}
			}
			if foldedMax >= 0 {
				if m < 0 || foldedMax+m > maxStudyMinLength {
					foldedMax = -1
				} else {
					foldedMax += m
				}
			}
		}
	}

	c.flattenBuf = c.flattenBuf[:flatStart]
	flushExact()
	flushFolded()
	if bestExact.n == 0 {
		bestExact.minOff = 0
		bestExact.maxOff = -1
	}
	if bestFolded.n == 0 {
		bestFolded.minOff = 0
		bestFolded.maxOff = -1
	}
	return bestExact, bestFolded, nil
}

func (c *compilerState) appendFoldedPushdownFromExact(
	it *astNode,
	curFolded, exactAdded []byte,
	fullExact bool,
	prevExact int,
) ([]byte, bool, error) {
	if fullExact && isAllASCIIBytes(exactAdded) {
		nextFolded := curFolded
		fullFolded := true
		for _, b := range exactAdded {
			if len(nextFolded) >= maxPushdownLiteralLen {
				fullFolded = false
				break
			}
			nextFolded = append(nextFolded, asciiFoldByte(b))
		}
		return nextFolded, fullFolded, nil
	}
	if c.hasASCIIFoldBenefit || len(exactAdded) > 0 || prevExact > maxPushdownLiteralLen-4 {
		return c.appendPushdownBytes(it, curFolded, true)
	}
	return curFolded, false, nil
}

func promoteSubstrMeta(dst *[maxPushdownLiteralLen]byte, src []byte, outerMin, outerMax int, in pushdownSubstrMeta, best *pushdownSubstrMeta) {
	if in.n > best.n {
		best.n = copy(dst[:], src[:in.n])
		best.minOff = min(maxStudyMinLength, outerMin+in.minOff)
		if outerMax >= 0 && in.maxOff >= 0 && outerMax+in.maxOff <= maxStudyMinLength {
			best.maxOff = outerMax + in.maxOff
		} else {
			best.maxOff = -1
		}
	}
}

func (c *compilerState) promoteInnerRepeatSubstrs(
	sub *astNode,
	depth int,
	addedExact, addedFolded int,
	exactMin, exactMax, foldedMin, foldedMax int,
	bestExact, bestFolded *pushdownSubstrMeta,
) error {
	ds := &c.study.depth[depth]
	inDS := &c.study.depth[depth+1]
	if addedExact == 0 && addedFolded == 0 {
		inEx, inFo, inErr := c.extractPushdownSubstrs(sub, depth+1)
		if inErr != nil {
			return inErr
		}
		promoteSubstrMeta(&ds.bestEx, inDS.bestEx[:], exactMin, exactMax, inEx, bestExact)
		promoteSubstrMeta(&ds.bestFo, inDS.bestFo[:], foldedMin, foldedMax, inFo, bestFolded)
		return nil
	}
	if addedExact == 0 {
		inEx, inErr := c.extractPushdownSubstrSingle(sub, false, depth+1)
		if inErr != nil {
			return inErr
		}
		promoteSubstrMeta(&ds.bestEx, inDS.bestEx[:], exactMin, exactMax, inEx, bestExact)
		return nil
	}
	inFo, inErr := c.extractPushdownSubstrSingle(sub, true, depth+1)
	if inErr != nil {
		return inErr
	}
	promoteSubstrMeta(&ds.bestFo, inDS.bestFo[:], foldedMin, foldedMax, inFo, bestFolded)
	return nil
}

func (c *compilerState) extractAllSubstrsFromItems(
	flatEnd int,
	hasPrefix bool,
	vmDst *[maxPushdownLiteralLen]byte,
) (vmBestLen, vmBestMin, vmBestMax int, bestExact, bestFolded pushdownSubstrMeta, err error) {
	bestExact.maxOff = -1
	bestFolded.maxOff = -1
	ds := &c.study.depth[0]
	utf := (c.effOpts & optUTF) != 0
	shareMax := !c.hasCommitOrSkip && !(utf && c.hasASCIIFoldBenefit)

	vmMin := 0
	vmMax := 0
	vmCur := c.study.curRunBuf[:0]
	vmCurMin := 0
	vmCurMax := 0

	exactMin := 0
	exactMax := 0
	foldedMin := 0
	foldedMax := 0
	curExact := ds.curEx[:0]
	curFolded := ds.curFo[:0]
	curExactMin := 0
	curExactMax := 0
	curFoldedMin := 0
	curFoldedMax := 0

	flushVM := func() {
		if (vmCurMin > 0 || !hasPrefix) && len(vmCur) > vmBestLen {
			vmBestLen = copy(vmDst[:], vmCur)
			vmBestMin = vmCurMin
			vmBestMax = vmCurMax
		}
		vmCur = vmCur[:0]
	}
	flushExact := func() {
		if len(curExact) > bestExact.n {
			bestExact.n = copy(ds.bestEx[:], curExact)
			bestExact.minOff = curExactMin
			bestExact.maxOff = curExactMax
		}
		curExact = curExact[:0]
	}
	flushFolded := func() {
		if len(curFolded) > bestFolded.n {
			bestFolded.n = copy(ds.bestFo[:], curFolded)
			bestFolded.minOff = curFoldedMin
			bestFolded.maxOff = curFoldedMax
		}
		curFolded = curFolded[:0]
	}

	advanceMaxOffsets := func(it *astNode) {
		if vmMax < 0 && exactMax < 0 && foldedMax < 0 {
			return
		}
		if shareMax {
			m := c.computeASTMaxByteLen(it, true)
			if vmMax >= 0 {
				if m < 0 {
					vmMax = -1
				} else {
					vmMax += m
				}
			}
			if exactMax >= 0 {
				if m < 0 || exactMax+m > maxStudyMinLength {
					exactMax = -1
				} else {
					exactMax += m
				}
			}
			if foldedMax >= 0 {
				if m < 0 || foldedMax+m > maxStudyMinLength {
					foldedMax = -1
				} else {
					foldedMax += m
				}
			}
			return
		}
		if vmMax >= 0 {
			mVM := c.computeASTMaxByteLen(it, false)
			if mVM < 0 {
				vmMax = -1
			} else {
				vmMax += mVM
			}
		}
		if exactMax >= 0 || foldedMax >= 0 {
			mPush := c.computeASTMaxByteLen(it, true)
			if exactMax >= 0 {
				if mPush < 0 || exactMax+mPush > maxStudyMinLength {
					exactMax = -1
				} else {
					exactMax += mPush
				}
			}
			if foldedMax >= 0 {
				if mPush < 0 || foldedMax+mPush > maxStudyMinLength {
					foldedMax = -1
				} else {
					foldedMax += mPush
				}
			}
		}
	}

	for idx := 0; idx < flatEnd; idx++ {
		it := c.flattenBuf[idx]
		if err = c.chargeWork(1); err != nil {
			c.flattenBuf = c.flattenBuf[:0]
			return 0, 0, 0, pushdownSubstrMeta{maxOff: -1}, pushdownSubstrMeta{maxOff: -1}, err
		}
		if it == nil || it.kind == astEmpty || it.kind == astBackslashK || it.kind == astDefine {
			continue
		}
		if it.kind == astAnchor || it.kind == astLookaround || it.kind == astCallout {
			flushVM()
			continue
		}
		if it.kind == astVerb {
			if it.verb != verbAccept && it.verb != verbFail {
				flushVM()
				if it.verb == verbCommit || it.verb == verbSkip {
					vmMax = -1
				}
				continue
			}
			flushVM()
			flushExact()
			flushFolded()
			vmMax = -1
			exactMax = -1
			foldedMax = -1
			continue
		}

		if !it.hasLit {
			flushVM()
			flushExact()
			flushFolded()
			itMin := c.computeMinLength(it)
			vmMin += itMin
			exactMin = min(maxStudyMinLength, exactMin+itMin)
			foldedMin = min(maxStudyMinLength, foldedMin+itMin)
			advanceMaxOffsets(it)
			continue
		}

		if it.kind == astByte && (it.flags&flagCaseless) == 0 {
			if len(vmCur) == 0 {
				vmCurMin = vmMin
				vmCurMax = vmMax
			}
			if len(curExact) == 0 {
				curExactMin = exactMin
				curExactMax = exactMax
			}
			if len(curFolded) == 0 {
				curFoldedMin = foldedMin
				curFoldedMax = foldedMax
			}
			if len(vmCur) < maxPushdownLiteralLen {
				vmCur = append(vmCur, it.ch)
			} else {
				flushVM()
			}
			if len(curExact) < maxPushdownLiteralLen {
				curExact = append(curExact, it.ch)
			} else {
				flushExact()
			}
			if it.ch < 0x80 && len(curFolded) < maxPushdownLiteralLen {
				curFolded = append(curFolded, asciiFoldByte(it.ch))
			} else {
				flushFolded()
			}
			vmMin++
			if vmMax >= 0 {
				vmMax++
			}
			exactMin = min(maxStudyMinLength, exactMin+1)
			foldedMin = min(maxStudyMinLength, foldedMin+1)
			if exactMax >= 0 {
				if exactMax+1 > maxStudyMinLength {
					exactMax = -1
				} else {
					exactMax++
				}
			}
			if foldedMax >= 0 {
				if foldedMax+1 > maxStudyMinLength {
					foldedMax = -1
				} else {
					foldedMax++
				}
			}
			continue
		}

		if len(vmCur) == 0 {
			vmCurMin = vmMin
			vmCurMax = vmMax
		}
		if len(curExact) == 0 {
			curExactMin = exactMin
			curExactMax = exactMax
		}
		if len(curFolded) == 0 {
			curFoldedMin = foldedMin
			curFoldedMax = foldedMax
		}

		prevVM := len(vmCur)
		nextVM, fullVM, vmErr := c.appendCaseExactBytes(it, vmCur)
		if vmErr != nil {
			c.flattenBuf = c.flattenBuf[:0]
			return 0, 0, 0, pushdownSubstrMeta{maxOff: -1}, pushdownSubstrMeta{maxOff: -1}, vmErr
		}
		addedVM := len(nextVM) - prevVM
		if addedVM > 0 {
			vmCur = nextVM
			if !fullVM {
				flushVM()
			}
		} else {
			flushVM()
		}

		prevExact := len(curExact)
		nextExact, fullExact, exactErr := c.appendPushdownBytes(it, curExact, false)
		if exactErr != nil {
			c.flattenBuf = c.flattenBuf[:0]
			return 0, 0, 0, pushdownSubstrMeta{maxOff: -1}, pushdownSubstrMeta{maxOff: -1}, exactErr
		}
		addedExact := len(nextExact) - prevExact

		nextFolded, fullFolded, foldedErr := c.appendFoldedPushdownFromExact(it, curFolded, nextExact[prevExact:], fullExact, prevExact)
		if foldedErr != nil {
			c.flattenBuf = c.flattenBuf[:0]
			return 0, 0, 0, pushdownSubstrMeta{maxOff: -1}, pushdownSubstrMeta{maxOff: -1}, foldedErr
		}
		addedFolded := len(nextFolded) - len(curFolded)

		if addedExact > 0 {
			curExact = nextExact
			if !fullExact {
				flushExact()
			}
		} else {
			flushExact()
		}
		if addedFolded > 0 {
			curFolded = nextFolded
			if !fullFolded {
				flushFolded()
			}
		} else {
			flushFolded()
		}

		if (addedExact == 0 || addedFolded == 0) && it.kind == astRepeat && it.min >= 1 && len(it.children) == 1 && it.children[0] != nil && it.children[0].hasLit && 0 < maxPushdownDepth {
			if inErr := c.promoteInnerRepeatSubstrs(it.children[0], 0, addedExact, addedFolded, exactMin, exactMax, foldedMin, foldedMax, &bestExact, &bestFolded); inErr != nil {
				c.flattenBuf = c.flattenBuf[:0]
				return 0, 0, 0, pushdownSubstrMeta{maxOff: -1}, pushdownSubstrMeta{maxOff: -1}, inErr
			}
		}

		itMin := c.computeMinLength(it)
		vmMin += max(addedVM, itMin)
		exactMin = min(maxStudyMinLength, exactMin+max(addedExact, itMin))
		foldedMin = min(maxStudyMinLength, foldedMin+max(addedFolded, itMin))
		advanceMaxOffsets(it)
	}

	c.flattenBuf = c.flattenBuf[:0]
	flushVM()
	flushExact()
	flushFolded()
	if vmBestLen == 0 {
		vmBestMin = 0
		vmBestMax = 0
	}
	if bestExact.n == 0 {
		bestExact.minOff = 0
		bestExact.maxOff = -1
	}
	if bestFolded.n == 0 {
		bestFolded.minOff = 0
		bestFolded.maxOff = -1
	}
	return vmBestLen, vmBestMin, vmBestMax, bestExact, bestFolded, nil
}

func hasDisjunctionCandidate(n *astNode) bool {
	if n == nil || !n.hasLit {
		return false
	}
	switch n.kind {
	case astAlt:
		return len(n.children) >= 2 && len(n.children) <= maxPushdownDisjunctionBranches
	case astCond:
		return len(n.children) == 2
	case astGroup, astAtomic, astScriptRun:
		return len(n.children) == 1 && hasDisjunctionCandidate(n.children[0])
	case astConcat:
		for _, ch := range n.children {
			if hasDisjunctionCandidate(ch) {
				return true
			}
		}
		return false
	case astRepeat:
		return n.min >= 1 && len(n.children) == 1 && hasDisjunctionCandidate(n.children[0])
	default:
		return false
	}
}

type pushdownDisjSummary struct {
	isFull bool
	full   [][]byte
	prefs  [][]byte
	suffs  [][]byte
	subs   [][]byte
}

func disjMinBranchLen(list [][]byte) int {
	if len(list) == 0 {
		return 0
	}
	best := len(list[0])
	for i := 1; i < len(list); i++ {
		if len(list[i]) < best {
			best = len(list[i])
		}
	}
	return best
}

func disjTotalBytes(list [][]byte) int {
	sum := 0
	for _, b := range list {
		sum += len(b)
	}
	return sum
}

func disjAllNonEmpty(list [][]byte) bool {
	if len(list) == 0 {
		return false
	}
	for _, b := range list {
		if len(b) == 0 {
			return false
		}
	}
	return true
}

func pickBetterDisj(cur, cand [][]byte) [][]byte {
	if !disjAllNonEmpty(cand) || len(cand) > maxPushdownDisjunctionBranches {
		return cur
	}
	if len(cur) == 0 {
		return cand
	}
	candMin := disjMinBranchLen(cand)
	curMin := disjMinBranchLen(cur)
	if candMin != curMin {
		if candMin > curMin {
			return cand
		}
		return cur
	}
	if len(cand) != len(cur) {
		if len(cand) < len(cur) {
			return cand
		}
		return cur
	}
	if disjTotalBytes(cand) > disjTotalBytes(cur) {
		return cand
	}
	return cur
}

func appendUniqueDisj(dst [][]byte, item []byte) ([][]byte, bool) {
	for _, existing := range dst {
		if bytes.Equal(existing, item) {
			return dst, true
		}
	}
	if len(dst) >= maxPushdownDisjunctionBranches {
		return nil, false
	}
	return append(dst, item), true
}

func crossDisjLists(lhs, rhs [][]byte) ([][]byte, bool) {
	if len(lhs) == 0 || len(rhs) == 0 || len(lhs)*len(rhs) > maxPushdownDisjunctionBranches {
		return nil, false
	}
	out := make([][]byte, 0, len(lhs)*len(rhs))
	for _, l := range lhs {
		for _, r := range rhs {
			if len(l)+len(r) > maxPushdownLiteralLen {
				return nil, false
			}
			var joined []byte
			if len(l) == 0 {
				joined = r
			} else if len(r) == 0 {
				joined = l
			} else {
				joined = make([]byte, len(l)+len(r))
				copy(joined, l)
				copy(joined[len(l):], r)
			}
			var ok bool
			out, ok = appendUniqueDisj(out, joined)
			if !ok {
				return nil, false
			}
		}
	}
	return out, true
}

func concatDisjSummaries(lhs, rhs pushdownDisjSummary) pushdownDisjSummary {
	if lhs.isFull && (len(lhs.full) == 0 || (len(lhs.full) == 1 && len(lhs.full[0]) == 0)) {
		return rhs
	}
	if rhs.isFull && (len(rhs.full) == 0 || (len(rhs.full) == 1 && len(rhs.full[0]) == 0)) {
		return lhs
	}

	var out pushdownDisjSummary
	if lhs.isFull && rhs.isFull {
		if full, ok := crossDisjLists(lhs.full, rhs.full); ok {
			out.isFull = true
			out.full = full
		}
	}

	if lhs.isFull {
		if len(rhs.prefs) > 0 {
			if prefs, ok := crossDisjLists(lhs.full, rhs.prefs); ok && disjAllNonEmpty(prefs) {
				out.prefs = prefs
			} else if disjAllNonEmpty(lhs.full) {
				out.prefs = lhs.full
			}
		} else if disjAllNonEmpty(lhs.full) {
			out.prefs = lhs.full
		}
	} else {
		out.prefs = lhs.prefs
	}

	if rhs.isFull {
		if len(lhs.suffs) > 0 {
			if suffs, ok := crossDisjLists(lhs.suffs, rhs.full); ok && disjAllNonEmpty(suffs) {
				out.suffs = suffs
			} else if disjAllNonEmpty(rhs.full) {
				out.suffs = rhs.full
			}
		} else if disjAllNonEmpty(rhs.full) {
			out.suffs = rhs.full
		}
	} else {
		out.suffs = rhs.suffs
	}

	var subs [][]byte
	if out.isFull {
		subs = pickBetterDisj(subs, out.full)
	}
	subs = pickBetterDisj(subs, out.prefs)
	subs = pickBetterDisj(subs, out.suffs)
	if len(lhs.suffs) > 0 && len(rhs.prefs) > 0 {
		if mid, ok := crossDisjLists(lhs.suffs, rhs.prefs); ok {
			subs = pickBetterDisj(subs, mid)
		}
	}
	subs = pickBetterDisj(subs, lhs.subs)
	subs = pickBetterDisj(subs, rhs.subs)
	out.subs = subs
	return out
}

func collectBranchDisjUnion(branches []pushdownDisjSummary, get func(pushdownDisjSummary) ([][]byte, bool)) ([][]byte, bool) {
	var out [][]byte
	for _, br := range branches {
		items, ok := get(br)
		if !ok {
			return nil, false
		}
		for _, item := range items {
			out, ok = appendUniqueDisj(out, item)
			if !ok {
				return nil, false
			}
		}
	}
	return out, true
}

func unionDisjBranches(branches []pushdownDisjSummary) pushdownDisjSummary {
	if len(branches) == 0 || len(branches) > maxPushdownDisjunctionBranches {
		return pushdownDisjSummary{}
	}
	var out pushdownDisjSummary
	var emptyBranch [1][]byte
	if full, ok := collectBranchDisjUnion(branches, func(br pushdownDisjSummary) ([][]byte, bool) {
		if !br.isFull {
			return nil, false
		}
		if len(br.full) == 0 {
			return emptyBranch[:], true
		}
		return br.full, true
	}); ok {
		out.isFull = true
		out.full = full
	}
	if prefs, ok := collectBranchDisjUnion(branches, func(br pushdownDisjSummary) ([][]byte, bool) {
		return br.prefs, len(br.prefs) > 0
	}); ok && disjAllNonEmpty(prefs) {
		out.prefs = prefs
	}
	if suffs, ok := collectBranchDisjUnion(branches, func(br pushdownDisjSummary) ([][]byte, bool) {
		return br.suffs, len(br.suffs) > 0
	}); ok && disjAllNonEmpty(suffs) {
		out.suffs = suffs
	}

	var best [][]byte
	if out.isFull {
		best = pickBetterDisj(best, out.full)
	}
	best = pickBetterDisj(best, out.prefs)
	best = pickBetterDisj(best, out.suffs)
	if subs, ok := collectBranchDisjUnion(branches, func(br pushdownDisjSummary) ([][]byte, bool) {
		return br.subs, len(br.subs) > 0
	}); ok {
		best = pickBetterDisj(best, subs)
	}
	out.subs = best
	return out
}

func (c *compilerState) evalPushdownDisjunction(n *astNode, asciiFolded bool, depth int) (pushdownDisjSummary, error) {
	if err := c.chargeWork(1); err != nil {
		return pushdownDisjSummary{}, err
	}
	emptyFull := pushdownDisjSummary{isFull: true}
	if n == nil {
		return emptyFull, nil
	}
	if depth > maxPushdownDepth {
		return pushdownDisjSummary{}, nil
	}

	switch n.kind {
	case astEmpty, astAnchor, astLookaround, astBackslashK, astDefine, astCallout:
		return emptyFull, nil
	case astVerb:
		if n.verb == verbAccept || n.verb == verbFail {
			return pushdownDisjSummary{}, nil
		}
		return emptyFull, nil
	case astByte, astChar, astUCPProp, astClass:
		if !n.hasLit {
			return pushdownDisjSummary{}, nil
		}
		var buf [utf8.UTFMax]byte
		lit, ok, err := c.appendPushdownBytes(n, buf[:0], asciiFolded)
		if err != nil {
			return pushdownDisjSummary{}, err
		}
		if !ok || len(lit) == 0 {
			return pushdownDisjSummary{}, nil
		}
		b := slices.Clone(lit)
		one := [][]byte{b}
		return pushdownDisjSummary{
			isFull: true,
			full:   one,
			prefs:  one,
			suffs:  one,
			subs:   one,
		}, nil
	case astGroup, astAtomic, astScriptRun:
		if len(n.children) == 0 {
			return emptyFull, nil
		}
		return c.evalPushdownDisjunction(n.children[0], asciiFolded, depth+1)
	case astConcat:
		if len(n.children) == 0 {
			return emptyFull, nil
		}
		var litBuf [maxPushdownLiteralLen]byte
		acc := emptyFull
		for i := 0; i < len(n.children); {
			ch := n.children[i]
			if ch != nil && (ch.kind == astByte || ch.kind == astChar) {
				lit := litBuf[:0]
				for i < len(n.children) {
					cur := n.children[i]
					if cur == nil || (cur.kind != astByte && cur.kind != astChar) || len(lit) > maxPushdownLiteralLen-utf8.UTFMax {
						break
					}
					nextLit, ok, err := c.appendPushdownBytes(cur, lit, asciiFolded)
					if err != nil {
						return pushdownDisjSummary{}, err
					}
					if !ok {
						if len(lit) > 0 {
							b := slices.Clone(lit)
							one := [][]byte{b}
							acc = concatDisjSummaries(acc, pushdownDisjSummary{
								isFull: true,
								full:   one,
								prefs:  one,
								suffs:  one,
								subs:   one,
							})
							lit = litBuf[:0]
						}
						acc = concatDisjSummaries(acc, pushdownDisjSummary{})
						i++
						break
					}
					lit = nextLit
					i++
				}
				if len(lit) > 0 {
					b := slices.Clone(lit)
					one := [][]byte{b}
					acc = concatDisjSummaries(acc, pushdownDisjSummary{
						isFull: true,
						full:   one,
						prefs:  one,
						suffs:  one,
						subs:   one,
					})
				}
				continue
			}
			rhs, err := c.evalPushdownDisjunction(ch, asciiFolded, depth+1)
			if err != nil {
				return pushdownDisjSummary{}, err
			}
			acc = concatDisjSummaries(acc, rhs)
			i++
		}
		return acc, nil
	case astAlt:
		if len(n.children) == 0 || len(n.children) > maxPushdownDisjunctionBranches {
			return pushdownDisjSummary{}, nil
		}
		var brBuf [maxPushdownDisjunctionBranches]pushdownDisjSummary
		branches := brBuf[:0]
		for _, ch := range n.children {
			br, err := c.evalPushdownDisjunction(ch, asciiFolded, depth+1)
			if err != nil {
				return pushdownDisjSummary{}, err
			}
			branches = append(branches, br)
		}
		return unionDisjBranches(branches), nil
	case astCond:
		if len(n.children) != 2 {
			return pushdownDisjSummary{}, nil
		}
		b0, err := c.evalPushdownDisjunction(n.children[0], asciiFolded, depth+1)
		if err != nil {
			return pushdownDisjSummary{}, err
		}
		b1, err := c.evalPushdownDisjunction(n.children[1], asciiFolded, depth+1)
		if err != nil {
			return pushdownDisjSummary{}, err
		}
		return unionDisjBranches([]pushdownDisjSummary{b0, b1}), nil
	case astRepeat:
		if n.max == 0 {
			return emptyFull, nil
		}
		if n.min == 0 || len(n.children) == 0 {
			return pushdownDisjSummary{}, nil
		}
		chSum, err := c.evalPushdownDisjunction(n.children[0], asciiFolded, depth+1)
		if err != nil {
			return pushdownDisjSummary{}, err
		}
		if n.min == 1 && n.max == 1 {
			return chSum, nil
		}
		reps := min(int(n.min), 64)
		acc := chSum
		for i := 1; i < reps; i++ {
			next := concatDisjSummaries(acc, chSum)
			if !next.isFull {
				acc.isFull = false
				acc.full = nil
				break
			}
			acc = next
		}
		if n.min != n.max || n.min > 64 {
			acc.isFull = false
			acc.full = nil
		}
		return acc, nil
	default:
		return pushdownDisjSummary{}, nil
	}
}

func (c *compilerState) extractPushdownDisjunction(root *astNode, asciiFolded bool) ([][]byte, error) {
	sum, err := c.evalPushdownDisjunction(root, asciiFolded, 0)
	if err != nil {
		return nil, err
	}
	if !disjAllNonEmpty(sum.subs) || len(sum.subs) > maxPushdownDisjunctionBranches {
		return nil, nil
	}
	return sum.subs, nil
}
