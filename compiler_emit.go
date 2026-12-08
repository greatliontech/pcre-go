package pcre

import "unicode/utf8"

func (c *compilerState) registerCallout(n *astNode) (uint32, error) {
	if n.calloutIdxPlusOne != 0 {
		return n.calloutIdxPlusOne - 1, nil
	}
	if err := c.chargeMemory(bytesPerCalloutSpec); err != nil {
		return 0, err
	}
	idx := uint32(len(c.callouts))
	c.callouts = append(c.callouts, calloutSpec{
		str:          n.calloutStr,
		stringOffset: n.stringOffset,
		patternPos:   n.patternPos,
		nextItemLen:  n.nextItemLen,
		number:       n.calloutNum,
		hasString:    n.hasCalloutStr,
	})
	n.calloutIdxPlusOne = idx + 1
	return idx, nil
}

func (c *compilerState) emit(in inst) error {
	if err := c.chargeWork(1); err != nil {
		return err
	}
	if err := c.chargeMemory(bytesPerInst); err != nil {
		return err
	}
	if len(c.prog) >= maxVMProgramInsts {
		return &CompileError{
			Code:    CompileErrPatternTooLarge,
			Offset:  len(c.pat),
			Message: "regular expression is too large",
		}
	}
	c.prog = append(c.prog, in)
	return nil
}

func (c *compilerState) emitNode(n *astNode) error {
	if n == nil {
		return nil
	}
	switch n.kind {
	case astEmpty:
		return nil
	case astByte:
		return c.emit(inst{Op: opByte, Flags: n.flags, Arg: uint32(n.ch)})
	case astChar:
		if uint32(n.chRune) < 0x80 {
			return c.emit(inst{Op: opByte, Flags: n.flags, Arg: uint32(n.chRune)})
		}
		return c.emit(inst{Op: opChar, Flags: n.flags, Arg: uint32(n.chRune)})
	case astAnyByte:
		return c.emit(inst{Op: opAnyByte})
	case astDot:
		return c.emit(inst{Op: opDot, Flags: n.flags})
	case astBSR:
		return c.emit(inst{Op: opBSR, Flags: n.flags})
	case astProp:
		return c.emit(inst{Op: opCharProp, Flags: n.flags, Aux: n.prop})
	case astUCPProp:
		return c.emit(inst{Op: opUCPProp, Flags: n.flags, Aux: n.prop, Arg: uint32(n.propVal)})
	case astClass:
		return c.emit(inst{Op: opClass, Flags: n.flags, Arg: n.classIdx})
	case astXClass:
		return c.emit(inst{Op: opXClass, Arg: n.classIdx})
	case astExtUni:
		return c.emit(inst{Op: opExtUni})
	case astAnchor:
		return c.emit(inst{Op: opAnchor, Flags: n.flags, Aux: n.anchor})
	case astBackslashK:
		return c.emit(inst{Op: opSetSOM})
	case astBackref:
		if err := c.chargeMemory(bytesPerBackrefSpec); err != nil {
			return err
		}
		idx := uint32(len(c.backrefs))
		c.backrefs = append(c.backrefs, backrefSpec{
			groups:   n.groups,
			caseless: n.caseless,
			flags:    n.flags,
		})
		return c.emit(inst{Op: opBackref, Arg: idx})
	case astSubroutine:
		var arg uint32
		if len(n.groups) > 0 {
			if err := c.chargeMemory(bytesPerSCSSpec); err != nil {
				return err
			}
			arg = uint32(len(c.scsSpecs)) + 1
			c.scsSpecs = append(c.scsSpecs, scsSpec{groups: n.groups})
		}
		return c.emit(inst{Op: opRecurse, Aux: uint16(n.groupNum), Arg: arg})
	case astCallout:
		idx, err := c.registerCallout(n)
		if err != nil {
			return err
		}
		return c.emit(inst{Op: opCallout, Arg: idx})
	case astDefine:
		if len(n.children) > 0 && n.children[0] != nil && n.children[0].kind == astAlt {
			return &CompileError{
				Code:    CompileErrSubroutineMustBeSingle,
				Offset:  n.nameOffset,
				Message: "DEFINE group contains more than one branch",
			}
		}
		jmpIdx := len(c.prog)
		if err := c.emit(inst{Op: opJump}); err != nil {
			return err
		}
		prevAltID := c.curAltSlot
		c.curAltSlot = 0
		if len(n.children) > 0 {
			if err := c.emitNode(n.children[0]); err != nil {
				c.curAltSlot = prevAltID
				return err
			}
		}
		c.curAltSlot = prevAltID
		c.prog[jmpIdx].Arg = uint32(len(c.prog))
		return nil
	case astCond:
		if len(n.children) > 2 {
			return &CompileError{
				Code:    CompileErrTooManyConditionBranches,
				Offset:  n.openOffset,
				Message: "conditional group contains more than two branches",
			}
		}
		if n.condCallout != nil {
			if err := c.emitNode(n.condCallout); err != nil {
				return err
			}
		}
		var condIdx int
		if n.condKind == condKindAssert {
			slot, err := c.allocPosSlot()
			if err != nil {
				return err
			}
			if len(c.conds) > 0xFFFF {
				return &CompileError{
					Code:    CompileErrPatternTooLarge,
					Offset:  0,
					Message: "regular expression is too large",
				}
			}
			if err := c.chargeMemory(bytesPerCondSpec); err != nil {
				return err
			}
			cIdx := uint16(len(c.conds))
			c.conds = append(c.conds, condSpec{
				kind: condKindAssert,
				slot: slot,
			})
			var fl uint8
			if n.condAssert.assertKind == assertNegativeLookahead || n.condAssert.assertKind == assertNegativeLookbehind {
				fl |= flagCondNegAssert
			}
			condIdx = len(c.prog)
			if err := c.emit(inst{Op: opCondAssert, Flags: fl, Aux: cIdx}); err != nil {
				return err
			}
			savedOpenCaps := c.openCaps
			c.openCaps = nil
			prevAltID := c.curAltSlot
			c.curAltSlot = 0
			c.emitAssertDepth++
			isLookbehind := n.condAssert.assertKind == assertPositiveLookbehind ||
				n.condAssert.assertKind == assertNegativeLookbehind ||
				n.condAssert.assertKind == assertNonAtomicLookbehind
			if isLookbehind {
				if err := c.emitLookbehindBranches(n.condAssert, slot); err != nil {
					c.emitAssertDepth--
					c.curAltSlot = prevAltID
					c.openCaps = savedOpenCaps
					return err
				}
			} else if len(n.condAssert.children) > 0 {
				if err := c.emitNode(n.condAssert.children[0]); err != nil {
					c.emitAssertDepth--
					c.curAltSlot = prevAltID
					c.openCaps = savedOpenCaps
					return err
				}
			}
			c.emitAssertDepth--
			c.curAltSlot = prevAltID
			c.openCaps = savedOpenCaps
			if err := c.emit(inst{Op: opMatch}); err != nil {
				return err
			}
			c.conds[cIdx].assertEndPC = uint32(len(c.prog))
		} else {
			if len(c.conds) > 0xFFFF {
				return &CompileError{
					Code:    CompileErrPatternTooLarge,
					Offset:  0,
					Message: "regular expression is too large",
				}
			}
			if err := c.chargeMemory(bytesPerCondSpec); err != nil {
				return err
			}
			cIdx := uint16(len(c.conds))
			c.conds = append(c.conds, condSpec{
				kind:   n.condKind,
				groups: n.groups,
			})
			condIdx = len(c.prog)
			if err := c.emit(inst{Op: opCond, Aux: cIdx}); err != nil {
				return err
			}
		}
		if len(n.children) > 0 {
			if err := c.emitNode(n.children[0]); err != nil {
				return err
			}
		}
		if len(n.children) == 2 {
			jmpIdx := len(c.prog)
			if err := c.emit(inst{Op: opJump}); err != nil {
				return err
			}
			c.prog[condIdx].Arg = uint32(len(c.prog))
			if err := c.emitNode(n.children[1]); err != nil {
				return err
			}
			c.prog[jmpIdx].Arg = uint32(len(c.prog))
		} else {
			c.prog[condIdx].Arg = uint32(len(c.prog))
		}
		return nil
	case astVerb:
		switch n.verb {
		case verbMark:
			return c.emit(inst{Op: opMark, Arg: uint32(n.markIdx)})
		case verbAccept:
			if n.markIdx >= 0 {
				if err := c.emit(inst{Op: opMark, Arg: uint32(n.markIdx)}); err != nil {
					return err
				}
			}
			for i := len(c.openCaps) - 1; i >= 0; i-- {
				if err := c.emit(inst{Op: opCloseCap, Aux: c.openCaps[i]}); err != nil {
					return err
				}
			}
			var fl uint8
			if c.emitAssertDepth > 0 {
				fl = flagAssertAccept
			}
			return c.emit(inst{Op: opAccept, Flags: fl})
		case verbFail:
			if n.markIdx >= 0 {
				if err := c.emit(inst{Op: opMark, Arg: uint32(n.markIdx)}); err != nil {
					return err
				}
			}
			return c.emit(inst{Op: opFail})
		case verbCommit:
			return c.emit(inst{Op: opCommit, Arg: uint32(n.markIdx)})
		case verbPrune:
			return c.emit(inst{Op: opPrune, Arg: uint32(n.markIdx)})
		case verbSkip:
			return c.emit(inst{Op: opSkip, Arg: uint32(n.markIdx)})
		case verbThen:
			return c.emit(inst{Op: opThen, Aux: c.curAltSlot, Arg: uint32(n.markIdx)})
		}
		return nil
	case astAtomic:
		slot, err := c.allocPosSlot()
		if err != nil {
			return err
		}
		if err := c.emit(inst{Op: opAtomicEnter, Aux: slot}); err != nil {
			return err
		}
		if len(n.children) > 0 {
			if err := c.emitNode(n.children[0]); err != nil {
				return err
			}
		}
		return c.emit(inst{Op: opAtomicExit, Aux: slot})
	case astLookaround:
		return c.emitLookaround(n)
	case astConcat:
		return c.emitConcat(n.children)
	case astGroup:
		isFirstDef := n.groupNum > 0 && len(c.groupEntryPC) > 0 && c.groupEntryPC[n.groupNum] == noGroupPC
		if n.groupNum > 0 {
			capIdx := uint32(len(c.prog))
			if isFirstDef {
				c.groupEntryPC[n.groupNum] = capIdx
			}
			if err := c.emit(inst{Op: opCaptureStart, Aux: uint16(n.groupNum)}); err != nil {
				return err
			}
			c.openCaps = append(c.openCaps, uint16(n.groupNum))
		}
		if len(n.children) > 0 {
			if err := c.emitNode(n.children[0]); err != nil {
				return err
			}
		}
		if n.groupNum > 0 {
			c.openCaps = c.openCaps[:len(c.openCaps)-1]
			endIdx := uint32(len(c.prog))
			if isFirstDef {
				c.groupExitPC[n.groupNum] = endIdx
			}
			if err := c.emit(inst{Op: opCaptureEnd, Aux: uint16(n.groupNum)}); err != nil {
				return err
			}
		}
		return nil

	case astScriptRun:
		slot, err := c.allocPosSlot()
		if err != nil {
			return err
		}
		if err := c.emit(inst{Op: opScriptRunEnter, Aux: slot}); err != nil {
			return err
		}
		if len(n.children) > 0 {
			if (n.flags & flagPossessive) != 0 {
				atomicSlot, err := c.allocPosSlot()
				if err != nil {
					return err
				}
				if err := c.emit(inst{Op: opAtomicEnter, Aux: atomicSlot}); err != nil {
					return err
				}
				if err := c.emitNode(n.children[0]); err != nil {
					return err
				}
				if err := c.emit(inst{Op: opAtomicExit, Aux: atomicSlot}); err != nil {
					return err
				}
			} else {
				if err := c.emitNode(n.children[0]); err != nil {
					return err
				}
			}
		}
		return c.emit(inst{Op: opScriptRunCheck, Aux: slot})

	case astAlt:
		prevAltID := c.curAltSlot
		var altID uint16
		if c.hasThen && len(n.children) > 1 {
			var err error
			altID, err = c.allocAltID()
			if err != nil {
				return err
			}
			c.curAltSlot = altID
		}
		var endJumps []int
		for i, br := range n.children {
			isLast := i == len(n.children)-1
			var splitIdx int
			if altID != 0 {
				splitIdx = len(c.prog)
				if err := c.emit(inst{Op: opAltEnter, Aux: altID, Arg: noAltPC}); err != nil {
					c.curAltSlot = prevAltID
					return err
				}
			} else if !isLast {
				splitIdx = len(c.prog)
				if err := c.emit(inst{Op: opSplit}); err != nil {
					return err
				}
			}
			if err := c.emitNode(br); err != nil {
				c.curAltSlot = prevAltID
				return err
			}
			if !isLast {
				jmpIdx := len(c.prog)
				if err := c.emit(inst{Op: opJump}); err != nil {
					c.curAltSlot = prevAltID
					return err
				}
				endJumps = append(endJumps, jmpIdx)
				c.prog[splitIdx].Arg = uint32(len(c.prog))
			}
		}
		c.curAltSlot = prevAltID
		endPC := uint32(len(c.prog))
		for _, j := range endJumps {
			c.prog[j].Arg = endPC
		}
		return nil

	case astRepeat:
		if len(n.children) > 0 && isIgnoredFalseCondRepeat(n.children[0]) {
			return c.emitNode(n.children[0])
		}
		if n.max == 0 {
			if c.hasSubroutine && len(n.children) > 0 {
				jmpIdx := len(c.prog)
				if err := c.emit(inst{Op: opJump}); err != nil {
					return err
				}
				if err := c.emitNode(n.children[0]); err != nil {
					return err
				}
				c.prog[jmpIdx].Arg = uint32(len(c.prog))
			}
			return nil
		}
		child := n.children[0]
		repMin := n.min
		repMax := n.max
		if child.kind == astLookaround {
			if repMax == unboundedRepeat {
				repMax = repMin + 1
			}
			if repMin == 1 && repMax == 1 {
				if !n.poss {
					return c.emitNode(child)
				}
				atomicSlot, err := c.allocPosSlot()
				if err != nil {
					return err
				}
				if err := c.emit(inst{Op: opAtomicEnter, Aux: atomicSlot}); err != nil {
					return err
				}
				if err := c.emitNode(child); err != nil {
					return err
				}
				return c.emit(inst{Op: opAtomicExit, Aux: atomicSlot})
			}
		}

		// Fused single-atom repeaters in both byte mode and UTF-8 mode.
		if repOp, repArg, ok := singleAtomRepeatOp(child); ok {
			var fl uint8
			if n.lazy {
				fl |= flagLazy
			}
			if n.poss {
				fl |= flagPossessive
			}
			if err := c.chargeMemory(bytesPerRepeatSpec); err != nil {
				return err
			}
			var asciiOnly bool
			if (child.flags & flagNegated) == 0 {
				switch repOp {
				case opRepeatChar:
					asciiOnly = repArg < 0x80
				case opRepeatClass:
					asciiOnly = [16]byte(c.classes[repArg][16:]) == [16]byte{}
				case opRepeatProp:
					if mask := charPropMask(child.prop); mask != 0 {
						asciiOnly = (c.tables.effective().asciiProps & mask) == mask
					}
				}
			}
			if asciiOnly {
				fl |= flagRepeatASCIIOnly
			}
			specIdx := uint32(len(c.repeats))
			c.repeats = append(c.repeats, repeatSpec{
				min:   repMin,
				max:   repMax,
				arg:   repArg,
				prop:  child.prop,
				flags: child.flags,
			})
			return c.emit(inst{Op: repOp, Flags: fl, Arg: specIdx})
		}

		if child.kind == astBSR {
			if repMin == 1 && repMax == 1 {
				return c.emitNode(child)
			}
			if repMin == 1 && repMax != unboundedRepeat && repMax > 1 {
				if err := c.emitNode(child); err != nil {
					return err
				}
				repMin = 0
				repMax--
			}
		}

		var outerAtomicSlot uint16
		hasOuterAtomic := false
		if child.kind == astSubroutine {
			if repMin == 1 && repMax == 1 && !n.poss {
				return c.emitNode(child)
			}
			// Match PCRE2 OP_RECURSE repeat lowering: when min > 0, min != max, and
			// the quantifier is not unbounded {1,}, emit min mandatory unwrapped
			// iterations followed by {0, max-min} (or {0, inf}). Bounded possessive
			// quantifiers wrap the entire sequence atomically, whereas unbounded
			// {min,}+ (min >= 2) leaves the first min iterations unwrapped and
			// possessifies only the {0, inf} tail.
			if repMin > 0 && repMin != repMax && (repMin != 1 || repMax != unboundedRepeat) {
				if n.poss && repMax != unboundedRepeat {
					var err error
					outerAtomicSlot, err = c.allocPosSlot()
					if err != nil {
						return err
					}
					if err := c.emit(inst{Op: opAtomicEnter, Aux: outerAtomicSlot}); err != nil {
						return err
					}
					hasOuterAtomic = true
				}
				if repMin == 1 {
					if err := c.emitNode(child); err != nil {
						return err
					}
				} else {
					if err := c.emitLoop(child, repMin, repMin, false, 0); err != nil {
						return err
					}
				}
				if repMax != unboundedRepeat {
					repMax -= repMin
				}
				repMin = 0
			}
		}

		if n.repCopies != nil {
			return c.emitMultiCopyGroupRepeat(n)
		}

		// If possessive (and not already wrapped by outerAtomicSlot), wrap the loop in opAtomicEnter .. opAtomicExit.
		var atomicSlot uint16
		hasInnerAtomic := n.poss && !hasOuterAtomic
		if hasInnerAtomic {
			var err error
			atomicSlot, err = c.allocPosSlot()
			if err != nil {
				return err
			}
			if err := c.emit(inst{Op: opAtomicEnter, Aux: atomicSlot}); err != nil {
				return err
			}
		}

		if err := c.emitLoop(child, repMin, repMax, n.lazy && !n.poss, possKetMinThreshold(n.poss, repMin, repMax, child.kind)); err != nil {
			return err
		}
		if hasInnerAtomic {
			if err := c.emit(inst{Op: opAtomicExit, Aux: atomicSlot}); err != nil {
				return err
			}
		}
		if hasOuterAtomic {
			return c.emit(inst{Op: opAtomicExit, Aux: outerAtomicSlot})
		}
		return nil
	}
	return nil
}

func (c *compilerState) emitOptionalChain(optChild, finalChild *astNode, optCount uint32, lazy bool) error {
	var splitFlags uint8
	if lazy {
		splitFlags = flagLazy
	}
	if uint64(optCount) > uint64(maxVMProgramInsts) {
		return &CompileError{
			Code:    CompileErrPatternTooLarge,
			Offset:  len(c.pat),
			Message: "regular expression is too large",
		}
	}
	if err := c.chargeMemory(mulUint64Sat(uint64(optCount), wordBytes)); err != nil {
		return err
	}
	patchPCs := make([]int, 0, optCount)
	for i := uint32(0); i < optCount; i++ {
		splitIdx := len(c.prog)
		if err := c.emit(inst{Op: opSplit, Flags: splitFlags}); err != nil {
			return err
		}
		patchPCs = append(patchPCs, splitIdx)
		ch := optChild
		if i == optCount-1 {
			ch = finalChild
		}
		if err := c.emitNode(ch); err != nil {
			return err
		}
	}
	endPC := uint32(len(c.prog))
	for _, idx := range patchPCs {
		c.prog[idx].Arg = endPC
	}
	return nil
}

func (c *compilerState) emitMultiCopyGroupRepeat(n *astNode) error {
	rc := n.repCopies
	repMin := n.min
	repMax := n.max
	lazy := n.lazy && !n.poss

	var outerSlot uint16
	if n.poss {
		var err error
		outerSlot, err = c.allocPosSlot()
		if err != nil {
			return err
		}
		if err := c.emit(inst{Op: opAtomicEnter, Aux: outerSlot}); err != nil {
			return err
		}
	}

	if repMax == unboundedRepeat {
		if repMin == 3 {
			if err := c.emitNode(rc.earlyChild); err != nil {
				return err
			}
		} else if repMin > 3 {
			if err := c.emitLoop(rc.earlyChild, repMin-2, repMin-2, false, 0); err != nil {
				return err
			}
		}
		if err := c.emitNode(rc.preTailChild); err != nil {
			return err
		}
		if n.poss {
			tailSlot, err := c.allocPosSlot()
			if err != nil {
				return err
			}
			if err := c.emit(inst{Op: opAtomicEnter, Aux: tailSlot}); err != nil {
				return err
			}
			if err := c.emitLoop(rc.tailChild, 1, unboundedRepeat, false, possKetMinThreshold(true, 1, unboundedRepeat, rc.tailChild.kind)); err != nil {
				return err
			}
			if err := c.emit(inst{Op: opAtomicExit, Aux: tailSlot}); err != nil {
				return err
			}
		} else {
			if err := c.emitLoop(rc.tailChild, 1, unboundedRepeat, lazy, 0); err != nil {
				return err
			}
		}
	} else if repMin == repMax {
		if repMin == 2 {
			if err := c.emitNode(rc.mandChild); err != nil {
				return err
			}
		} else {
			if err := c.emitLoop(rc.mandChild, repMin-1, repMin-1, false, 0); err != nil {
				return err
			}
		}
		if err := c.emitNode(rc.finalChild); err != nil {
			return err
		}
	} else {
		if repMin >= 1 {
			if repMin == 2 {
				if err := c.emitNode(rc.mandChild); err != nil {
					return err
				}
			} else if repMin > 2 {
				if err := c.emitLoop(rc.mandChild, repMin-1, repMin-1, false, 0); err != nil {
					return err
				}
			}
			if err := c.emitNode(rc.optChild); err != nil {
				return err
			}
		}
		if err := c.emitOptionalChain(rc.optChild, rc.finalChild, repMax-repMin, lazy); err != nil {
			return err
		}
	}

	if n.poss {
		return c.emit(inst{Op: opAtomicExit, Aux: outerSlot})
	}
	return nil
}

func (c *compilerState) emitLoop(child *astNode, repMin, repMax uint32, lazy bool, possKetMin uint32) error {
	slot, err := c.allocLoopSlot()
	if err != nil {
		return err
	}
	if err := c.chargeMemory(bytesPerLoopSpec); err != nil {
		return err
	}
	loopIdx := uint32(len(c.loops))
	c.loops = append(c.loops, loopSpec{
		slot:       slot,
		min:        repMin,
		max:        repMax,
		possKetMin: possKetMin,
		lazy:       lazy,
		canEmpty:   c.canMatchEmpty(child),
		singleAtom: isSingleAtomRepeatChild(child.kind),
	})
	if err := c.emit(inst{Op: opLoopEnter, Aux: slot, Arg: loopIdx}); err != nil {
		return err
	}
	bodyPC := uint32(len(c.prog))
	if child.kind == astBSR {
		childCopy := *child
		childCopy.flags = 1
		child = &childCopy
	}
	if err := c.emitNode(child); err != nil {
		return err
	}
	if err := c.emit(inst{Op: opLoopStep, Aux: slot, Arg: loopIdx}); err != nil {
		return err
	}
	exitPC := uint32(len(c.prog))
	c.loops[loopIdx].bodyPC = bodyPC
	c.loops[loopIdx].exitPC = exitPC
	return nil
}

func (c *compilerState) allocAltID() (uint16, error) {
	if c.altIDCount >= 0xFFFF {
		return 0, &CompileError{
			Code:    CompileErrPatternTooLarge,
			Offset:  0,
			Message: "regular expression is too large",
		}
	}
	c.altIDCount++
	return uint16(c.altIDCount), nil
}

func (c *compilerState) allocPosSlot() (uint16, error) {
	if c.scriptRunCount > 0xFFFF {
		return 0, &CompileError{
			Code:    CompileErrPatternTooLarge,
			Offset:  0,
			Message: "regular expression is too large",
		}
	}
	slot := uint16(c.scriptRunCount)
	c.scriptRunCount++
	return slot, nil
}

func (c *compilerState) allocLoopSlot() (uint16, error) {
	if c.loopCount > 0xFFFF {
		return 0, &CompileError{
			Code:    CompileErrPatternTooLarge,
			Offset:  0,
			Message: "regular expression is too large",
		}
	}
	slot := uint16(c.loopCount)
	c.loopCount++
	return slot, nil
}

func (c *compilerState) emitLookbehindBranches(n *astNode, slot uint16) error {
	var inner *astNode
	if len(n.children) > 0 {
		inner = n.children[0]
	}
	// Native length analysis skips tails after ACCEPT/FAIL inside lookbehind
	// branches. Assertions there retain their bodies, including callable capture
	// definitions, but have neither a reverse nor an end-position constraint.
	if n.branchMin == nil {
		return c.emitNode(inner)
	}
	var branches []*astNode
	if inner != nil && inner.kind == astAlt {
		branches = inner.children
	} else {
		branches = []*astNode{inner}
	}

	prevAltID := c.curAltSlot
	var altID uint16
	if c.hasThen && len(branches) > 1 {
		var err error
		altID, err = c.allocAltID()
		if err != nil {
			return err
		}
		c.curAltSlot = altID
	}

	var endJumps []int
	for i, br := range branches {
		isLast := i == len(branches)-1
		var splitIdx int
		if altID != 0 {
			splitIdx = len(c.prog)
			if err := c.emit(inst{Op: opAltEnter, Aux: altID, Arg: noAltPC}); err != nil {
				c.curAltSlot = prevAltID
				return err
			}
		} else if !isLast {
			splitIdx = len(c.prog)
			if err := c.emit(inst{Op: opSplit}); err != nil {
				return err
			}
		}
		bMin := n.branchMin[i]
		bMax := n.branchMax[i]
		if bMin == bMax {
			if err := c.emit(inst{Op: opReverse, Aux: slot, Arg: bMax}); err != nil {
				c.curAltSlot = prevAltID
				return err
			}
		} else {
			if err := c.chargeMemory(bytesPerVReverseSpec); err != nil {
				c.curAltSlot = prevAltID
				return err
			}
			vIdx := uint32(len(c.vreverses))
			c.vreverses = append(c.vreverses, vreverseSpec{
				minChar: bMin,
				maxChar: bMax,
			})
			if err := c.emit(inst{Op: opVReverse, Aux: slot, Arg: vIdx}); err != nil {
				c.curAltSlot = prevAltID
				return err
			}
		}
		if err := c.emitNode(br); err != nil {
			c.curAltSlot = prevAltID
			return err
		}
		if !isLast {
			jmpIdx := len(c.prog)
			if err := c.emit(inst{Op: opJump}); err != nil {
				c.curAltSlot = prevAltID
				return err
			}
			endJumps = append(endJumps, jmpIdx)
			c.prog[splitIdx].Arg = uint32(len(c.prog))
		}
	}
	c.curAltSlot = prevAltID

	endPC := uint32(len(c.prog))
	for _, j := range endJumps {
		c.prog[j].Arg = endPC
	}

	return c.emit(inst{Op: opLookbehindCheck, Aux: slot})
}

func (c *compilerState) emitLookaround(n *astNode) error {
	slot, err := c.allocPosSlot()
	if err != nil {
		return err
	}
	var inner *astNode
	if len(n.children) > 0 {
		inner = n.children[0]
	}

	savedOpenCaps := c.openCaps
	c.openCaps = nil
	prevAltID := c.curAltSlot
	c.curAltSlot = 0
	c.emitAssertDepth++
	err = c.emitLookaroundBody(n, inner, slot)
	c.emitAssertDepth--
	c.curAltSlot = prevAltID
	c.openCaps = savedOpenCaps
	return err
}

func (c *compilerState) emitLookaroundBody(n *astNode, inner *astNode, slot uint16) error {
	switch n.assertKind {
	case assertPositiveLookahead:
		enterIdx := len(c.prog)
		if err := c.emit(inst{Op: opAssert, Aux: slot}); err != nil {
			return err
		}
		if err := c.emitNode(inner); err != nil {
			return err
		}
		if err := c.emit(inst{Op: opMatch}); err != nil {
			return err
		}
		c.prog[enterIdx].Arg = uint32(len(c.prog))
		return nil

	case assertNegativeLookahead:
		enterIdx := len(c.prog)
		if err := c.emit(inst{Op: opAssertNot, Aux: slot}); err != nil {
			return err
		}
		if err := c.emitNode(inner); err != nil {
			return err
		}
		if err := c.emit(inst{Op: opMatch}); err != nil {
			return err
		}
		c.prog[enterIdx].Arg = uint32(len(c.prog))
		return nil

	case assertNonAtomicLookahead:
		enterIdx := len(c.prog)
		if err := c.emit(inst{Op: opAssertEnterNA, Aux: slot}); err != nil {
			return err
		}
		if err := c.emitNode(inner); err != nil {
			return err
		}
		c.prog[enterIdx].Arg = uint32(len(c.prog))
		return c.emit(inst{Op: opAssertExitNA, Aux: slot})

	case assertScanSubstring:
		if _, err := c.allocPosSlot(); err != nil {
			return err
		}
		if _, err := c.allocPosSlot(); err != nil {
			return err
		}
		if err := c.chargeMemory(bytesPerSCSSpec); err != nil {
			return err
		}
		scsIdx := uint32(len(c.scsSpecs))
		c.scsSpecs = append(c.scsSpecs, scsSpec{groups: n.groups})
		if err := c.emit(inst{Op: opAssertEnterSCS, Aux: slot, Arg: scsIdx}); err != nil {
			return err
		}
		if err := c.emitNode(inner); err != nil {
			return err
		}
		c.scsSpecs[scsIdx].exitPC = uint32(len(c.prog))
		return c.emit(inst{Op: opAssertExitSCS, Aux: slot})

	case assertPositiveLookbehind, assertNegativeLookbehind, assertNonAtomicLookbehind:
		var enterIdx int
		switch n.assertKind {
		case assertPositiveLookbehind:
			enterIdx = len(c.prog)
			if err := c.emit(inst{Op: opAssert, Aux: slot}); err != nil {
				return err
			}
		case assertNegativeLookbehind:
			enterIdx = len(c.prog)
			if err := c.emit(inst{Op: opAssertNot, Aux: slot}); err != nil {
				return err
			}
		case assertNonAtomicLookbehind:
			enterIdx = len(c.prog)
			if err := c.emit(inst{Op: opAssertEnterNA, Aux: slot}); err != nil {
				return err
			}
		}

		if err := c.emitLookbehindBranches(n, slot); err != nil {
			return err
		}

		if n.assertKind == assertNonAtomicLookbehind {
			c.prog[enterIdx].Arg = uint32(len(c.prog))
			return c.emit(inst{Op: opAssertExitNA, Aux: slot})
		}
		if err := c.emit(inst{Op: opMatch}); err != nil {
			return err
		}
		c.prog[enterIdx].Arg = uint32(len(c.prog))
		return nil
	}
	return nil
}

// possKetMinThreshold returns the 1-based iteration count at which PCRE2's
// OP_KETRPOS sets PCRE2_CALLOUT_BACKTRACK on an unbounded possessive loop, or
// 0 when OP_KETRPOS is not emitted.
func possKetMinThreshold(poss bool, repMin, repMax uint32, k astKind) uint32 {
	if !poss || repMax != unboundedRepeat {
		return 0
	}
	switch k {
	case astGroup, astAtomic, astCond, astSubroutine:
		if repMin == 0 {
			return 1
		}
		return repMin
	default:
		return 0
	}
}

func canFuseLiteralNode(n *astNode, utf bool) (flags uint8, byteLen int, ok bool) {
	if n == nil {
		return 0, 0, false
	}
	switch n.kind {
	case astByte:
		if utf {
			return 0, 0, false
		}
		return n.flags & flagCaseless, 1, true
	case astChar:
		if !utf {
			return 0, 0, false
		}
		if (n.flags & flagCaseless) != 0 {
			// NewTables forbids case mappings crossing the ASCII boundary, so
			// caseless ASCII astChar matches strictly on raw bytes via table Lower.
			if n.chRune >= 128 {
				return 0, 0, false
			}
			return flagCaseless, 1, true
		}
		// Exclude U+FFFD (so matchNoUTFCheck/optMatchInvalidUTF invalid-byte
		// decoding to RuneError stays on opChar) and any non-UTF-8 surrogate
		// under optNoUTFCheck.
		if n.chRune == utf8.RuneError {
			return 0, 0, false
		}
		sz := utf8.RuneLen(n.chRune)
		if sz <= 0 {
			return 0, 0, false
		}
		return 0, sz, true
	default:
		return 0, 0, false
	}
}

func (c *compilerState) emitConcat(children []*astNode) error {
	utf := (c.effOpts & optUTF) != 0
	for i := 0; i < len(children); {
		ch := children[i]
		fl, bLen, ok := canFuseLiteralNode(ch, utf)
		if !ok {
			if err := c.emitNode(ch); err != nil {
				return err
			}
			i++
			continue
		}
		// Scan maximal run of consecutive compatible literals fitting in uint16 Aux.
		j := i + 1
		totalBytes := bLen
		for j < len(children) {
			nextFl, nextLen, nextOK := canFuseLiteralNode(children[j], utf)
			if !nextOK || nextFl != fl || totalBytes+nextLen > 0xFFFF {
				break
			}
			totalBytes += nextLen
			j++
		}
		nodeCount := j - i
		if nodeCount < 2 {
			if err := c.emitNode(ch); err != nil {
				return err
			}
			i++
			continue
		}
		if err := c.chargeWork(uint64(nodeCount - 1)); err != nil {
			return err
		}
		if err := c.chargeMemory(uint64(totalBytes)); err != nil {
			return err
		}
		if uint64(len(c.literals))+uint64(totalBytes) > maxCompiledBlockBytes {
			return &CompileError{
				Code:    CompileErrPatternTooLarge,
				Offset:  len(c.pat),
				Message: "regular expression is too large",
			}
		}
		litOff := uint32(len(c.literals))
		var encBuf [utf8.UTFMax]byte
		caseless := (fl & flagCaseless) != 0
		for k := i; k < j; k++ {
			nd := children[k]
			if nd.kind == astByte {
				b := nd.ch
				if caseless {
					b = c.tables.ToLower(b)
				}
				c.literals = append(c.literals, b)
			} else if caseless {
				c.literals = append(c.literals, c.tables.ToLower(byte(nd.chRune)))
			} else {
				sz := encodeRuneUTF8(encBuf[:], nd.chRune)
				c.literals = append(c.literals, encBuf[:sz]...)
			}
		}
		if err := c.emit(inst{Op: opLiteral, Flags: fl, Aux: uint16(totalBytes), Arg: litOff}); err != nil {
			return err
		}
		i = j
	}
	return nil
}

func singleAtomRepeatOp(child *astNode) (opCode, uint32, bool) {
	switch child.kind {
	case astByte:
		return opRepeatByte, uint32(child.ch), true
	case astChar:
		return opRepeatChar, uint32(child.chRune), true
	case astDot:
		return opRepeatDot, 0, true
	case astProp:
		return opRepeatProp, 0, true
	case astUCPProp:
		return opRepeatUCPProp, uint32(child.propVal), true
	case astClass:
		return opRepeatClass, child.classIdx, true
	case astXClass:
		return opRepeatXClass, child.classIdx, true
	case astExtUni:
		return opRepeatExtUni, 0, true
	default:
		return 0, 0, false
	}
}

func isSingleAtomRepeatChild(k astKind) bool {
	switch k {
	case astByte, astChar, astAnyByte, astDot, astBSR, astProp, astUCPProp, astClass, astXClass, astExtUni, astBackref:
		return true
	default:
		return false
	}
}

// isIgnoredFalseCondRepeat reports whether PCRE2 ignores a quantifier on n
// because n compiles to a single-branch always-false conditional (a DEFINE
// group or a single-branch false VERSION conditional).
func isIgnoredFalseCondRepeat(n *astNode) bool {
	if n == nil {
		return false
	}
	if n.kind == astDefine {
		return true
	}
	return n.kind == astCond && n.condKind == condKindFalse && n.condCallout == nil && len(n.children) <= 1
}
