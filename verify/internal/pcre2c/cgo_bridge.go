// Package pcre2c provides a cgo-backed PCRE2 10.49 reference oracle for
// differential verification and benchmarking.
//
// Do not use raw backtick string literals in cgo source files in this package;
// keep string literals double-quoted so AST-rewriting tools that preprocess
// import "C" blocks remain syntax-preserving.
package pcre2c

/*
#cgo CFLAGS: -I${SRCDIR}/.pcre2/src -DHAVE_CONFIG_H -DPCRE2_CODE_UNIT_WIDTH=8 -DPCRE2_STATIC -DSUPPORT_PCRE2_8=1 -DSUPPORT_UNICODE=1 -DSUPPORT_JIT=1 -DHAVE_STDLIB_H=1 -DHAVE_STRING_H=1 -DHAVE_STDINT_H=1 -DHAVE_INTTYPES_H=1 -DHAVE_LIMITS_H=1 -std=c99 -O2
#cgo LDFLAGS: -L${SRCDIR}/.pcre2/build -lpcre2_oracle

#include <stdlib.h>
#include <string.h>
#include "pcre2_internal.h"

static const ucd_record* pcre2c_get_ucd(uint32_t cp) {
	if (cp > MAX_UTF_CODE_POINT) {
		return NULL;
	}
	return GET_UCD(cp);
}

static const uint8_t* pcre2c_default_tables(void) {
	return _pcre2_default_tables_8;
}

static void pcre2c_reset_match_data(pcre2_match_data_8 *md) {
	if (md != NULL) {
		if ((md->flags & PCRE2_MD_COPIED_SUBJECT) != 0) {
			if (md->subject != NULL) {
				md->memctl.free((void *)md->subject, md->memctl.memory_data);
				md->subject = NULL;
			}
			md->flags &= ~PCRE2_MD_COPIED_SUBJECT;
		}
		md->mark = NULL;
		md->startchar = 0;
		md->leftchar = 0;
		md->rightchar = 0;
		md->matchedby = PCRE2_MATCHEDBY_INTERPRETER;
	}
}

#define PCRE2C_MAX_MATCH_CALLOUTS 256

typedef struct {
	uint32_t callout_number;
	int has_callout_string;
	PCRE2_SPTR8 callout_string;
	PCRE2_SIZE callout_string_length;
	PCRE2_SIZE callout_string_offset;
	uint32_t capture_top;
	uint32_t capture_last;
	PCRE2_SIZE *captures;
	PCRE2_SIZE start_match;
	PCRE2_SIZE current_position;
	PCRE2_SIZE pattern_position;
	PCRE2_SIZE next_item_length;
	int has_mark;
	PCRE2_SPTR8 mark;
	PCRE2_SIZE mark_length;
	uint32_t callout_flags;
} pcre2c_callout_rec;

typedef struct {
	int has_fail;
	uint32_t fail_num;
	int fail_at;
	int has_error;
	uint32_t error_num;
	int error_at;
	int has_data;
	int32_t data_val;
	int record;
	int count;
	int total_count;
	int rec_count;
	pcre2c_callout_rec *records;
} pcre2c_callout_state;

static void pcre2c_reset_callout_records(pcre2c_callout_state *st) {
	if (st == NULL) {
		return;
	}
	if (st->records != NULL) {
		for (int i = 0; i < st->rec_count; i++) {
			if (st->records[i].captures != NULL) {
				free(st->records[i].captures);
				st->records[i].captures = NULL;
			}
		}
	}
	st->rec_count = 0;
	st->total_count = 0;
}

static void pcre2c_free_callout_state(pcre2c_callout_state *st) {
	if (st == NULL) {
		return;
	}
	pcre2c_reset_callout_records(st);
	if (st->records != NULL) {
		free(st->records);
		st->records = NULL;
	}
}

static int pcre2c_callout_fn(pcre2_callout_block_8 *cb, void *user_data) {
	pcre2c_callout_state *st = (pcre2c_callout_state *)user_data;
	if (st == NULL) {
		return 0;
	}
	st->total_count++;
	if (st->record && st->rec_count < PCRE2C_MAX_MATCH_CALLOUTS) {
		if (st->records == NULL) {
			st->records = (pcre2c_callout_rec *)calloc(PCRE2C_MAX_MATCH_CALLOUTS, sizeof(pcre2c_callout_rec));
		}
		if (st->records != NULL) {
			pcre2c_callout_rec *rec = &st->records[st->rec_count++];
			rec->callout_number = cb->callout_number;
			rec->has_callout_string = (cb->callout_string != NULL) ? 1 : 0;
			rec->callout_string = cb->callout_string;
			rec->callout_string_length = cb->callout_string_length;
			rec->callout_string_offset = cb->callout_string_offset;
			rec->capture_top = cb->capture_top;
			rec->capture_last = cb->capture_last;
			rec->captures = NULL;
			if (cb->capture_top > 1 && cb->offset_vector != NULL) {
				size_t nbytes = 2 * (size_t)cb->capture_top * sizeof(PCRE2_SIZE);
				rec->captures = (PCRE2_SIZE *)malloc(nbytes);
				if (rec->captures != NULL) {
					memcpy(rec->captures, cb->offset_vector, nbytes);
				}
			}
			rec->start_match = cb->start_match;
			rec->current_position = cb->current_position;
			rec->pattern_position = cb->pattern_position;
			rec->next_item_length = cb->next_item_length;
			if (cb->mark != NULL) {
				rec->has_mark = 1;
				rec->mark = cb->mark;
				rec->mark_length = (PCRE2_SIZE)(cb->mark[-1]);
			} else {
				rec->has_mark = 0;
				rec->mark = NULL;
				rec->mark_length = 0;
			}
			rec->callout_flags = cb->callout_flags;
		}
	}
	if (cb->callout_number != 99) {
		st->count++;
	}
	if (st->has_data) {
		return (int)st->data_val;
	}
	if (st->has_fail && cb->callout_number == st->fail_num && st->count >= st->fail_at) {
		return 1;
	}
	if (st->has_error && cb->callout_number == st->error_num && st->count >= st->error_at) {
		return PCRE2_ERROR_CALLOUT;
	}
	return 0;
}

static void pcre2c_set_callout(pcre2_match_context_8 *mctx, pcre2c_callout_state *st) {
	pcre2_set_callout_8(mctx, pcre2c_callout_fn, (void *)st);
}

static int pcre2c_is_terminal_ket_end(PCRE2_SPTR8 cc) {
	while (*cc == OP_ALT || *cc == OP_KET) {
		if (*cc == OP_ALT) {
			cc += GET(cc, 1);
		} else {
			cc += PRIV(OP_lengths)[OP_KET];
		}
	}
	return *cc == OP_END;
}

static uint8_t pcre2c_true_case_partner(uint8_t cu, int utf, int ucp, const uint8_t *tables) {
	if (cu < 128 || (!utf && !ucp)) {
		return tables[fcc_offset + cu];
	}
	if (!utf && ucp) {
		uint32_t oc = UCD_OTHERCASE(cu);
		if (oc < 256) {
			return (uint8_t)oc;
		}
	}
	return cu;
}

static int pcre2c_code_units_overlap(uint8_t a0, uint8_t a1, uint8_t b0, uint8_t b1) {
	return a0 == b0 || a0 == b1 || a1 == b0 || a1 == b1;
}

#define PCRE2C_REQ_UNSET    0xffffffffu
#define PCRE2C_REQ_NONE     0xfffffffeu
#define PCRE2C_REQ_CASELESS 0x00000001u

// pcre2c_step_inst advances cc past one PCRE2 bytecode instruction, matching
// pcre2_compile.c:find_recurse so bytecode scanners share one instruction-length
// implementation.
static PCRE2_SPTR8 pcre2c_step_inst(PCRE2_SPTR8 cc, int utf) {
	PCRE2_UCHAR8 op = *cc;
	if (op == OP_XCLASS || op == OP_ECLASS) {
		return cc + GET(cc, 1);
	}
	if (op == OP_CALLOUT_STR) {
		return cc + GET(cc, 1 + 2 * LINK_SIZE);
	}
	PCRE2_SPTR8 next = cc + PRIV(OP_lengths)[op];
	switch (op) {
	case OP_TYPESTAR:
	case OP_TYPEMINSTAR:
	case OP_TYPEPLUS:
	case OP_TYPEMINPLUS:
	case OP_TYPEQUERY:
	case OP_TYPEMINQUERY:
	case OP_TYPEUPTO:
	case OP_TYPEMINUPTO:
	case OP_TYPEEXACT:
	case OP_TYPEPOSSTAR:
	case OP_TYPEPOSPLUS:
	case OP_TYPEPOSQUERY:
	case OP_TYPEPOSUPTO:
		if (next[-1] == OP_PROP || next[-1] == OP_NOTPROP) {
			next += 2;
		}
		break;
	case OP_MARK:
	case OP_COMMIT_ARG:
	case OP_PRUNE_ARG:
	case OP_SKIP_ARG:
	case OP_THEN_ARG:
		next += cc[1];
		break;
	default:
		if (utf && op >= OP_CHAR && op <= OP_NOTPOSUPTOI) {
			if (HAS_EXTRALEN(next[-1])) {
				next += GET_EXTRALEN(next[-1]);
			}
		}
		break;
	}
	return next;
}

static PCRE2_SPTR8 pcre2c_find_ket(PCRE2_SPTR8 group) {
	PCRE2_SPTR8 p = group;
	do {
		p += GET(p, 1);
	} while (*p == OP_ALT);
	return p;
}

static PCRE2_SPTR8 pcre2c_skip_group(PCRE2_SPTR8 group) {
	PCRE2_SPTR8 ket = pcre2c_find_ket(group);
	return ket + PRIV(OP_lengths)[*ket];
}

static int pcre2c_is_define_group(PCRE2_SPTR8 group) {
	return (*group == OP_COND || *group == OP_SCOND) &&
		group[1 + LINK_SIZE] == OP_FALSE &&
		group[GET(group, 1)] != OP_ALT;
}

static PCRE2_SPTR8 pcre2c_first_significant_code(PCRE2_SPTR8 code, int skipassert) {
	for (;;) {
		switch ((int)*code) {
		case OP_ASSERT_NOT:
		case OP_ASSERTBACK:
		case OP_ASSERTBACK_NOT:
		case OP_ASSERTBACK_NA:
			if (!skipassert) {
				return code;
			}
			code = pcre2c_skip_group(code);
			break;
		case OP_WORD_BOUNDARY:
		case OP_NOT_WORD_BOUNDARY:
		case OP_UCP_WORD_BOUNDARY:
		case OP_NOT_UCP_WORD_BOUNDARY:
			if (!skipassert) {
				return code;
			}
			code += PRIV(OP_lengths)[*code];
			break;
		case OP_CALLOUT:
		case OP_CREF:
		case OP_DNCREF:
		case OP_RREF:
		case OP_DNRREF:
		case OP_FALSE:
		case OP_TRUE:
			code += PRIV(OP_lengths)[*code];
			break;
		case OP_CALLOUT_STR:
			code += GET(code, 1 + 2 * LINK_SIZE);
			break;
		case OP_SKIPZERO:
			code = pcre2c_skip_group(code + 1);
			break;
		case OP_COND:
		case OP_SCOND:
			if (!pcre2c_is_define_group(code)) {
				return code;
			}
			code = pcre2c_skip_group(code);
			break;
		case OP_MARK:
		case OP_COMMIT_ARG:
		case OP_PRUNE_ARG:
		case OP_SKIP_ARG:
		case OP_THEN_ARG:
			code += code[1] + PRIV(OP_lengths)[*code];
			break;
		default:
			return code;
		}
	}
}

static uint32_t pcre2c_find_firstassertedcu(
	PCRE2_SPTR8 code,
	uint32_t *flags,
	uint32_t inassert,
	int sound_caseless,
	int depth
) {
	uint32_t c = 0;
	uint32_t cflags = PCRE2C_REQ_NONE;
	*flags = PCRE2C_REQ_NONE;
	if (depth >= 512) {
		return 0;
	}
	do {
		uint32_t d = 0;
		uint32_t dflags = PCRE2C_REQ_NONE;
		int xl = (*code == OP_CBRA || *code == OP_SCBRA ||
			*code == OP_CBRAPOS || *code == OP_SCBRAPOS) ? IMM2_SIZE : 0;
		PCRE2_SPTR8 scode = pcre2c_first_significant_code(code + 1 + LINK_SIZE + xl, 1);
		PCRE2_UCHAR8 op = *scode;
		switch (op) {
		default:
			return 0;
		case OP_BRA:
		case OP_BRAPOS:
		case OP_CBRA:
		case OP_SCBRA:
		case OP_CBRAPOS:
		case OP_SCBRAPOS:
		case OP_ASSERT:
		case OP_ASSERT_NA:
		case OP_ONCE:
		case OP_SCRIPT_RUN:
			d = pcre2c_find_firstassertedcu(
				scode,
				&dflags,
				inassert + ((op == OP_ASSERT || op == OP_ASSERT_NA) ? 1u : 0u),
				sound_caseless,
				depth + 1
			);
			if (dflags >= PCRE2C_REQ_NONE) {
				return 0;
			}
			if (cflags >= PCRE2C_REQ_NONE) {
				c = d;
				cflags = dflags;
			} else if (c != d || cflags != dflags) {
				return 0;
			}
			break;
		case OP_EXACT:
			scode += IMM2_SIZE;
			// Fall through
		case OP_CHAR:
		case OP_PLUS:
		case OP_MINPLUS:
		case OP_POSPLUS:
			if (inassert == 0) {
				return 0;
			}
			if (cflags >= PCRE2C_REQ_NONE) {
				c = scode[1];
				cflags = 0;
			} else if (c != scode[1]) {
				return 0;
			}
			break;
		case OP_EXACTI:
			scode += IMM2_SIZE;
			// Fall through
		case OP_CHARI:
		case OP_PLUSI:
		case OP_MINPLUSI:
		case OP_POSPLUSI:
			if (inassert == 0 || scode[1] >= 0x80) {
				return 0;
			}
			if (cflags >= PCRE2C_REQ_NONE) {
				c = scode[1];
				cflags = PCRE2C_REQ_CASELESS;
			} else if (c != scode[1]) {
				return 0;
			} else if (sound_caseless) {
				cflags |= PCRE2C_REQ_CASELESS;
			}
			break;
		}
		code += GET(code, 1);
	} while (*code == OP_ALT);

	*flags = cflags;
	return c;
}

static void pcre2c_derive_regex_cu(
	PCRE2_SPTR8 code,
	int utf,
	int depth,
	uint32_t *out_fcu,
	uint32_t *out_fflags,
	uint32_t *out_rcu,
	uint32_t *out_rflags
);

static void pcre2c_derive_branch_cu(
	PCRE2_SPTR8 cc,
	int utf,
	int depth,
	uint32_t *out_fcu,
	uint32_t *out_fflags,
	uint32_t *out_rcu,
	uint32_t *out_rflags
) {
	uint32_t fcu = 0;
	uint32_t fflags = PCRE2C_REQ_UNSET;
	uint32_t rcu = 0;
	uint32_t rflags = PCRE2C_REQ_UNSET;

	for (;;) {
		PCRE2_UCHAR8 op = *cc;
		switch (op) {
		case OP_ALT:
		case OP_KET:
		case OP_KETRMAX:
		case OP_KETRMIN:
		case OP_KETRPOS:
		case OP_END:
			*out_fcu = fcu;
			*out_fflags = fflags;
			*out_rcu = rcu;
			*out_rflags = rflags;
			return;

		case OP_SOD:
		case OP_SOM:
		case OP_SET_SOM:
		case OP_NOT_WORD_BOUNDARY:
		case OP_WORD_BOUNDARY:
		case OP_NOT_UCP_WORD_BOUNDARY:
		case OP_UCP_WORD_BOUNDARY:
		case OP_EODN:
		case OP_EOD:
		case OP_DOLL:
		case OP_DOLLM:
		case OP_CIRC:
		case OP_CALLOUT:
		case OP_CALLOUT_STR:
		case OP_REVERSE:
		case OP_VREVERSE:
		case OP_MARK:
		case OP_PRUNE:
		case OP_PRUNE_ARG:
		case OP_SKIP:
		case OP_SKIP_ARG:
		case OP_THEN:
		case OP_THEN_ARG:
		case OP_COMMIT:
		case OP_COMMIT_ARG:
		case OP_FAIL:
		case OP_CLOSE:
			cc = pcre2c_step_inst(cc, utf);
			break;

		case OP_CIRCM:
		case OP_ACCEPT:
		case OP_ASSERT_ACCEPT:
			if (fflags == PCRE2C_REQ_UNSET) {
				fflags = PCRE2C_REQ_NONE;
			}
			cc = pcre2c_step_inst(cc, utf);
			break;

		case OP_SKIPZERO:
		case OP_BRAZERO:
		case OP_BRAMINZERO:
		case OP_BRAPOSZERO: {
			PCRE2_SPTR8 grp = cc + 1;
			if (!pcre2c_is_define_group(grp) && *grp >= OP_ONCE && fflags == PCRE2C_REQ_UNSET) {
				uint32_t sf = 0, sff = PCRE2C_REQ_UNSET, sr = 0, srf = PCRE2C_REQ_UNSET;
				pcre2c_derive_regex_cu(grp, utf, depth + 1, &sf, &sff, &sr, &srf);
				if (sff != PCRE2C_REQ_UNSET) {
					fflags = PCRE2C_REQ_NONE;
				}
			}
			cc = pcre2c_skip_group(grp);
			break;
		}

		case OP_ASSERT:
		case OP_ASSERT_NA: {
			uint32_t sf = 0, sff = PCRE2C_REQ_UNSET, sr = 0, srf = PCRE2C_REQ_UNSET;
			pcre2c_derive_regex_cu(cc, utf, depth + 1, &sf, &sff, &sr, &srf);
			if (sff < PCRE2C_REQ_NONE && srf < PCRE2C_REQ_NONE) {
				rcu = sr;
				rflags = srf;
			}
			cc = pcre2c_skip_group(cc);
			break;
		}

		case OP_ASSERT_NOT:
		case OP_ASSERTBACK:
		case OP_ASSERTBACK_NOT:
		case OP_ASSERTBACK_NA:
		case OP_ASSERT_SCS:
			cc = pcre2c_skip_group(cc);
			break;

		case OP_ONCE:
		case OP_SCRIPT_RUN:
		case OP_BRA:
		case OP_BRAPOS:
		case OP_CBRA:
		case OP_CBRAPOS:
		case OP_COND:
		case OP_SBRA:
		case OP_SBRAPOS:
		case OP_SCBRA:
		case OP_SCBRAPOS:
		case OP_SCOND: {
			if (pcre2c_is_define_group(cc)) {
				cc = pcre2c_skip_group(cc);
				break;
			}
			uint32_t sf = 0, sff = PCRE2C_REQ_UNSET, sr = 0, srf = PCRE2C_REQ_UNSET;
			pcre2c_derive_regex_cu(cc, utf, depth + 1, &sf, &sff, &sr, &srf);
			if (fflags == PCRE2C_REQ_UNSET && sff != PCRE2C_REQ_UNSET) {
				if (sff < PCRE2C_REQ_NONE) {
					fcu = sf;
					fflags = sff;
				} else {
					fflags = PCRE2C_REQ_NONE;
				}
			} else if (sff < PCRE2C_REQ_NONE && srf >= PCRE2C_REQ_NONE) {
				sr = sf;
				srf = sff;
			}
			if (srf < PCRE2C_REQ_NONE) {
				rcu = sr;
				rflags = srf;
			}
			cc = pcre2c_skip_group(cc);
			break;
		}

		case OP_CHAR:
		case OP_PLUS:
		case OP_MINPLUS:
		case OP_POSPLUS:
		case OP_EXACT: {
			PCRE2_SPTR8 char_ptr = (op == OP_EXACT) ? (cc + 1 + IMM2_SIZE) : (cc + 1);
			PCRE2_SPTR8 next_cc = pcre2c_step_inst(cc, utf);
			int mclen = (int)(next_cc - char_ptr);
			uint8_t first_byte = char_ptr[0];
			uint8_t last_byte = next_cc[-1];
			if (fflags == PCRE2C_REQ_UNSET) {
				fcu = first_byte;
				fflags = 0;
				if (mclen > 1 || op == OP_EXACT) {
					rcu = last_byte;
					rflags = 0;
				}
			} else {
				rcu = last_byte;
				rflags = 0;
			}
			cc = next_cc;
			break;
		}

		case OP_CHARI:
		case OP_PLUSI:
		case OP_MINPLUSI:
		case OP_POSPLUSI:
		case OP_EXACTI: {
			PCRE2_SPTR8 char_ptr = (op == OP_EXACTI) ? (cc + 1 + IMM2_SIZE) : (cc + 1);
			PCRE2_SPTR8 next_cc = pcre2c_step_inst(cc, utf);
			int mclen = (int)(next_cc - char_ptr);
			if (fflags == PCRE2C_REQ_UNSET) {
				if (mclen == 1) {
					fcu = char_ptr[0];
					fflags = PCRE2C_REQ_CASELESS;
					if (op == OP_EXACTI) {
						rcu = char_ptr[0];
						rflags = PCRE2C_REQ_CASELESS;
					}
				} else {
					fflags = PCRE2C_REQ_NONE;
					rflags = PCRE2C_REQ_NONE;
				}
			} else if (mclen == 1) {
				rcu = char_ptr[0];
				rflags = PCRE2C_REQ_CASELESS;
			}
			cc = next_cc;
			break;
		}

		default:
			if (fflags == PCRE2C_REQ_UNSET) {
				fflags = PCRE2C_REQ_NONE;
			}
			cc = pcre2c_step_inst(cc, utf);
			break;
		}
	}
}

static void pcre2c_derive_regex_cu(
	PCRE2_SPTR8 code,
	int utf,
	int depth,
	uint32_t *out_fcu,
	uint32_t *out_fflags,
	uint32_t *out_rcu,
	uint32_t *out_rflags
) {
	if (depth >= 512) {
		*out_fcu = 0;
		*out_fflags = PCRE2C_REQ_NONE;
		*out_rcu = 0;
		*out_rflags = PCRE2C_REQ_NONE;
		return;
	}
	PCRE2_UCHAR8 gop = *code;
	if ((gop == OP_COND || gop == OP_SCOND) && code[GET(code, 1)] != OP_ALT) {
		*out_fcu = 0;
		*out_fflags = PCRE2C_REQ_NONE;
		*out_rcu = 0;
		*out_rflags = PCRE2C_REQ_NONE;
		return;
	}

	uint32_t firstcu = 0, reqcu = 0;
	uint32_t firstcuflags = PCRE2C_REQ_UNSET, reqcuflags = PCRE2C_REQ_UNSET;
	int branch_idx = 0;
	PCRE2_SPTR8 br = code;
	for (;;) {
		PCRE2_SPTR8 cc = br + 1 + LINK_SIZE;
		PCRE2_UCHAR8 bop = *br;
		if (bop == OP_CBRA || bop == OP_SCBRA || bop == OP_CBRAPOS || bop == OP_SCBRAPOS) {
			cc += IMM2_SIZE;
		}
		if (branch_idx == 0 && (gop == OP_COND || gop == OP_SCOND) &&
			*cc >= OP_CREF && *cc <= OP_TRUE) {
			cc += PRIV(OP_lengths)[*cc];
		}

		uint32_t bf = 0, bff = PCRE2C_REQ_UNSET, brq = 0, brqf = PCRE2C_REQ_UNSET;
		pcre2c_derive_branch_cu(cc, utf, depth, &bf, &bff, &brq, &brqf);

		if (branch_idx == 0) {
			firstcu = bf;
			firstcuflags = bff;
			reqcu = brq;
			reqcuflags = brqf;
		} else {
			if (firstcuflags != bff || firstcu != bf) {
				if (firstcuflags < PCRE2C_REQ_NONE && reqcuflags >= PCRE2C_REQ_NONE) {
					reqcu = firstcu;
					reqcuflags = firstcuflags;
				}
				firstcuflags = PCRE2C_REQ_NONE;
			}
			if (firstcuflags >= PCRE2C_REQ_NONE && bff < PCRE2C_REQ_NONE && brqf >= PCRE2C_REQ_NONE) {
				brq = bf;
				brqf = bff;
			}
			if (reqcuflags != brqf || reqcu != brq) {
				reqcuflags = PCRE2C_REQ_NONE;
			} else {
				reqcu = brq;
			}
		}

		branch_idx++;
		br += GET(br, 1);
		if (*br != OP_ALT) {
			break;
		}
	}

	*out_fcu = firstcu;
	*out_fflags = firstcuflags;
	*out_rcu = reqcu;
	*out_rflags = reqcuflags;
}

static int pcre2c_upstream_sets_caseless(uint32_t cu, uint32_t flags, int utf, int ucp, const uint8_t *tables) {
	if ((flags & PCRE2C_REQ_CASELESS) == 0) {
		return 0;
	}
	if (cu < 128 || (!utf && !ucp && cu < 255)) {
		return tables[fcc_offset + cu] != cu;
	}
	if (ucp && !utf && UCD_OTHERCASE(cu) != cu) {
		return 1;
	}
	return 0;
}

static void pcre2c_rewrite_caseless_ascii(pcre2_real_code *c, int utf, int use_partner) {
	PCRE2_UCHAR8 *cc = (PCRE2_UCHAR8 *)((uint8_t *)c + c->code_start);
	while (*cc != OP_END) {
		PCRE2_UCHAR8 *next = (PCRE2_UCHAR8 *)pcre2c_step_inst(cc, utf);
		PCRE2_UCHAR8 op = *cc;
		if (op == OP_CHARI) {
			uint8_t ch = cc[1];
			if (ch < 0x80) {
				cc[0] = OP_CHAR;
				if (use_partner) {
					cc[1] = c->tables[fcc_offset + ch];
				}
			}
		} else if (op >= OP_STARI && op <= OP_POSUPTOI) {
			PCRE2_UCHAR8 *ch_ptr = (op == OP_UPTOI || op == OP_MINUPTOI || op == OP_POSUPTOI || op == OP_EXACTI)
				? (cc + 1 + IMM2_SIZE)
				: (cc + 1);
			uint8_t ch = *ch_ptr;
			if (ch < 0x80) {
				cc[0] = (PCRE2_UCHAR8)(op - (OP_STARI - OP_STAR));
				if (use_partner) {
					*ch_ptr = c->tables[fcc_offset + ch];
				}
			}
		}
		cc = next;
	}
}

static int pcre2c_compute_custom_ascii_study_bits(
	const pcre2_real_code *base,
	int utf,
	int ucp,
	uint32_t *out_flags,
	uint32_t *out_first_cu,
	uint8_t out_bitmap[32]
) {
	memset(out_bitmap, 0, 32);
	*out_flags = 0;
	*out_first_cu = 0;
	if ((base->flags & PCRE2_STARTLINE) != 0) {
		return 0;
	}

	pcre2_real_code *c1 = (pcre2_real_code *)pcre2_code_copy_with_tables_8((const pcre2_code_8 *)base);
	if (c1 == NULL) {
		return 0;
	}
	pcre2_real_code *c2 = (pcre2_real_code *)pcre2_code_copy_with_tables_8((const pcre2_code_8 *)base);
	if (c2 == NULL) {
		pcre2_code_free_8((pcre2_code_8 *)c1);
		return 0;
	}

	c1->flags &= ~(PCRE2_FIRSTSET | PCRE2_FIRSTCASELESS | PCRE2_FIRSTMAPSET);
	c1->first_codeunit = 0;
	memset(c1->start_bitmap, 0, 32);
	c2->flags &= ~(PCRE2_FIRSTSET | PCRE2_FIRSTCASELESS | PCRE2_FIRSTMAPSET);
	c2->first_codeunit = 0;
	memset(c2->start_bitmap, 0, 32);

	pcre2c_rewrite_caseless_ascii(c1, utf, 0);
	pcre2c_rewrite_caseless_ascii(c2, utf, 1);
	(void)PRIV(study)(c1);
	(void)PRIV(study)(c2);

	int have_bits = ((c1->flags & (PCRE2_FIRSTMAPSET | PCRE2_FIRSTSET)) != 0) &&
		((c2->flags & (PCRE2_FIRSTMAPSET | PCRE2_FIRSTSET)) != 0);
	if (have_bits) {
		for (int i = 0; i < 32; i++) {
			out_bitmap[i] = (uint8_t)(c1->start_bitmap[i] | c2->start_bitmap[i]);
		}
		int promote = 1;
		int a = -1;
		int b = -1;
		for (int byte_idx = 0; byte_idx < 32; byte_idx++) {
			uint8_t x = out_bitmap[byte_idx];
			if (x == 0) {
				continue;
			}
			if ((x & (uint8_t)(x - 1u)) != 0) {
				promote = 0;
				break;
			}
			int c = byte_idx * 8;
			for (uint8_t tmp = x; tmp > 1; tmp >>= 1) {
				c++;
			}
			if (utf && c > 127) {
				promote = 0;
				break;
			}
			if (a < 0) {
				a = c;
			} else if (b < 0) {
				if ((utf || ucp) && UCD_CASESET(c) != 0) {
					promote = 0;
					break;
				}
				if (pcre2c_true_case_partner((uint8_t)c, utf, ucp, base->tables) != (uint8_t)a) {
					promote = 0;
					break;
				}
				b = c;
			} else {
				promote = 0;
				break;
			}
		}
		if (promote && a >= 0) {
			*out_first_cu = (uint32_t)a;
			*out_flags = PCRE2_FIRSTSET | (b >= 0 ? PCRE2_FIRSTCASELESS : 0);
		} else {
			*out_flags = PCRE2_FIRSTMAPSET;
		}
	}

	pcre2_code_free_8((pcre2_code_8 *)c1);
	pcre2_code_free_8((pcre2_code_8 *)c2);
	return have_bits;
}

static uint32_t pcre2c_study_only_minlength(const pcre2_real_code *re) {
	pcre2_real_code *tmp = (pcre2_real_code *)pcre2_code_copy_with_tables_8((const pcre2_code_8 *)re);
	if (tmp == NULL) {
		return re->minlength;
	}
	tmp->flags |= PCRE2_FIRSTSET;
	tmp->minlength = 0;
	(void)PRIV(study)(tmp);
	uint32_t m = tmp->minlength;
	pcre2_code_free_8((pcre2_code_8 *)tmp);
	return m;
}

static PCRE2_SIZE pcre2c_skip_pso_header(
	PCRE2_SPTR8 pattern,
	PCRE2_SIZE patlen,
	uint32_t options
) {
	if (pattern == NULL || (options & PCRE2_LITERAL) != 0) {
		return 0;
	}
	typedef struct {
		const char *name;
		uint16_t length;
		uint16_t is_limit;
	} pcre2c_pso_entry;
	static const pcre2c_pso_entry entries[] = {
		{ STRING_UTF8_RIGHTPAR,              5, 0 },
		{ STRING_UTF_RIGHTPAR,               4, 0 },
		{ STRING_UCP_RIGHTPAR,               4, 0 },
		{ STRING_NOTEMPTY_RIGHTPAR,          9, 0 },
		{ STRING_NOTEMPTY_ATSTART_RIGHTPAR, 17, 0 },
		{ STRING_NO_AUTO_POSSESS_RIGHTPAR,  16, 0 },
		{ STRING_NO_DOTSTAR_ANCHOR_RIGHTPAR,18, 0 },
		{ STRING_NO_JIT_RIGHTPAR,            7, 0 },
		{ STRING_NO_START_OPT_RIGHTPAR,     13, 0 },
		{ STRING_CASELESS_RESTRICT_RIGHTPAR,18, 0 },
		{ STRING_TURKISH_CASING_RIGHTPAR,   15, 0 },
		{ STRING_LIMIT_HEAP_EQ,             11, 1 },
		{ STRING_LIMIT_MATCH_EQ,            12, 1 },
		{ STRING_LIMIT_DEPTH_EQ,            12, 1 },
		{ STRING_LIMIT_RECURSION_EQ,        16, 1 },
		{ STRING_CR_RIGHTPAR,                3, 0 },
		{ STRING_LF_RIGHTPAR,                3, 0 },
		{ STRING_CRLF_RIGHTPAR,              5, 0 },
		{ STRING_ANY_RIGHTPAR,               4, 0 },
		{ STRING_NUL_RIGHTPAR,               4, 0 },
		{ STRING_ANYCRLF_RIGHTPAR,           8, 0 },
		{ STRING_BSR_ANYCRLF_RIGHTPAR,      12, 0 },
		{ STRING_BSR_UNICODE_RIGHTPAR,      12, 0 }
	};
	const size_t entry_count = sizeof(entries) / sizeof(entries[0]);
	PCRE2_SIZE skipatstart = 0;
	while (patlen - skipatstart >= 2 &&
		pattern[skipatstart] == CHAR_LEFT_PARENTHESIS &&
		pattern[skipatstart + 1] == CHAR_ASTERISK) {
		size_t i;
		for (i = 0; i < entry_count; i++) {
			const pcre2c_pso_entry *p = &entries[i];
			if (patlen - skipatstart - 2 >= p->length &&
				PRIV(strncmp_c8)(pattern + skipatstart + 2, p->name, p->length) == 0) {
				skipatstart += p->length + 2;
				if (p->is_limit) {
					uint32_t c = 0;
					PCRE2_SIZE pp = skipatstart;
					while (pp < patlen && pattern[pp] >= CHAR_0 && pattern[pp] <= CHAR_9) {
						if (c > UINT32_MAX / 10 - 1) {
							break;
						}
						c = c * 10 + (uint32_t)(pattern[pp++] - CHAR_0);
					}
					if (pp >= patlen || pp == skipatstart || pattern[pp] != CHAR_RIGHT_PARENTHESIS) {
						return skipatstart;
					}
					skipatstart = pp + 1;
				}
				break;
			}
		}
		if (i >= entry_count) {
			break;
		}
	}
	return skipatstart;
}

static uint32_t pcre2c_overall_options(const pcre2_code_8 *code) {
	if (code == NULL) {
		return 0;
	}
	return ((const pcre2_real_code *)code)->overall_options;
}

static void pcre2c_extract_probe_cu(
	const pcre2_code_8 *probe_code,
	int *out_has_first,
	uint32_t *out_first_cu,
	int *out_first_caseless,
	int *out_has_req,
	uint32_t *out_req_cu,
	int *out_req_caseless
) {
	const pcre2_real_code *re = (const pcre2_real_code *)probe_code;
	*out_has_first = (re->flags & PCRE2_FIRSTSET) != 0;
	*out_first_cu = re->first_codeunit;
	*out_first_caseless = (re->flags & PCRE2_FIRSTCASELESS) != 0;
	*out_has_req = (re->flags & PCRE2_LASTSET) != 0;
	*out_req_cu = re->last_codeunit;
	*out_req_caseless = (re->flags & PCRE2_LASTCASELESS) != 0;
}

typedef struct {
	int utf;
	int ucp;
	int from_study;
	int has_custom_ascii_fcc;
	int cand_0xff;
	int cand_custom_ascii;
	int cand_study;
	int cand_asserted;
} pcre2c_start_opt_cands;

static int pcre2c_classify_start_opt_candidates(
	const pcre2_code_8 *code,
	pcre2c_start_opt_cands *out
) {
	memset(out, 0, sizeof(*out));
	if (code == NULL) {
		return 0;
	}
	const pcre2_real_code *re = (const pcre2_real_code *)code;
	if ((re->optimization_flags & PCRE2_OPTIM_START_OPTIMIZE) == 0) {
		return 0;
	}
	out->utf = (re->overall_options & PCRE2_UTF) != 0;
	out->ucp = (re->overall_options & PCRE2_UCP) != 0;
	if ((re->flags & PCRE2_FIRSTSET) != 0) {
		for (int i = 0; i < 32; i++) {
			if (re->start_bitmap[i] != 0) {
				out->from_study = 1;
				break;
			}
		}
	}
	out->has_custom_ascii_fcc = (out->utf || out->ucp) &&
		memcmp(re->tables + fcc_offset, PRIV(default_tables) + fcc_offset, 128) != 0;
	out->cand_0xff = !out->utf && !out->ucp && re->tables[fcc_offset + 0xFF] != 0xFF &&
		(((re->flags & (PCRE2_FIRSTSET | PCRE2_FIRSTCASELESS)) == PCRE2_FIRSTSET && !out->from_study && re->first_codeunit == 0xFF) ||
			((re->flags & (PCRE2_LASTSET | PCRE2_LASTCASELESS)) == PCRE2_LASTSET && re->last_codeunit == 0xFF));
	out->cand_custom_ascii = out->has_custom_ascii_fcc && (out->from_study || (re->flags & PCRE2_FIRSTMAPSET) != 0);
	out->cand_study = out->from_study && (re->flags & PCRE2_LASTSET) != 0;
	if (!out->from_study && (re->flags & PCRE2_FIRSTSET) != 0) {
		PCRE2_SPTR8 cc = (PCRE2_SPTR8)((const uint8_t *)re + re->code_start);
		while (*cc != OP_END) {
			if (*cc == OP_ASSERT || *cc == OP_ASSERT_NA) {
				out->cand_asserted = 1;
				break;
			}
			cc = pcre2c_step_inst(cc, out->utf);
		}
	}
	return out->cand_0xff || out->cand_custom_ascii || out->cand_study || out->cand_asserted;
}

static int pcre2c_needs_direct_cu_probe(const pcre2_code_8 *code) {
	pcre2c_start_opt_cands cands;
	if (!pcre2c_classify_start_opt_candidates(code, &cands)) {
		return 0;
	}
	return cands.cand_0xff || cands.cand_asserted;
}

static pcre2_code_8 *pcre2c_clone_sound_start_opt_ex(
	const pcre2_code_8 *code,
	int has_probe,
	int probe_has_first,
	int probe_has_req,
	uint32_t probe_req_cu,
	int probe_req_caseless
) {
	pcre2c_start_opt_cands cands;
	if (!pcre2c_classify_start_opt_candidates(code, &cands)) {
		return NULL;
	}
	const pcre2_real_code *re = (const pcre2_real_code *)code;
	int utf = cands.utf;
	int ucp = cands.ucp;
	int from_study = cands.from_study;
	int has_custom_ascii_fcc = cands.has_custom_ascii_fcc;
	int cand_0xff = cands.cand_0xff;
	int cand_custom_ascii = cands.cand_custom_ascii;
	int cand_study = cands.cand_study;
	int cand_asserted = cands.cand_asserted;

	PCRE2_SPTR8 codestart = (PCRE2_SPTR8)((const uint8_t *)re + re->code_start);
	uint32_t d_fcu = 0, d_fflags = PCRE2C_REQ_UNSET, d_rcu = 0, d_rflags = PCRE2C_REQ_UNSET;
	if (cand_0xff || cand_asserted) {
		pcre2c_derive_regex_cu(codestart, utf, 0, &d_fcu, &d_fflags, &d_rcu, &d_rflags);
		if (has_probe && !probe_has_first && d_fflags < PCRE2C_REQ_NONE) {
			if (d_rflags == PCRE2C_REQ_UNSET) {
				d_rcu = d_fcu;
				d_rflags = d_fflags;
			}
			d_fcu = 0;
			d_fflags = PCRE2C_REQ_NONE;
		}
		if ((re->flags & PCRE2_HASACCEPT) != 0) {
			d_rcu = 0;
			d_rflags = PCRE2C_REQ_NONE;
		}
	}

	int bug_0xff_first = 0;
	int bug_0xff_last = 0;
	if (cand_0xff) {
		if ((re->flags & (PCRE2_FIRSTSET | PCRE2_FIRSTCASELESS)) == PCRE2_FIRSTSET &&
			!from_study && re->first_codeunit == 0xFF &&
			(!has_probe || probe_has_first) &&
			d_fflags < PCRE2C_REQ_NONE && d_fcu == 0xFF && (d_fflags & PCRE2C_REQ_CASELESS) != 0) {
			bug_0xff_first = 1;
		}
		if ((re->flags & (PCRE2_LASTSET | PCRE2_LASTCASELESS)) == PCRE2_LASTSET &&
			re->last_codeunit == 0xFF) {
			if ((d_rflags < PCRE2C_REQ_NONE && d_rcu == 0xFF && (d_rflags & PCRE2C_REQ_CASELESS) != 0) ||
				(!has_probe && d_rflags == PCRE2C_REQ_UNSET && re->first_codeunit != 0xFF &&
					d_fflags < PCRE2C_REQ_NONE && d_fcu == 0xFF && (d_fflags & PCRE2C_REQ_CASELESS) != 0)) {
				bug_0xff_last = 1;
			}
		}
	}

	int is_asserted_first = 0;
	int bug_asserted_caseless = 0;
	int bug_asserted = 0;
	int ast_has_req = ((re->flags & PCRE2_LASTSET) != 0) || (has_probe && probe_has_req);
	if (cand_asserted) {
		uint32_t up_acu_flags = PCRE2C_REQ_NONE;
		uint32_t up_acu = pcre2c_find_firstassertedcu(codestart, &up_acu_flags, 0, 0, 0);
		if (up_acu_flags < PCRE2C_REQ_NONE && re->first_codeunit == up_acu) {
			if (has_probe) {
				if (!probe_has_first) {
					is_asserted_first = 1;
				}
			} else {
				int direct_match = 0;
				if (d_fflags < PCRE2C_REQ_NONE && d_fcu == re->first_codeunit) {
					int want_cl = pcre2c_upstream_sets_caseless(d_fcu, d_fflags, utf, ucp, re->tables);
					if ((((re->flags & PCRE2_FIRSTCASELESS) != 0) ? 1 : 0) == want_cl) {
						direct_match = 1;
					}
				}
				if (!direct_match) {
					is_asserted_first = 1;
				}
			}
		}
		if (is_asserted_first) {
			if ((re->flags & PCRE2_FIRSTCASELESS) == 0) {
				uint32_t snd_flags = PCRE2C_REQ_NONE;
				uint32_t snd_acu = pcre2c_find_firstassertedcu(codestart, &snd_flags, 0, 1, 0);
				if (snd_flags >= PCRE2C_REQ_NONE) {
					bug_asserted = 1;
				} else if (snd_acu == re->first_codeunit &&
					(snd_flags & PCRE2C_REQ_CASELESS) != 0) {
					if (pcre2c_true_case_partner((uint8_t)snd_acu, utf, ucp, re->tables) != (uint8_t)snd_acu) {
						bug_asserted_caseless = 1;
					}
				}
			}

			uint8_t f0 = (uint8_t)re->first_codeunit;
			uint8_t f1 = (((re->flags & PCRE2_FIRSTCASELESS) != 0) || bug_0xff_first || bug_asserted_caseless)
				? pcre2c_true_case_partner(f0, utf, ucp, re->tables)
				: f0;
			if ((re->flags & PCRE2_LASTSET) != 0) {
				uint8_t r0 = (uint8_t)re->last_codeunit;
				uint8_t r1 = (((re->flags & PCRE2_LASTCASELESS) != 0) || bug_0xff_last)
					? pcre2c_true_case_partner(r0, utf, ucp, re->tables)
					: r0;
				if (pcre2c_code_units_overlap(f0, f1, r0, r1)) {
					bug_asserted = 1;
				}
			} else if ((re->overall_options & PCRE2_ANCHORED) != 0 && re->minlength == 2) {
				int has_req = 0;
				uint8_t r0 = 0;
				int r_caseless = 0;
				if (has_probe) {
					if (probe_has_req) {
						has_req = 1;
						r0 = (uint8_t)probe_req_cu;
						r_caseless = probe_req_caseless ||
							(!utf && !ucp && r0 == 0xFF && re->tables[fcc_offset + 0xFF] != 0xFF &&
								d_rflags < PCRE2C_REQ_NONE && d_rcu == 0xFF && (d_rflags & PCRE2C_REQ_CASELESS) != 0);
					}
				} else if (d_rflags < PCRE2C_REQ_NONE) {
					has_req = 1;
					r0 = (uint8_t)d_rcu;
					r_caseless = (d_rflags & PCRE2C_REQ_CASELESS) != 0;
				} else if (d_rflags == PCRE2C_REQ_UNSET && d_fflags < PCRE2C_REQ_NONE && d_fcu != re->first_codeunit) {
					has_req = 1;
					r0 = (uint8_t)d_fcu;
					r_caseless = (d_fflags & PCRE2C_REQ_CASELESS) != 0;
				}
				if (has_req) {
					ast_has_req = 1;
					uint8_t r1 = r_caseless
						? pcre2c_true_case_partner(r0, utf, ucp, re->tables)
						: r0;
					if (pcre2c_code_units_overlap(f0, f1, r0, r1) && pcre2c_study_only_minlength(re) <= 1) {
						bug_asserted = 1;
					}
				}
			}
		}
	}

	int bug_study = 0;
	if (cand_study) {
		uint8_t f0 = (uint8_t)re->first_codeunit;
		uint8_t f1 = ((re->flags & PCRE2_FIRSTCASELESS) != 0)
			? pcre2c_true_case_partner(f0, utf, ucp, re->tables)
			: f0;
		uint8_t r0 = (uint8_t)re->last_codeunit;
		uint8_t r1 = (((re->flags & PCRE2_LASTCASELESS) != 0) || bug_0xff_last)
			? pcre2c_true_case_partner(r0, utf, ucp, re->tables)
			: r0;
		if (pcre2c_code_units_overlap(f0, f1, r0, r1)) {
			bug_study = 1;
		}
	}

	int bug_custom_ascii = 0;
	uint32_t ca_flags = 0;
	uint32_t ca_first_cu = 0;
	uint8_t ca_bitmap[32] = {0};
	if (cand_custom_ascii && !bug_asserted) {
		if (pcre2c_compute_custom_ascii_study_bits(re, utf, ucp, &ca_flags, &ca_first_cu, ca_bitmap)) {
			uint32_t cur_flags = re->flags & (PCRE2_FIRSTSET | PCRE2_FIRSTCASELESS | PCRE2_FIRSTMAPSET);
			if (ca_flags != cur_flags ||
				((ca_flags & PCRE2_FIRSTSET) != 0 && ca_first_cu != re->first_codeunit) ||
				((ca_flags & PCRE2_FIRSTMAPSET) != 0 && memcmp(ca_bitmap, re->start_bitmap, 32) != 0)) {
				bug_custom_ascii = 1;
			}
		}
	}

	if (!bug_0xff_first && !bug_0xff_last && !bug_asserted_caseless &&
		!bug_asserted && !bug_study && !bug_custom_ascii) {
		return NULL;
	}

	pcre2_real_code *copy = (pcre2_real_code *)pcre2_code_copy_with_tables_8((const pcre2_code_8 *)re);
	if (copy == NULL) {
		return NULL;
	}
	if (bug_0xff_first) {
		copy->flags |= PCRE2_FIRSTCASELESS;
	}
	if (bug_0xff_last) {
		copy->flags |= PCRE2_LASTCASELESS;
	}
	if (bug_asserted_caseless && !bug_asserted) {
		copy->flags |= PCRE2_FIRSTCASELESS;
	}
	if (bug_asserted) {
		copy->flags &= ~(PCRE2_FIRSTSET | PCRE2_FIRSTCASELESS | PCRE2_FIRSTMAPSET);
		copy->first_codeunit = 0;
		memset(copy->start_bitmap, 0, 32);
		copy->minlength = 0;
		(void)PRIV(study)(copy);
		if (has_custom_ascii_fcc) {
			uint32_t s_flags = 0, s_fcu = 0;
			uint8_t s_bmap[32] = {0};
			copy->flags &= ~(PCRE2_FIRSTSET | PCRE2_FIRSTCASELESS | PCRE2_FIRSTMAPSET);
			copy->first_codeunit = 0;
			memset(copy->start_bitmap, 0, 32);
			if (pcre2c_compute_custom_ascii_study_bits(copy, utf, ucp, &s_flags, &s_fcu, s_bmap)) {
				copy->flags |= s_flags;
				copy->first_codeunit = s_fcu;
				memcpy(copy->start_bitmap, s_bmap, 32);
			}
		}
		uint32_t minmin = (ast_has_req || (copy->flags & PCRE2_FIRSTMAPSET) != 0) ? 1u : 0u;
		if (copy->minlength < minmin) {
			copy->minlength = minmin;
		}
	} else if (bug_custom_ascii) {
		copy->flags &= ~(PCRE2_FIRSTSET | PCRE2_FIRSTCASELESS | PCRE2_FIRSTMAPSET);
		copy->flags |= ca_flags;
		copy->first_codeunit = ca_first_cu;
		memcpy(copy->start_bitmap, ca_bitmap, 32);
	}

	if ((from_study || is_asserted_first || bug_asserted || bug_custom_ascii) &&
		(copy->flags & (PCRE2_FIRSTSET | PCRE2_LASTSET)) == (PCRE2_FIRSTSET | PCRE2_LASTSET)) {
		uint8_t cf0 = (uint8_t)copy->first_codeunit;
		uint8_t cf1 = ((copy->flags & PCRE2_FIRSTCASELESS) != 0)
			? pcre2c_true_case_partner(cf0, utf, ucp, copy->tables)
			: cf0;
		uint8_t cr0 = (uint8_t)copy->last_codeunit;
		uint8_t cr1 = ((copy->flags & PCRE2_LASTCASELESS) != 0)
			? pcre2c_true_case_partner(cr0, utf, ucp, copy->tables)
			: cr0;
		if (pcre2c_code_units_overlap(cf0, cf1, cr0, cr1)) {
			copy->flags &= ~(PCRE2_LASTSET | PCRE2_LASTCASELESS);
			copy->last_codeunit = 0;
		}
	}
	return (pcre2_code_8 *)copy;
}

static int pcre2c_scan_lookbehind_flags(const pcre2_code_8 *code) {
	if (code == NULL) {
		return 0;
	}
	const pcre2_real_code *re = (const pcre2_real_code *)code;
	int utf = (re->overall_options & PCRE2_UTF) != 0;
	int nl_any = (re->newline_convention == PCRE2_NEWLINE_ANY);
	int nl_crlf = (re->newline_convention == PCRE2_NEWLINE_CRLF);
	int flags = 0;
	int quant_count = 0;
	if ((re->flags & (PCRE2_NOTEMPTY_SET | PCRE2_NE_ATST_SET)) != 0) {
		flags |= 8;
	}
	if ((re->flags & PCRE2_NE_ATST_SET) != 0) {
		flags |= 128;
	}
	PCRE2_SPTR8 cc = (PCRE2_SPTR8)((const uint8_t *)re + re->code_start);
	for (;;) {
		PCRE2_UCHAR8 op = *cc;
		if (op == OP_END) {
			if (quant_count > 1) {
				flags |= 64;
			}
			return flags;
		}
		PCRE2_SPTR8 next = pcre2c_step_inst(cc, utf);
		switch (op) {
		case OP_VREVERSE:
			flags |= 2 | 4 | 32;
			break;

		case OP_REVERSE:
		case OP_WORD_BOUNDARY:
		case OP_NOT_WORD_BOUNDARY:
		case OP_UCP_WORD_BOUNDARY:
		case OP_NOT_UCP_WORD_BOUNDARY:
			flags |= 4;
			break;

		case OP_ASSERT:
		case OP_ASSERT_NOT:
			flags |= 64;
			break;

		case OP_ASSERTBACK:
		case OP_ASSERTBACK_NOT:
		case OP_ASSERTBACK_NA: {
			flags |= 64;
			if (op == OP_ASSERTBACK_NA) {
				flags |= 32;
			}
			PCRE2_SPTR8 end_code = cc;
			do {
				PCRE2_UCHAR8 rev_op = end_code[1 + LINK_SIZE];
				if (rev_op == OP_VREVERSE) {
					flags |= 2 | 4 | 32;
				} else if (rev_op == OP_REVERSE) {
					flags |= 4;
				} else {
					flags |= 1;
				}
				end_code += GET(end_code, 1);
			} while (*end_code == OP_ALT);
			break;
		}

		case OP_STAR:
		case OP_MINSTAR:
		case OP_PLUS:
		case OP_MINPLUS:
		case OP_QUERY:
		case OP_MINQUERY:
		case OP_UPTO:
		case OP_MINUPTO:
		case OP_POSSTAR:
		case OP_POSPLUS:
		case OP_POSQUERY:
		case OP_POSUPTO:
		case OP_STARI:
		case OP_MINSTARI:
		case OP_PLUSI:
		case OP_MINPLUSI:
		case OP_QUERYI:
		case OP_MINQUERYI:
		case OP_UPTOI:
		case OP_MINUPTOI:
		case OP_POSSTARI:
		case OP_POSPLUSI:
		case OP_POSQUERYI:
		case OP_POSUPTOI:
		case OP_NOTSTAR:
		case OP_NOTMINSTAR:
		case OP_NOTPLUS:
		case OP_NOTMINPLUS:
		case OP_NOTQUERY:
		case OP_NOTMINQUERY:
		case OP_NOTUPTO:
		case OP_NOTMINUPTO:
		case OP_NOTPOSSTAR:
		case OP_NOTPOSPLUS:
		case OP_NOTPOSQUERY:
		case OP_NOTPOSUPTO:
		case OP_NOTSTARI:
		case OP_NOTMINSTARI:
		case OP_NOTPLUSI:
		case OP_NOTMINPLUSI:
		case OP_NOTQUERYI:
		case OP_NOTMINQUERYI:
		case OP_NOTUPTOI:
		case OP_NOTMINUPTOI:
		case OP_NOTPOSSTARI:
		case OP_NOTPOSPLUSI:
		case OP_NOTPOSQUERYI:
		case OP_NOTPOSUPTOI: {
			quant_count++;
			if (op == OP_MINSTAR || op == OP_MINPLUS || op == OP_MINQUERY || op == OP_MINUPTO ||
				op == OP_MINSTARI || op == OP_MINPLUSI || op == OP_MINQUERYI || op == OP_MINUPTOI ||
				op == OP_NOTMINSTAR || op == OP_NOTMINPLUS || op == OP_NOTMINQUERY || op == OP_NOTMINUPTO ||
				op == OP_NOTMINSTARI || op == OP_NOTMINPLUSI || op == OP_NOTMINQUERYI || op == OP_NOTMINUPTOI) {
				flags |= 64;
			}
			int is_pos = (op >= OP_POSSTAR && op <= OP_POSUPTO) ||
				(op >= OP_POSSTARI && op <= OP_POSUPTOI) ||
				(op >= OP_NOTPOSSTAR && op <= OP_NOTPOSUPTO) ||
				(op >= OP_NOTPOSSTARI && op <= OP_NOTPOSUPTOI);
			if (is_pos && !pcre2c_is_terminal_ket_end(next)) {
				flags |= 32;
			}
			break;
		}

		case OP_TYPESTAR:
		case OP_TYPEMINSTAR:
		case OP_TYPEPLUS:
		case OP_TYPEMINPLUS:
		case OP_TYPEQUERY:
		case OP_TYPEMINQUERY:
		case OP_TYPEUPTO:
		case OP_TYPEMINUPTO:
		case OP_TYPEEXACT:
		case OP_TYPEPOSSTAR:
		case OP_TYPEPOSPLUS:
		case OP_TYPEPOSQUERY:
		case OP_TYPEPOSUPTO: {
			if (op != OP_TYPEEXACT) {
				quant_count++;
			}
			if (op == OP_TYPEMINSTAR || op == OP_TYPEMINPLUS || op == OP_TYPEMINQUERY || op == OP_TYPEMINUPTO) {
				flags |= 64;
			}
			int is_pos = (op >= OP_TYPEPOSSTAR && op <= OP_TYPEPOSUPTO);
			PCRE2_UCHAR8 type_op = (cc + PRIV(OP_lengths)[op])[-1];
			if (utf && nl_any && type_op == OP_ANY) {
				flags |= 16;
			}
			if (type_op == OP_EXTUNI || type_op == OP_ANYNL || (nl_crlf && type_op == OP_ANY)) {
				flags |= 128;
			}
			if (is_pos && !pcre2c_is_terminal_ket_end(next)) {
				flags |= 32;
			}
			break;
		}

		case OP_CRSTAR:
		case OP_CRMINSTAR:
		case OP_CRPLUS:
		case OP_CRMINPLUS:
		case OP_CRQUERY:
		case OP_CRMINQUERY:
		case OP_CRRANGE:
		case OP_CRMINRANGE:
		case OP_CRPOSSTAR:
		case OP_CRPOSPLUS:
		case OP_CRPOSQUERY:
		case OP_CRPOSRANGE: {
			quant_count++;
			if (op == OP_CRMINSTAR || op == OP_CRMINPLUS || op == OP_CRMINQUERY || op == OP_CRMINRANGE) {
				flags |= 64;
			}
			int is_pos = (op >= OP_CRPOSSTAR && op <= OP_CRPOSRANGE);
			if (is_pos && !pcre2c_is_terminal_ket_end(next)) {
				flags |= 32;
			}
			break;
		}

		case OP_ANYBYTE:
			if (utf) {
				flags |= 32;
			}
			break;

		case OP_COMMIT_ARG:
		case OP_SKIP_ARG:
		case OP_COMMIT:
		case OP_SKIP:
			flags |= 32 | 256;
			break;

		case OP_PRUNE_ARG:
		case OP_THEN_ARG:
		case OP_SET_SOM:
		case OP_REF:
		case OP_REFI:
		case OP_DNREF:
		case OP_DNREFI:
		case OP_RECURSE:
		case OP_ASSERT_NA:
		case OP_ASSERT_SCS:
		case OP_ONCE:
		case OP_SCRIPT_RUN:
		case OP_BRAPOS:
		case OP_CBRAPOS:
		case OP_SBRAPOS:
		case OP_SCBRAPOS:
		case OP_COND:
		case OP_SCOND:
		case OP_BRAPOSZERO:
		case OP_KETRPOS:
		case OP_PRUNE:
		case OP_THEN:
		case OP_ACCEPT:
		case OP_ASSERT_ACCEPT:
			flags |= 32;
			break;

		case OP_ALT:
			flags |= 64;
			break;

		case OP_BRAZERO:
		case OP_KETRMAX:
			quant_count++;
			break;

		case OP_BRAMINZERO:
		case OP_KETRMIN:
			quant_count++;
			flags |= 64;
			break;

		case OP_ANY:
			if (nl_crlf) {
				flags |= 128;
			}
			break;

		case OP_ANYNL:
		case OP_EOD:
		case OP_EODN:
		case OP_DOLL:
		case OP_DOLLM:
		case OP_EXTUNI:
		case OP_FAIL:
		case OP_SOM:
			flags |= 128;
			break;

		default:
			break;
		}
		cc = next;
	}
}

// pcre2c_scan_scs_dollar_flags inspects compiled bytecode for scan-substring
// (*scs:...) and dollar ($ / (?m)$) interactions where upstream pcre2_match.c
// omits restoring mb->moptions on normal OP_KET exit from OP_ASSERT_SCS:
//   bit 1: OP_ASSERT_SCS present anywhere
//   bit 2: OP_DOLL present outside OP_ASSERT_SCS
//   bit 4: OP_DOLLM present outside OP_ASSERT_SCS
//   bit 8: OP_DOLL or OP_DOLLM present inside OP_ASSERT_SCS
//   bit 16: OP_RECURSE present anywhere
static int pcre2c_scan_scs_dollar_flags(const pcre2_code_8 *code) {
	if (code == NULL) {
		return 0;
	}
	const pcre2_real_code *re = (const pcre2_real_code *)code;
	int utf = (re->overall_options & PCRE2_UTF) != 0;
	int flags = 0;
	PCRE2_SPTR8 outer_scs_end = NULL;
	PCRE2_SPTR8 cc = (PCRE2_SPTR8)((const uint8_t *)re + re->code_start);
	for (;;) {
		if (outer_scs_end != NULL && cc >= outer_scs_end) {
			outer_scs_end = NULL;
		}
		int in_scs = (outer_scs_end != NULL);
		PCRE2_UCHAR8 op = *cc;
		if (op == OP_END) {
			return flags;
		}
		PCRE2_SPTR8 next = pcre2c_step_inst(cc, utf);
		switch (op) {
		case OP_ASSERT_SCS:
			flags |= 1;
			if (!in_scs) {
				PCRE2_SPTR8 end_code = cc;
				do {
					end_code += GET(end_code, 1);
				} while (*end_code == OP_ALT);
				outer_scs_end = end_code + 1 + LINK_SIZE;
			}
			break;
		case OP_DOLL:
			flags |= in_scs ? 8 : 2;
			break;
		case OP_DOLLM:
			flags |= in_scs ? 8 : 4;
			break;
		case OP_RECURSE:
			flags |= 16;
			break;
		default:
			break;
		}
		cc = next;
	}
}

// pcre2c_clone_not_eol_outer_dollar_fail returns a bytecode-repaired copy of
// code for invocations with PCRE2_NOTEOL set when OP_ASSERT_SCS coexists with
// outer single-line OP_DOLL and neither OP_DOLLM nor OP_RECURSE is present.
// In pcre2_match.c:6585, OP_DOLL with PCRE2_NOTEOL set unconditionally executes
// RRETURN(MATCH_NOMATCH), which is 1-byte-for-1-byte identical to OP_FAIL while
// leaving inner OP_DOLL inside OP_ASSERT_SCS (where NOTEOL is cleared) intact.
static pcre2_code_8 *pcre2c_clone_not_eol_outer_dollar_fail(const pcre2_code_8 *code) {
	int flags = pcre2c_scan_scs_dollar_flags(code);
	if ((flags & 1) == 0 || (flags & 2) == 0 || (flags & (4 | 16)) != 0) {
		return NULL;
	}
	pcre2_real_code *copy = (pcre2_real_code *)pcre2_code_copy_with_tables_8(code);
	if (copy == NULL) {
		return NULL;
	}
	int utf = (copy->overall_options & PCRE2_UTF) != 0;
	PCRE2_SPTR8 outer_scs_end = NULL;
	PCRE2_UCHAR8 *cc = (PCRE2_UCHAR8 *)((uint8_t *)copy + copy->code_start);
	for (;;) {
		if (outer_scs_end != NULL && (PCRE2_SPTR8)cc >= outer_scs_end) {
			outer_scs_end = NULL;
		}
		int in_scs = (outer_scs_end != NULL);
		PCRE2_UCHAR8 op = *cc;
		if (op == OP_END) {
			return (pcre2_code_8 *)copy;
		}
		PCRE2_SPTR8 next = pcre2c_step_inst((PCRE2_SPTR8)cc, utf);
		if (op == OP_ASSERT_SCS && !in_scs) {
			PCRE2_SPTR8 end_code = (PCRE2_SPTR8)cc;
			do {
				end_code += GET(end_code, 1);
			} while (*end_code == OP_ALT);
			outer_scs_end = end_code + 1 + LINK_SIZE;
		} else if (op == OP_DOLL && !in_scs) {
			*cc = OP_FAIL;
		}
		cc = (PCRE2_UCHAR8 *)next;
	}
}

#define PCRE2C_MAX_SUB_CALLOUTS 64

typedef struct {
	uint32_t subscount;
	PCRE2_SIZE match_start;
	PCRE2_SIZE match_end;
	PCRE2_SIZE output_start;
	PCRE2_SIZE output_end;
} pcre2c_sub_callout_rec;

typedef struct {
	int skip_at;
	int stop_at;
	int count;
	pcre2c_sub_callout_rec records[PCRE2C_MAX_SUB_CALLOUTS];
} pcre2c_sub_callout_state;

static int pcre2c_sub_callout_fn(pcre2_substitute_callout_block_8 *scb, void *user_data) {
	pcre2c_sub_callout_state *st = (pcre2c_sub_callout_state *)user_data;
	if (st == NULL) {
		return 0;
	}
	if (st->count < PCRE2C_MAX_SUB_CALLOUTS) {
		pcre2c_sub_callout_rec *rec = &st->records[st->count];
		rec->subscount = scb->subscount;
		if (scb->oveccount > 0 && scb->ovector != NULL) {
			rec->match_start = scb->ovector[0];
			rec->match_end = scb->ovector[1];
		} else {
			rec->match_start = PCRE2_UNSET;
			rec->match_end = PCRE2_UNSET;
		}
		rec->output_start = scb->output_offsets[0];
		rec->output_end = scb->output_offsets[1];
	}
	st->count++;
	if (st->stop_at > 0 && (int)scb->subscount == st->stop_at) {
		return -1;
	}
	if (st->skip_at > 0 && (int)scb->subscount == st->skip_at) {
		return 1;
	}
	return 0;
}

static void pcre2c_set_sub_callout(pcre2_match_context_8 *mctx, pcre2c_sub_callout_state *st) {
	pcre2_set_substitute_callout_8(mctx, pcre2c_sub_callout_fn, (void *)st);
}

static PCRE2_UCHAR8 pcre2c_ap_repeat_base(PCRE2_UCHAR8 c) {
	return (c > OP_TYPEPOSUPTO) ? c :
		(c >= OP_TYPESTAR) ? OP_TYPESTAR :
		(c >= OP_NOTSTARI) ? OP_NOTSTARI :
		(c >= OP_NOTSTAR) ? OP_NOTSTAR :
		(c >= OP_STARI) ? OP_STARI :
		OP_STAR;
}

static int pcre2c_match_ucp_prop_positive(uint32_t c, uint32_t ptype, uint32_t pdata) {
	if (c > MAX_UTF_CODE_POINT) {
		return 0;
	}
	if (ptype == PT_ANY) {
		return 1;
	}
	if (ptype == PT_CLIST) {
		const uint32_t *p = PRIV(ucd_caseless_sets) + pdata;
		while (*p != NOTACHAR) {
			if (c == *p) {
				return 1;
			}
			if (c < *p) {
				return 0;
			}
			p++;
		}
		return 0;
	}
	PCRE2_UCHAR8 xcl[5];
	xcl[0] = 0;
	xcl[1] = XCL_PROP;
	xcl[2] = (PCRE2_UCHAR8)ptype;
	xcl[3] = (PCRE2_UCHAR8)pdata;
	xcl[4] = XCL_END;
	return PRIV(xclass)(c, xcl, NULL, TRUE) != 0;
}

static int pcre2c_is_special_ucp_block(uint32_t blk) {
	switch (blk) {
	case (0x0600u >> 7):
	case (0x1680u >> 7):
	case (0x1800u >> 7):
	case (0x2000u >> 7):
	case (0x3000u >> 7):
	case (0xD800u >> 7):
	case (0xFF00u >> 7):
		return 1;
	default:
		return 0;
	}
}

static int pcre2c_ucp_props_disjoint(
	uint32_t pt1, uint32_t pd1, int neg1,
	uint32_t pt2, uint32_t pd2, int neg2,
	int utf
) {
	for (uint32_t cp = 0; cp < 256; cp++) {
		int m1 = (pcre2c_match_ucp_prop_positive(cp, pt1, pd1) != neg1);
		int m2 = (pcre2c_match_ucp_prop_positive(cp, pt2, pd2) != neg2);
		if (m1 && m2) {
			return 0;
		}
	}
	if (!utf) {
		return 1;
	}
	for (uint32_t cp = 256; cp < 0x800; cp++) {
		int m1 = (pcre2c_match_ucp_prop_positive(cp, pt1, pd1) != neg1);
		int m2 = (pcre2c_match_ucp_prop_positive(cp, pt2, pd2) != neg2);
		if (m1 && m2) {
			return 0;
		}
	}
	const uint32_t special_starts[6] = {0x1680u, 0x1800u, 0x2000u, 0x3000u, 0xD800u, 0xFF00u};
	for (int s = 0; s < 6; s++) {
		uint32_t base = special_starts[s];
		for (uint32_t cp = base; cp < base + 128u; cp++) {
			int m1 = (pcre2c_match_ucp_prop_positive(cp, pt1, pd1) != neg1);
			int m2 = (pcre2c_match_ucp_prop_positive(cp, pt2, pd2) != neg2);
			if (m1 && m2) {
				return 0;
			}
		}
	}
	uint8_t seen_s1[512] = {0};
	uint8_t seen_rec[2048] = {0};
	for (uint32_t blk = (0x800u >> 7); blk <= (MAX_UTF_CODE_POINT >> 7); blk++) {
		if (blk >= 0xD800u >> 7 && blk <= 0xDF80u >> 7) {
			continue;
		}
		if (pcre2c_is_special_ucp_block(blk)) {
			continue;
		}
		uint16_t s1 = PRIV(ucd_stage1)[blk];
		if (s1 < sizeof(seen_s1) && seen_s1[s1]) {
			continue;
		}
		if (s1 < sizeof(seen_s1)) {
			seen_s1[s1] = 1;
		}
		uint32_t cp0 = blk << 7;
		uint32_t s2_base = (uint32_t)s1 << 7;
		for (uint32_t off = 0; off < 128u; off++) {
			uint16_t rec_idx = PRIV(ucd_stage2)[s2_base | off];
			if (rec_idx < sizeof(seen_rec)) {
				if (seen_rec[rec_idx]) {
					continue;
				}
				seen_rec[rec_idx] = 1;
			}
			uint32_t cp = cp0 + off;
			int m1 = (pcre2c_match_ucp_prop_positive(cp, pt1, pd1) != neg1);
			int m2 = (pcre2c_match_ucp_prop_positive(cp, pt2, pd2) != neg2);
			if (m1 && m2) {
				return 0;
			}
		}
	}
	return 1;
}

static PCRE2_SPTR8 pcre2c_ap_get_list(
	PCRE2_SPTR8 code,
	int utf,
	int ucp,
	const uint8_t *fcc,
	uint32_t *list
) {
	PCRE2_UCHAR8 c = *code;
	for (int i = 0; i < 8; i++) {
		list[i] = 0;
	}
	list[0] = c;
	list[1] = 0;
	code++;

	if (c >= OP_STAR && c <= OP_TYPEPOSUPTO) {
		PCRE2_UCHAR8 base = pcre2c_ap_repeat_base(c);
		c -= (base - OP_STAR);
		if (c == OP_UPTO || c == OP_MINUPTO || c == OP_EXACT || c == OP_POSUPTO) {
			code += IMM2_SIZE;
		}
		list[1] = (c != OP_PLUS && c != OP_MINPLUS && c != OP_EXACT && c != OP_POSPLUS);
		switch (base) {
		case OP_STAR:
			list[0] = OP_CHAR;
			break;
		case OP_STARI:
			list[0] = OP_CHARI;
			break;
		case OP_NOTSTAR:
			list[0] = OP_NOT;
			break;
		case OP_NOTSTARI:
			list[0] = OP_NOTI;
			break;
		case OP_TYPESTAR:
			list[0] = *code;
			code++;
			break;
		}
		c = (PCRE2_UCHAR8)list[0];
	}

	switch (c) {
	case OP_NOT_DIGIT:
	case OP_DIGIT:
	case OP_NOT_WHITESPACE:
	case OP_WHITESPACE:
	case OP_NOT_WORDCHAR:
	case OP_WORDCHAR:
	case OP_ANY:
	case OP_ALLANY:
	case OP_ANYNL:
	case OP_NOT_HSPACE:
	case OP_HSPACE:
	case OP_NOT_VSPACE:
	case OP_VSPACE:
	case OP_EXTUNI:
	case OP_EODN:
	case OP_EOD:
	case OP_DOLL:
	case OP_DOLLM:
		return code;

	case OP_CHAR:
	case OP_NOT: {
		uint32_t chr;
		GETCHARINCTEST(chr, code);
		list[2] = chr;
		list[3] = NOTACHAR;
		return code;
	}

	case OP_CHARI:
	case OP_NOTI: {
		uint32_t chr;
		list[0] = (c == OP_CHARI) ? OP_CHAR : OP_NOT;
		GETCHARINCTEST(chr, code);
		list[2] = chr;
		if (chr < 128 || (chr < 256 && !utf && !ucp)) {
			list[3] = fcc[chr];
		} else {
			list[3] = UCD_OTHERCASE(chr);
		}
		if (chr == list[3]) {
			list[3] = NOTACHAR;
		} else {
			list[4] = NOTACHAR;
		}
		return code;
	}

	case OP_PROP:
	case OP_NOTPROP: {
		if (code[0] != PT_CLIST) {
			list[2] = code[0];
			list[3] = code[1];
			return code + 2;
		}
		const uint32_t *clist_src = PRIV(ucd_caseless_sets) + code[1];
		uint32_t *clist_dest = list + 2;
		PCRE2_SPTR8 orig_code = code;
		code += 2;
		do {
			if (clist_dest >= list + 8) {
				list[2] = orig_code[0];
				list[3] = orig_code[1];
				return code;
			}
			*clist_dest++ = *clist_src;
		} while (*clist_src++ != NOTACHAR);
		list[0] = (c == OP_PROP) ? OP_CHAR : OP_NOT;
		return code;
	}

	case OP_NCLASS:
	case OP_CLASS:
	case OP_XCLASS:
	case OP_ECLASS: {
		PCRE2_SPTR8 end = (c == OP_XCLASS || c == OP_ECLASS)
			? (code + GET(code, 0) - 1)
			: (code + 32 / sizeof(PCRE2_UCHAR8));
		PCRE2_SPTR8 class_end = end;
		switch (*end) {
		case OP_CRSTAR:
		case OP_CRMINSTAR:
		case OP_CRQUERY:
		case OP_CRMINQUERY:
		case OP_CRPOSSTAR:
		case OP_CRPOSQUERY:
			list[1] = 1;
			end++;
			break;
		case OP_CRPLUS:
		case OP_CRMINPLUS:
		case OP_CRPOSPLUS:
			end++;
			break;
		case OP_CRRANGE:
		case OP_CRMINRANGE:
		case OP_CRPOSRANGE:
			list[1] = (GET2(end, 1) == 0);
			end += 1 + 2 * IMM2_SIZE;
			break;
		}
		list[2] = (uint32_t)(end - code);
		list[3] = (uint32_t)(end - class_end);
		return end;
	}
	}
	return NULL;
}

static int pcre2c_pair_has_ap_bug(
	const pcre2_real_code *re,
	const uint32_t *base_list,
	const uint32_t *list,
	int utf
) {
	if (base_list[0] == OP_CHAR || list[0] == OP_CHAR) {
		const uint32_t *chr_ptr = (base_list[0] == OP_CHAR) ? (base_list + 2) : (list + 2);
		const uint32_t *other = (base_list[0] == OP_CHAR) ? list : base_list;
		while (*chr_ptr != NOTACHAR) {
			uint32_t chr = *chr_ptr++;
			if (other[0] == OP_WORDCHAR) {
				if (chr == 255 && (re->tables[ctypes_offset + 255] & ctype_word) != 0) {
					return 1;
				}
			} else if (other[0] == OP_PROP || other[0] == OP_NOTPROP) {
				int neg = (other[0] == OP_NOTPROP);
				if (pcre2c_match_ucp_prop_positive(chr, other[2], other[3]) != neg) {
					return 1;
				}
			}
		}
		return 0;
	}
	if ((base_list[0] == OP_PROP || base_list[0] == OP_NOTPROP) &&
		(list[0] == OP_PROP || list[0] == OP_NOTPROP)) {
		if (!pcre2c_ucp_props_disjoint(
			base_list[2], base_list[3], base_list[0] == OP_NOTPROP,
			list[2], list[3], list[0] == OP_NOTPROP,
			utf)) {
			return 1;
		}
	}
	return 0;
}

static int pcre2c_cont_has_ap_bug(
	PCRE2_SPTR8 code,
	int utf,
	int ucp,
	const pcre2_real_code *re,
	const uint32_t *base_list,
	int *rec_limit
) {
	if (--(*rec_limit) <= 0) {
		return 0;
	}
	for (;;) {
		PCRE2_UCHAR8 c = *code;
		if (c == OP_CALLOUT) {
			code += PRIV(OP_lengths)[c];
			continue;
		}
		if (c == OP_CALLOUT_STR) {
			code += GET(code, 1 + 2 * LINK_SIZE);
			continue;
		}
		if (c == OP_ALT) {
			do {
				code += GET(code, 1);
			} while (*code == OP_ALT);
			c = *code;
		}
		switch (c) {
		case OP_END:
			return 0;

		case OP_KET:
		case OP_KETRPOS: {
			PCRE2_SPTR8 bracode = code - GET(code, 1);
			switch (*bracode) {
			case OP_ASSERT:
			case OP_ASSERT_NOT:
			case OP_ONCE:
			case OP_ASSERTBACK:
			case OP_ASSERTBACK_NOT:
			case OP_ASSERT_NA:
			case OP_ASSERTBACK_NA:
				return 0;
			}
			code += PRIV(OP_lengths)[c];
			continue;
		}

		case OP_ONCE:
		case OP_BRA:
		case OP_CBRA: {
			PCRE2_SPTR8 next_code = code + GET(code, 1);
			code += PRIV(OP_lengths)[c];
			while (*next_code == OP_ALT) {
				if (pcre2c_cont_has_ap_bug(code, utf, ucp, re, base_list, rec_limit)) {
					return 1;
				}
				code = next_code + 1 + LINK_SIZE;
				next_code += GET(next_code, 1);
			}
			continue;
		}

		case OP_BRAZERO:
		case OP_BRAMINZERO: {
			PCRE2_SPTR8 next_code = code + 1;
			if (*next_code != OP_BRA && *next_code != OP_CBRA && *next_code != OP_ONCE) {
				return 0;
			}
			do {
				next_code += GET(next_code, 1);
			} while (*next_code == OP_ALT);
			next_code += 1 + LINK_SIZE;
			if (pcre2c_cont_has_ap_bug(next_code, utf, ucp, re, base_list, rec_limit)) {
				return 1;
			}
			code += PRIV(OP_lengths)[c];
			continue;
		}
		}

		uint32_t list[8];
		code = pcre2c_ap_get_list(code, utf, ucp, re->tables + fcc_offset, list);
		if (code == NULL) {
			return 0;
		}
		if (pcre2c_pair_has_ap_bug(re, base_list, list, utf)) {
			return 1;
		}
		if (list[1] == 0) {
			return 0;
		}
	}
}

static int pcre2c_has_auto_possess_bug_candidate(const pcre2_code_8 *code) {
	if (code == NULL) {
		return 0;
	}
	const pcre2_real_code *re = (const pcre2_real_code *)code;
	if ((re->overall_options & PCRE2_NO_AUTO_POSSESS) != 0) {
		return 0;
	}
	int utf = (re->overall_options & PCRE2_UTF) != 0;
	int custom_0xff_word = (re->tables[ctypes_offset + 255] & ctype_word) != 0;
	int has_pos_repeat = 0;
	int has_prop = 0;
	int has_wordchar = 0;
	PCRE2_SPTR8 cc = (PCRE2_SPTR8)((const uint8_t *)re + re->code_start);
	for (; *cc != OP_END; cc = pcre2c_step_inst(cc, utf)) {
		PCRE2_UCHAR8 op = *cc;
		if ((op >= OP_POSSTAR && op <= OP_POSUPTO) ||
			(op >= OP_POSSTARI && op <= OP_POSUPTOI) ||
			(op >= OP_NOTPOSSTAR && op <= OP_NOTPOSUPTO) ||
			(op >= OP_NOTPOSSTARI && op <= OP_NOTPOSUPTOI) ||
			(op >= OP_TYPEPOSSTAR && op <= OP_TYPEPOSUPTO)) {
			has_pos_repeat = 1;
		}
		if (op == OP_PROP || op == OP_NOTPROP) {
			has_prop = 1;
		} else if (op == OP_WORDCHAR) {
			has_wordchar = 1;
		} else if (op >= OP_TYPESTAR && op <= OP_TYPEPOSUPTO) {
			PCRE2_UCHAR8 base_c = op - (OP_TYPESTAR - OP_STAR);
			PCRE2_SPTR8 sub_p = cc + 1;
			if (base_c == OP_UPTO || base_c == OP_MINUPTO || base_c == OP_EXACT || base_c == OP_POSUPTO) {
				sub_p += IMM2_SIZE;
			}
			if (*sub_p == OP_PROP || *sub_p == OP_NOTPROP) {
				has_prop = 1;
			} else if (*sub_p == OP_WORDCHAR) {
				has_wordchar = 1;
			}
		}
	}
	return has_pos_repeat && (has_prop || (custom_0xff_word && has_wordchar));
}

static pcre2_code_8 *pcre2c_clone_sound_auto_possess(
	const pcre2_code_8 *code,
	const pcre2_code_8 *noposs_code
) {
	if (code == NULL || noposs_code == NULL) {
		return NULL;
	}
	const pcre2_real_code *re = (const pcre2_real_code *)code;
	const pcre2_real_code *npre = (const pcre2_real_code *)noposs_code;
	if (re->blocksize != npre->blocksize || re->code_start != npre->code_start) {
		return NULL;
	}
	int utf = (re->overall_options & PCRE2_UTF) != 0;
	int ucp = (re->overall_options & PCRE2_UCP) != 0;
	PCRE2_SPTR8 p_start = (PCRE2_SPTR8)((const uint8_t *)re + re->code_start);
	PCRE2_SPTR8 np_start = (PCRE2_SPTR8)((const uint8_t *)npre + npre->code_start);

	pcre2_real_code *copy = NULL;
	PCRE2_UCHAR8 *copy_start = NULL;

	for (PCRE2_SPTR8 cc = np_start; *cc != OP_END; cc = pcre2c_step_inst(cc, utf)) {
		PCRE2_UCHAR8 c = *cc;
		if (c >= OP_STAR && c <= OP_TYPEPOSUPTO) {
			size_t off = (size_t)(cc - np_start);
			if (p_start[off] != np_start[off]) {
				uint32_t base_list[8];
				PCRE2_SPTR8 end = pcre2c_ap_get_list(cc, utf, ucp, re->tables + fcc_offset, base_list);
				PCRE2_UCHAR8 norm = c - (pcre2c_ap_repeat_base(c) - OP_STAR);
				base_list[1] = (norm == OP_STAR || norm == OP_PLUS || norm == OP_QUERY || norm == OP_UPTO);
				int rec_limit = 1000;
				if (end != NULL && pcre2c_cont_has_ap_bug(end, utf, ucp, re, base_list, &rec_limit)) {
					if (copy == NULL) {
						copy = (pcre2_real_code *)pcre2_code_copy_with_tables_8(code);
						if (copy == NULL) {
							return NULL;
						}
						copy_start = (PCRE2_UCHAR8 *)((uint8_t *)copy + copy->code_start);
					}
					copy_start[off] = np_start[off];
				}
			}
		}
	}
	return (pcre2_code_8 *)copy;
}

static int pcre2c_match_repeated(
	const pcre2_code_8 *code,
	PCRE2_SPTR8 subject,
	PCRE2_SIZE length,
	PCRE2_SIZE start_offset,
	uint32_t options,
	pcre2_match_data_8 *md,
	pcre2_match_context_8 *mctx,
	int iterations
) {
	int rc = PCRE2_ERROR_NOMATCH;
	for (int i = 0; i < iterations; i++) {
		pcre2c_reset_match_data(md);
		rc = pcre2_match_8(code, subject, length, start_offset, options, md, mctx);
	}
	return rc;
}

static int pcre2c_jit_match_repeated(
	const pcre2_code_8 *code,
	PCRE2_SPTR8 subject,
	PCRE2_SIZE length,
	PCRE2_SIZE start_offset,
	uint32_t options,
	pcre2_match_data_8 *md,
	pcre2_match_context_8 *mctx,
	int iterations
) {
	int rc = PCRE2_ERROR_NOMATCH;
	int need_utf_check =
		((code->overall_options & PCRE2_UTF) != 0) &&
		((options & PCRE2_NO_UTF_CHECK) == 0) &&
		((code->overall_options & PCRE2_MATCH_INVALID_UTF) == 0);
	for (int i = 0; i < iterations; i++) {
		pcre2c_reset_match_data(md);
		if (need_utf_check) {
			rc = pcre2_match_8(code, subject, length, start_offset, options, md, mctx);
			if (rc < 0 && rc != PCRE2_ERROR_NOMATCH && rc != PCRE2_ERROR_PARTIAL) {
				return rc;
			}
			if (md->matchedby != PCRE2_MATCHEDBY_JIT) {
				return PCRE2_ERROR_JIT_BADOPTION;
			}
		} else {
			rc = pcre2_jit_match_8(code, subject, length, start_offset, options, md, mctx);
		}
	}
	return rc;
}

static int pcre2c_match_batch_repeated(
	const pcre2_code_8 *code,
	PCRE2_SPTR8 arena,
	const PCRE2_SIZE *row_offsets,
	const PCRE2_SIZE *row_lengths,
	int row_count,
	PCRE2_SIZE start_offset,
	uint32_t options,
	pcre2_match_data_8 *md,
	pcre2_match_context_8 *mctx,
	int iterations,
	int use_jit
) {
	int last_hits = 0;
	int need_utf_check = use_jit &&
		((code->overall_options & PCRE2_UTF) != 0) &&
		((options & PCRE2_NO_UTF_CHECK) == 0) &&
		((code->overall_options & PCRE2_MATCH_INVALID_UTF) == 0);
	uint32_t call_opts = use_jit ? options : (options | PCRE2_NO_JIT);
	for (int it = 0; it < iterations; it++) {
		int hits = 0;
		for (int r = 0; r < row_count; r++) {
			PCRE2_SPTR8 subj = arena + row_offsets[r];
			PCRE2_SIZE len = row_lengths[r];
			if (start_offset > len) {
				return PCRE2_ERROR_BADOFFSET;
			}
			int rc;
			pcre2c_reset_match_data(md);
			if (use_jit && !need_utf_check) {
				rc = pcre2_jit_match_8(code, subj, len, start_offset, call_opts, md, mctx);
			} else {
				rc = pcre2_match_8(code, subj, len, start_offset, call_opts, md, mctx);
				if (use_jit && (rc >= 0 || rc == PCRE2_ERROR_NOMATCH || rc == PCRE2_ERROR_PARTIAL) && md->matchedby != PCRE2_MATCHEDBY_JIT) {
					return PCRE2_ERROR_JIT_BADOPTION;
				}
			}
			if (rc >= 0) {
				hits++;
			} else if (rc != PCRE2_ERROR_NOMATCH) {
				return rc;
			}
		}
		last_hits = hits;
	}
	return last_hits;
}

static int pcre2c_match_all_repeated(
	const pcre2_code_8 *code,
	PCRE2_SPTR8 subject,
	PCRE2_SIZE length,
	PCRE2_SIZE start_offset,
	uint32_t options,
	pcre2_match_data_8 *md,
	pcre2_match_context_8 *mctx,
	int iterations,
	int use_jit
) {
	int last_count = 0;
	int utf_validate_first =
		((code->overall_options & PCRE2_UTF) != 0) &&
		((options & PCRE2_NO_UTF_CHECK) == 0) &&
		((code->overall_options & PCRE2_MATCH_INVALID_UTF) == 0);
	uint32_t base_opts = use_jit ? options : (options | PCRE2_NO_JIT);
	for (int i = 0; i < iterations; i++) {
		PCRE2_SIZE off = start_offset;
		uint32_t next_opts = 0;
		int count = 0;
		int first = 1;
		for (;;) {
			uint32_t cur_opts = base_opts | next_opts;
			if (!first && utf_validate_first) {
				cur_opts |= PCRE2_NO_UTF_CHECK;
			}
			pcre2c_reset_match_data(md);
			int rc;
			if (use_jit) {
				if (first && utf_validate_first) {
					rc = pcre2_match_8(code, subject, length, off, cur_opts, md, mctx);
					if (rc < 0 && rc != PCRE2_ERROR_NOMATCH && rc != PCRE2_ERROR_PARTIAL) {
						return rc;
					}
					if (md->matchedby != PCRE2_MATCHEDBY_JIT) {
						return PCRE2_ERROR_JIT_BADOPTION;
					}
				} else {
					rc = pcre2_jit_match_8(code, subject, length, off, cur_opts, md, mctx);
				}
			} else {
				rc = pcre2_match_8(code, subject, length, off, cur_opts, md, mctx);
			}
			first = 0;
			if (rc == PCRE2_ERROR_NOMATCH) {
				break;
			}
			if (rc < 0) {
				return rc;
			}
			count++;
			if (pcre2_next_match_8(md, &off, &next_opts) == 0) {
				break;
			}
		}
		last_count = count;
	}
	return last_count;
}

static int pcre2c_substitute_repeated(
	const pcre2_code_8 *code,
	PCRE2_SPTR8 subject,
	PCRE2_SIZE length,
	PCRE2_SIZE start_offset,
	uint32_t options,
	pcre2_match_data_8 *md,
	pcre2_match_context_8 *mctx,
	PCRE2_SPTR8 replacement,
	PCRE2_SIZE rlength,
	PCRE2_UCHAR8 *outbuf,
	PCRE2_SIZE outcap,
	int iterations
) {
	int rc = 0;
	for (int i = 0; i < iterations; i++) {
		pcre2c_reset_match_data(md);
		PCRE2_SIZE outlen = outcap;
		rc = pcre2_substitute_8(code, subject, length, start_offset, options, md, mctx, replacement, rlength, outbuf, &outlen);
	}
	return rc;
}

static int pcre2c_dfa_match_repeated(
	const pcre2_code_8 *code,
	PCRE2_SPTR8 subject,
	PCRE2_SIZE length,
	PCRE2_SIZE start_offset,
	uint32_t options,
	pcre2_match_data_8 *md,
	pcre2_match_context_8 *mctx,
	int *ws,
	PCRE2_SIZE wscount,
	int iterations
) {
	int rc = PCRE2_ERROR_NOMATCH;
	for (int i = 0; i < iterations; i++) {
		pcre2c_reset_match_data(md);
		if ((options & PCRE2_DFA_RESTART) == 0 && wscount > 0) {
			ws[0] = -1;
		}
		rc = pcre2_dfa_match_8(code, subject, length, start_offset, options, md, mctx, ws, wscount);
		if (rc < 0 && rc != PCRE2_ERROR_NOMATCH && rc != PCRE2_ERROR_PARTIAL) {
			return rc;
		}
	}
	return rc;
}
*/
import "C"

import (
	"fmt"
	"strings"
	"unicode/utf8"
	"unsafe"
)

const (
	cOptAnchored                uint32 = C.PCRE2_ANCHORED
	cOptNoUTFCheck              uint32 = C.PCRE2_NO_UTF_CHECK
	cOptEndAnchored             uint32 = C.PCRE2_ENDANCHORED
	cOptAllowEmptyClass         uint32 = C.PCRE2_ALLOW_EMPTY_CLASS
	cOptAltBsUX                 uint32 = C.PCRE2_ALT_BSUX
	cOptAutoCallout             uint32 = C.PCRE2_AUTO_CALLOUT
	cOptCaseless                uint32 = C.PCRE2_CASELESS
	cOptDollarEndOnly           uint32 = C.PCRE2_DOLLAR_ENDONLY
	cOptDotAll                  uint32 = C.PCRE2_DOTALL
	cOptDupNames                uint32 = C.PCRE2_DUPNAMES
	cOptExtended                uint32 = C.PCRE2_EXTENDED
	cOptFirstLine               uint32 = C.PCRE2_FIRSTLINE
	cOptMatchUnsetBackref       uint32 = C.PCRE2_MATCH_UNSET_BACKREF
	cOptMultiline               uint32 = C.PCRE2_MULTILINE
	cOptNeverUCP                uint32 = C.PCRE2_NEVER_UCP
	cOptNeverUTF                uint32 = C.PCRE2_NEVER_UTF
	cOptNoAutoCapture           uint32 = C.PCRE2_NO_AUTO_CAPTURE
	cOptNoAutoPossess           uint32 = C.PCRE2_NO_AUTO_POSSESS
	cOptNoDotStarAnchor         uint32 = C.PCRE2_NO_DOTSTAR_ANCHOR
	cOptNoStartOptimize         uint32 = C.PCRE2_NO_START_OPTIMIZE
	cOptUCP                     uint32 = C.PCRE2_UCP
	cOptUngreedy                uint32 = C.PCRE2_UNGREEDY
	cOptUTF                     uint32 = C.PCRE2_UTF
	cOptNeverBackslashC         uint32 = C.PCRE2_NEVER_BACKSLASH_C
	cOptAltCircumflex           uint32 = C.PCRE2_ALT_CIRCUMFLEX
	cOptAltVerbNames            uint32 = C.PCRE2_ALT_VERBNAMES
	cOptUseOffsetLimit          uint32 = C.PCRE2_USE_OFFSET_LIMIT
	cOptExtendedMore            uint32 = C.PCRE2_EXTENDED_MORE
	cOptLiteral                 uint32 = C.PCRE2_LITERAL
	cOptMatchInvalidUTF         uint32 = C.PCRE2_MATCH_INVALID_UTF
	cOptAltExtendedClass        uint32 = C.PCRE2_ALT_EXTENDED_CLASS
	cOptNotBOL                  uint32 = C.PCRE2_NOTBOL
	cOptNotEOL                  uint32 = C.PCRE2_NOTEOL
	cOptNotEmpty                uint32 = C.PCRE2_NOTEMPTY
	cOptNotEmptyAtStart         uint32 = C.PCRE2_NOTEMPTY_ATSTART
	cOptPartialSoft             uint32 = C.PCRE2_PARTIAL_SOFT
	cOptPartialHard             uint32 = C.PCRE2_PARTIAL_HARD
	cOptDFAShortest             uint32 = C.PCRE2_DFA_SHORTEST
	cOptDFARestart              uint32 = C.PCRE2_DFA_RESTART
	cOptCopyMatchedSubject      uint32 = C.PCRE2_COPY_MATCHED_SUBJECT
	cOptDisableRecurseLoopCheck uint32 = C.PCRE2_DISABLE_RECURSELOOP_CHECK

	cExtraAllowSurrogateEscapes uint32 = C.PCRE2_EXTRA_ALLOW_SURROGATE_ESCAPES
	cExtraBadEscapeIsLiteral    uint32 = C.PCRE2_EXTRA_BAD_ESCAPE_IS_LITERAL
	cExtraMatchWord             uint32 = C.PCRE2_EXTRA_MATCH_WORD
	cExtraMatchLine             uint32 = C.PCRE2_EXTRA_MATCH_LINE
	cExtraEscapedCrIsLf         uint32 = C.PCRE2_EXTRA_ESCAPED_CR_IS_LF
	cExtraAltBsUX               uint32 = C.PCRE2_EXTRA_ALT_BSUX
	cExtraAllowLookaroundBsK    uint32 = C.PCRE2_EXTRA_ALLOW_LOOKAROUND_BSK
	cExtraCaselessRestrict      uint32 = C.PCRE2_EXTRA_CASELESS_RESTRICT
	cExtraASCIIBSD              uint32 = C.PCRE2_EXTRA_ASCII_BSD
	cExtraASCIIBSS              uint32 = C.PCRE2_EXTRA_ASCII_BSS
	cExtraASCIIBSW              uint32 = C.PCRE2_EXTRA_ASCII_BSW
	cExtraASCIIPOSIX            uint32 = C.PCRE2_EXTRA_ASCII_POSIX
	cExtraASCIIDigit            uint32 = C.PCRE2_EXTRA_ASCII_DIGIT
	cExtraPythonOctal           uint32 = C.PCRE2_EXTRA_PYTHON_OCTAL
	cExtraNoBs0                 uint32 = C.PCRE2_EXTRA_NO_BS0
	cExtraNeverCallout          uint32 = C.PCRE2_EXTRA_NEVER_CALLOUT
	cExtraTurkishCasing         uint32 = C.PCRE2_EXTRA_TURKISH_CASING

	cOptSubstituteGlobal          uint32 = C.PCRE2_SUBSTITUTE_GLOBAL
	cOptSubstituteExtended        uint32 = C.PCRE2_SUBSTITUTE_EXTENDED
	cOptSubstituteUnsetEmpty      uint32 = C.PCRE2_SUBSTITUTE_UNSET_EMPTY
	cOptSubstituteUnknownUnset    uint32 = C.PCRE2_SUBSTITUTE_UNKNOWN_UNSET
	cOptSubstituteOverflowLength  uint32 = C.PCRE2_SUBSTITUTE_OVERFLOW_LENGTH
	cOptSubstituteLiteral         uint32 = C.PCRE2_SUBSTITUTE_LITERAL
	cOptSubstituteMatched         uint32 = C.PCRE2_SUBSTITUTE_MATCHED
	cOptSubstituteReplacementOnly uint32 = C.PCRE2_SUBSTITUTE_REPLACEMENT_ONLY

	cConvertUTF                 uint32 = C.PCRE2_CONVERT_UTF
	cConvertNoUTFCheck          uint32 = C.PCRE2_CONVERT_NO_UTF_CHECK
	cConvertPosixBasic          uint32 = C.PCRE2_CONVERT_POSIX_BASIC
	cConvertPosixExtended       uint32 = C.PCRE2_CONVERT_POSIX_EXTENDED
	cConvertGlob                uint32 = C.PCRE2_CONVERT_GLOB
	cConvertGlobNoWildSeparator uint32 = C.PCRE2_CONVERT_GLOB_NO_WILD_SEPARATOR
	cConvertGlobNoStarStar      uint32 = C.PCRE2_CONVERT_GLOB_NO_STARSTAR

	cNewlineCR      uint32 = C.PCRE2_NEWLINE_CR
	cNewlineLF      uint32 = C.PCRE2_NEWLINE_LF
	cNewlineCRLF    uint32 = C.PCRE2_NEWLINE_CRLF
	cNewlineAny     uint32 = C.PCRE2_NEWLINE_ANY
	cNewlineAnyCRLF uint32 = C.PCRE2_NEWLINE_ANYCRLF
	cNewlineNUL     uint32 = C.PCRE2_NEWLINE_NUL

	cBSRUnicode uint32 = C.PCRE2_BSR_UNICODE
	cBSRAnyCRLF uint32 = C.PCRE2_BSR_ANYCRLF

	cConfigNewline     uint32 = C.PCRE2_CONFIG_NEWLINE
	cConfigBSR         uint32 = C.PCRE2_CONFIG_BSR
	cConfigParensLimit uint32 = C.PCRE2_CONFIG_PARENSLIMIT

	cErrorNoMatch       int = C.PCRE2_ERROR_NOMATCH
	cErrorPartial       int = C.PCRE2_ERROR_PARTIAL
	cErrorCallout       int = C.PCRE2_ERROR_CALLOUT
	cErrorJITStackLimit int = C.PCRE2_ERROR_JIT_STACKLIMIT
	cErrorMatchLimit    int = C.PCRE2_ERROR_MATCHLIMIT
	cErrorDepthLimit    int = C.PCRE2_ERROR_DEPTHLIMIT
	cErrorHeapLimit     int = C.PCRE2_ERROR_HEAPLIMIT
)

type cPatternHandle struct {
	code      *C.pcre2_code_8
	tables    *C.uint8_t
	pattern   []byte
	cfg       CompileConfig
	hasSource bool
	repaired  bool
}

func cVersion() string {
	var buf [64]C.char
	C.pcre2_config_8(C.PCRE2_CONFIG_VERSION, unsafe.Pointer(&buf[0]))
	s := C.GoString(&buf[0])
	if idx := strings.IndexByte(s, ' '); idx > 0 {
		return s[:idx]
	}
	return s
}

func cUnicodeVersion() string {
	var buf [64]C.char
	C.pcre2_config_8(C.PCRE2_CONFIG_UNICODE_VERSION, unsafe.Pointer(&buf[0]))
	return C.GoString(&buf[0])
}

func cConfigUint32(what uint32) uint32 {
	var val C.uint32_t
	C.pcre2_config_8(C.uint32_t(what), unsafe.Pointer(&val))
	return uint32(val)
}

func cDefaultTablesBytes() [1088]byte {
	var out [1088]byte
	ptr := C.pcre2c_default_tables()
	C.memcpy(unsafe.Pointer(&out[0]), unsafe.Pointer(ptr), 1088)
	return out
}

func cMakeTablesBytes() [1088]byte {
	var out [1088]byte
	tbl := C.pcre2_maketables_8(nil)
	if tbl == nil {
		panic("pcre2_maketables_8 returned NULL")
	}
	defer C.pcre2_maketables_free_8(nil, tbl)
	C.memcpy(unsafe.Pointer(&out[0]), unsafe.Pointer(tbl), 1088)
	return out
}

func cLookupUCD(cp uint32) UCDRecord {
	rec := C.pcre2c_get_ucd(C.uint32_t(cp))
	if rec == nil {
		return UCDRecord{}
	}
	return UCDRecord{
		Script:           uint8(rec.script),
		Chartype:         uint8(rec.chartype),
		GbProp:           uint8(rec.gbprop),
		Caseset:          uint8(rec.caseset),
		OtherCase:        int32(rec.other_case),
		ScriptxBidiClass: uint16(rec.scriptx_bidiclass),
		Bprops:           uint16(rec.bprops),
	}
}

func cFormatError(errCode int) string {
	var buf [256]C.PCRE2_UCHAR8
	n := C.pcre2_get_error_message_8(C.int(errCode), &buf[0], 256)
	if n < 0 {
		return fmt.Sprintf("PCRE2 error %d", errCode)
	}
	return C.GoStringN((*C.char)(unsafe.Pointer(&buf[0])), C.int(n))
}

// guardedBytesPtr returns a C pointer to b's bytes. When b begins with a UTF-8
// continuation byte (0x80..0xBF), upstream PCRE2 10.49's pcre2_newline.c:174
// (BACKCHAR in was_newline under PCRE2_MATCH_INVALID_UTF or PCRE2_NO_UTF_CHECK)
// decrements ptr past start_subject[0] until (*ptr & 0xC0) != 0x80. Allocating
// a C buffer with a leading 0x00 sentinel byte isolates b[0] from preceding Go
// backing-array bytes and page boundaries without altering b's length or offsets.
func guardedBytesPtr(b []byte) (*C.PCRE2_UCHAR8, unsafe.Pointer) {
	if len(b) == 0 {
		return nil, nil
	}
	if (b[0] & 0xC0) != 0x80 {
		return (*C.PCRE2_UCHAR8)(unsafe.Pointer(&b[0])), nil
	}
	raw := C.malloc(C.size_t(len(b) + 1))
	if raw == nil {
		panic("malloc for guarded buffer failed")
	}
	*(*C.uint8_t)(raw) = 0
	dst := (*C.PCRE2_UCHAR8)(unsafe.Add(raw, 1))
	C.memcpy(unsafe.Pointer(dst), unsafe.Pointer(&b[0]), C.size_t(len(b)))
	return dst, raw
}

func cCompile(pattern []byte, cfg CompileConfig) (*cPatternHandle, error) {
	cctx := C.pcre2_compile_context_create_8(nil)
	if cctx == nil {
		return nil, fmt.Errorf("pcre2_compile_context_create_8 failed")
	}
	defer C.pcre2_compile_context_free_8(cctx)

	if cfg.ExtraOptions != 0 {
		C.pcre2_set_compile_extra_options_8(cctx, C.uint32_t(cfg.ExtraOptions))
	}
	if cfg.Newline != 0 {
		if rc := C.pcre2_set_newline_8(cctx, C.uint32_t(cfg.Newline)); rc != 0 {
			return nil, &CompileError{Code: int(rc), Message: cFormatError(int(rc))}
		}
	}
	if cfg.BSR != 0 {
		if rc := C.pcre2_set_bsr_8(cctx, C.uint32_t(cfg.BSR)); rc != 0 {
			return nil, &CompileError{Code: int(rc), Message: cFormatError(int(rc))}
		}
	}
	if cfg.ParensNestLimit != 0 {
		C.pcre2_set_parens_nest_limit_8(cctx, C.uint32_t(cfg.ParensNestLimit))
	}
	if cfg.MaxPatternLength != 0 {
		C.pcre2_set_max_pattern_length_8(cctx, C.PCRE2_SIZE(cfg.MaxPatternLength))
	}
	if cfg.HasMaxVarLookbehind {
		C.pcre2_set_max_varlookbehind_8(cctx, C.uint32_t(cfg.MaxVarLookbehind))
	}

	var cTables *C.uint8_t
	if cfg.Tables != nil {
		cTables = (*C.uint8_t)(C.malloc(1088))
		if cTables == nil {
			return nil, fmt.Errorf("malloc for custom tables failed")
		}
		C.memcpy(unsafe.Pointer(cTables), unsafe.Pointer(&cfg.Tables[0]), 1088)
		C.pcre2_set_character_tables_8(cctx, cTables)
	}

	patPtr, patAlloc := guardedBytesPtr(pattern)
	if patAlloc != nil {
		defer C.free(patAlloc)
	}
	var errCode C.int
	var errOffset C.PCRE2_SIZE
	code := C.pcre2_compile_8(patPtr, C.PCRE2_SIZE(len(pattern)), C.uint32_t(cfg.Options), &errCode, &errOffset, cctx)
	if code == nil {
		if cTables != nil {
			C.free(unsafe.Pointer(cTables))
		}
		return nil, &CompileError{
			Code:    int(errCode),
			Offset:  int(errOffset),
			Message: cFormatError(int(errCode)),
		}
	}
	savedCfg := cfg
	savedCfg.Tables = nil
	return &cPatternHandle{
		code:      code,
		tables:    cTables,
		pattern:   append([]byte(nil), pattern...),
		cfg:       savedCfg,
		hasSource: true,
	}, nil
}

func cConvertPattern(pattern []byte, cfg ConvertConfig) ([]byte, error) {
	cctx := C.pcre2_convert_context_create_8(nil)
	if cctx == nil {
		return nil, fmt.Errorf("pcre2_convert_context_create_8 failed")
	}
	defer C.pcre2_convert_context_free_8(cctx)

	if cfg.GlobSeparator != 0 {
		if rc := C.pcre2_set_glob_separator_8(cctx, C.uint32_t(cfg.GlobSeparator)); rc != 0 {
			return nil, &CompileError{
				Code:    int(rc),
				Offset:  0,
				Message: cFormatError(int(rc)),
			}
		}
	}
	if cfg.HasGlobEscape {
		if rc := C.pcre2_set_glob_escape_8(cctx, C.uint32_t(cfg.GlobEscape)); rc != 0 {
			return nil, &CompileError{
				Code:    int(rc),
				Offset:  0,
				Message: cFormatError(int(rc)),
			}
		}
	}

	patPtr, patAlloc := guardedBytesPtr(pattern)
	if patAlloc != nil {
		defer C.free(patAlloc)
	}

	if cfg.MaxOutputLength < 0 {
		return nil, &CompileError{
			Code:    C.PCRE2_ERROR_BADOPTION,
			Offset:  0,
			Message: "negative MaxOutputLength",
		}
	}
	if cfg.HasMaxOutputLength || cfg.MaxOutputLength > 0 {
		useLen := cfg.MaxOutputLength
		if useLen < 1 {
			useLen = 1
		}
		cBuf := (*C.PCRE2_UCHAR8)(C.malloc(C.size_t(useLen)))
		if cBuf == nil {
			return nil, fmt.Errorf("malloc failed")
		}
		defer C.free(unsafe.Pointer(cBuf))
		outPtr := cBuf
		outLen := C.PCRE2_SIZE(useLen)
		rc := C.pcre2_pattern_convert_8(patPtr, C.PCRE2_SIZE(len(pattern)), C.uint32_t(cfg.Options), &outPtr, &outLen, cctx)
		if rc != 0 {
			return nil, &CompileError{
				Code:    int(rc),
				Offset:  int(outLen),
				Message: cFormatError(int(rc)),
			}
		}
		return C.GoBytes(unsafe.Pointer(outPtr), C.int(outLen)), nil
	}

	var outPtr *C.PCRE2_UCHAR8
	var outLen C.PCRE2_SIZE
	rc := C.pcre2_pattern_convert_8(patPtr, C.PCRE2_SIZE(len(pattern)), C.uint32_t(cfg.Options), &outPtr, &outLen, cctx)
	if rc != 0 {
		return nil, &CompileError{
			Code:    int(rc),
			Offset:  int(outLen),
			Message: cFormatError(int(rc)),
		}
	}
	defer C.pcre2_converted_pattern_free_8(outPtr)
	return C.GoBytes(unsafe.Pointer(outPtr), C.int(outLen)), nil
}

func cClose(h *cPatternHandle) {
	if h == nil {
		return
	}
	if h.code != nil {
		C.pcre2_code_free_8(h.code)
		h.code = nil
	}
	if h.tables != nil {
		C.free(unsafe.Pointer(h.tables))
		h.tables = nil
	}
}

func cCaptureCount(h *cPatternHandle) uint32 {
	if h == nil || h.code == nil {
		return 0
	}
	var count C.uint32_t
	C.pcre2_pattern_info_8(h.code, C.PCRE2_INFO_CAPTURECOUNT, unsafe.Pointer(&count))
	return uint32(count)
}

func cEffectiveOptions(h *cPatternHandle) uint32 {
	if h == nil || h.code == nil {
		return 0
	}
	var opts C.uint32_t
	C.pcre2_pattern_info_8(h.code, C.PCRE2_INFO_ALLOPTIONS, unsafe.Pointer(&opts))
	return uint32(opts)
}

func cHasZeroLenLookbehind(h *cPatternHandle) bool {
	if h == nil || h.code == nil {
		return false
	}
	return (C.pcre2c_scan_lookbehind_flags(h.code) & 1) != 0
}

func cHasVReverse(h *cPatternHandle) bool {
	if h == nil || h.code == nil {
		return false
	}
	return (C.pcre2c_scan_lookbehind_flags(h.code) & 2) != 0
}

func cCanInspectBeforeStart(h *cPatternHandle) bool {
	if h == nil || h.code == nil {
		return false
	}
	return (C.pcre2c_scan_lookbehind_flags(h.code) & 4) != 0
}

func cHasPatternNotEmpty(h *cPatternHandle) bool {
	if h == nil || h.code == nil {
		return false
	}
	return (C.pcre2c_scan_lookbehind_flags(h.code) & 8) != 0
}

func cHasQuantifiedAnyNewlineBug(h *cPatternHandle) bool {
	if h == nil || h.code == nil {
		return false
	}
	return (C.pcre2c_scan_lookbehind_flags(h.code) & 16) != 0
}

func cProbeDirectCU(h *cPatternHandle) (hasProbe, hasFirst, hasReq, reqCaseless C.int, reqCU C.uint32_t) {
	if h == nil || h.code == nil || h.repaired || !h.hasSource || (h.cfg.Options&cOptLiteral) != 0 {
		return 0, 0, 0, 0, 0
	}
	if C.pcre2c_needs_direct_cu_probe(h.code) == 0 {
		return 0, 0, 0, 0, 0
	}
	var skip int
	if len(h.pattern) > 0 {
		rawPtr, rawAlloc := guardedBytesPtr(h.pattern)
		if rawAlloc != nil {
			defer C.free(rawAlloc)
		}
		skip = int(C.pcre2c_skip_pso_header(rawPtr, C.PCRE2_SIZE(len(h.pattern)), C.uint32_t(h.cfg.Options)))
	}
	probePat := make([]byte, 0, len(h.pattern)+9)
	probePat = append(probePat, h.pattern[:skip]...)
	probePat = append(probePat, "(*COMMIT)"...)
	probePat = append(probePat, h.pattern[skip:]...)

	cctx := C.pcre2_compile_context_create_8(nil)
	if cctx == nil {
		return 0, 0, 0, 0, 0
	}
	defer C.pcre2_compile_context_free_8(cctx)

	probeExtra := h.cfg.ExtraOptions
	if (uint32(C.pcre2c_overall_options(h.code)) & C.PCRE2_MULTILINE) == 0 {
		probeExtra &^= C.PCRE2_EXTRA_MATCH_LINE
	}
	if probeExtra != 0 {
		C.pcre2_set_compile_extra_options_8(cctx, C.uint32_t(probeExtra))
	}
	if h.cfg.Newline != 0 {
		_ = C.pcre2_set_newline_8(cctx, C.uint32_t(h.cfg.Newline))
	}
	if h.cfg.BSR != 0 {
		_ = C.pcre2_set_bsr_8(cctx, C.uint32_t(h.cfg.BSR))
	}
	if h.cfg.ParensNestLimit != 0 {
		C.pcre2_set_parens_nest_limit_8(cctx, C.uint32_t(h.cfg.ParensNestLimit))
	}
	if h.cfg.HasMaxVarLookbehind {
		C.pcre2_set_max_varlookbehind_8(cctx, C.uint32_t(h.cfg.MaxVarLookbehind))
	}
	if h.tables != nil {
		C.pcre2_set_character_tables_8(cctx, h.tables)
	}

	probePtr, probeAlloc := guardedBytesPtr(probePat)
	if probeAlloc != nil {
		defer C.free(probeAlloc)
	}
	probeOpts := (h.cfg.Options &^ cOptAnchored) &^ cOptNoStartOptimize
	var errCode C.int
	var errOffset C.PCRE2_SIZE
	probeCode := C.pcre2_compile_8(probePtr, C.PCRE2_SIZE(len(probePat)), C.uint32_t(probeOpts), &errCode, &errOffset, cctx)
	if probeCode == nil {
		return 0, 0, 0, 0, 0
	}
	defer C.pcre2_code_free_8(probeCode)

	var firstCU C.uint32_t
	var firstCaseless C.int
	C.pcre2c_extract_probe_cu(probeCode, &hasFirst, &firstCU, &firstCaseless, &hasReq, &reqCU, &reqCaseless)
	return 1, hasFirst, hasReq, reqCaseless, reqCU
}

func cHasStartOptimizeCaseBug(h *cPatternHandle) bool {
	if h == nil || h.code == nil || h.repaired {
		return false
	}
	hasProbe, hasFirst, hasReq, reqCaseless, reqCU := cProbeDirectCU(h)
	cloned := C.pcre2c_clone_sound_start_opt_ex(h.code, hasProbe, hasFirst, hasReq, reqCU, reqCaseless)
	if cloned == nil {
		return false
	}
	C.pcre2_code_free_8(cloned)
	return true
}

func cCloneSoundStartOpt(h *cPatternHandle) *cPatternHandle {
	if h == nil || h.code == nil || h.repaired {
		return nil
	}
	hasProbe, hasFirst, hasReq, reqCaseless, reqCU := cProbeDirectCU(h)
	cloned := C.pcre2c_clone_sound_start_opt_ex(h.code, hasProbe, hasFirst, hasReq, reqCU, reqCaseless)
	if cloned == nil {
		return nil
	}
	return &cPatternHandle{code: cloned, repaired: true}
}

func cHasBumpalongVerb(h *cPatternHandle) bool {
	if h == nil || h.code == nil {
		return false
	}
	return (C.pcre2c_scan_lookbehind_flags(h.code) & 256) != 0
}

func cHasScanSubstringNotEOLBug(h *cPatternHandle) bool {
	if h == nil || h.code == nil {
		return false
	}
	flags := C.pcre2c_scan_scs_dollar_flags(h.code)
	return (flags&1) != 0 && ((flags&(2|4)) != 0 || (flags&(8|16)) == (8|16))
}

func cCanCrossCheckScanSubstringNotEOLWithJIT(h *cPatternHandle) bool {
	if h == nil || h.code == nil {
		return false
	}
	flags := C.pcre2c_scan_scs_dollar_flags(h.code)
	return (flags&1) != 0 && (flags&(8|16)) == 0
}

func cCloneNotEOLOuterDollarFail(h *cPatternHandle) *cPatternHandle {
	if h == nil || h.code == nil {
		return nil
	}
	cloned := C.pcre2c_clone_not_eol_outer_dollar_fail(h.code)
	if cloned == nil {
		return nil
	}
	return &cPatternHandle{code: cloned, repaired: true}
}

func cHasAutoPossessBugCandidate(h *cPatternHandle) bool {
	if h == nil || h.code == nil {
		return false
	}
	return C.pcre2c_has_auto_possess_bug_candidate(h.code) != 0
}

func cCloneSoundAutoPossess(h, noPoss *cPatternHandle) *cPatternHandle {
	if h == nil || h.code == nil || noPoss == nil || noPoss.code == nil {
		return nil
	}
	cloned := C.pcre2c_clone_sound_auto_possess(h.code, noPoss.code)
	if cloned == nil {
		return nil
	}
	// Leave repaired == false so CloneWithSoundStartOpt can still layer on top
	// when a pattern simultaneously triggers both upstream defects.
	return &cPatternHandle{code: cloned}
}

func cCanCrossCheckDFAExistenceWithOrdinary(h *cPatternHandle) bool {
	if h == nil || h.code == nil {
		return false
	}
	return (C.pcre2c_scan_lookbehind_flags(h.code) & 32) == 0
}

func cHasSingleGreedyQuantifierForDFA(h *cPatternHandle) bool {
	if h == nil || h.code == nil {
		return false
	}
	return (C.pcre2c_scan_lookbehind_flags(h.code) & (32 | 64)) == 0
}

func cCanCrossCheckDFAPartialSoftWithOrdinary(h *cPatternHandle) bool {
	if h == nil || h.code == nil {
		return false
	}
	return (C.pcre2c_scan_lookbehind_flags(h.code) & (32 | 64 | 128)) == 0
}

func cHasBackref(h *cPatternHandle) bool {
	if h == nil || h.code == nil {
		return false
	}
	var top C.uint32_t
	C.pcre2_pattern_info_8(h.code, C.PCRE2_INFO_BACKREFMAX, unsafe.Pointer(&top))
	return top > 0
}

func cNamedGroups(h *cPatternHandle) []NamedGroup {
	if h == nil || h.code == nil {
		return nil
	}
	var nameCount C.uint32_t
	C.pcre2_pattern_info_8(h.code, C.PCRE2_INFO_NAMECOUNT, unsafe.Pointer(&nameCount))
	if nameCount == 0 {
		return nil
	}
	var entrySize C.uint32_t
	C.pcre2_pattern_info_8(h.code, C.PCRE2_INFO_NAMEENTRYSIZE, unsafe.Pointer(&entrySize))
	var tablePtr C.PCRE2_SPTR8
	C.pcre2_pattern_info_8(h.code, C.PCRE2_INFO_NAMETABLE, unsafe.Pointer(&tablePtr))
	if tablePtr == nil || entrySize < 3 {
		return nil
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(tablePtr)), int(nameCount)*int(entrySize))
	stride := int(entrySize)
	var out []NamedGroup
	for i := 0; i < int(nameCount); i++ {
		slot := raw[i*stride : (i+1)*stride]
		num := (int(slot[0]) << 8) | int(slot[1])
		nameBytes := slot[2:]
		nulIdx := 0
		for nulIdx < len(nameBytes) && nameBytes[nulIdx] != 0 {
			nulIdx++
		}
		name := string(nameBytes[:nulIdx])
		if len(out) > 0 && out[len(out)-1].Name == name {
			out[len(out)-1].Numbers = append(out[len(out)-1].Numbers, num)
		} else {
			out = append(out, NamedGroup{
				Name:    name,
				Numbers: []int{num},
			})
		}
	}
	return out
}

func createMatchContext(cfg MatchConfig) *C.pcre2_match_context_8 {
	mctx := C.pcre2_match_context_create_8(nil)
	if mctx == nil {
		panic("pcre2_match_context_create_8 returned NULL")
	}
	if cfg.MatchLimit != 0 {
		C.pcre2_set_match_limit_8(mctx, C.uint32_t(cfg.MatchLimit))
	}
	if cfg.DepthLimit != 0 {
		C.pcre2_set_depth_limit_8(mctx, C.uint32_t(cfg.DepthLimit))
	}
	if cfg.HasHeapLimit {
		C.pcre2_set_heap_limit_8(mctx, C.uint32_t(cfg.HeapLimit))
	}
	if cfg.HasOffsetLimit {
		C.pcre2_set_offset_limit_8(mctx, C.PCRE2_SIZE(cfg.OffsetLimit))
	}
	return mctx
}

func attachCallout(mctx *C.pcre2_match_context_8, cfg MatchConfig, st *C.pcre2c_callout_state) {
	if !cfg.HasCalloutFail && !cfg.HasCalloutError && !cfg.HasCalloutData && !cfg.RecordCallouts {
		return
	}
	*st = C.pcre2c_callout_state{}
	if cfg.RecordCallouts {
		st.record = 1
	}
	if cfg.HasCalloutFail {
		st.has_fail = 1
		st.fail_num = C.uint32_t(cfg.CalloutFailNum)
		st.fail_at = C.int(cfg.CalloutFailAt)
	}
	if cfg.HasCalloutError {
		st.has_error = 1
		st.error_num = C.uint32_t(cfg.CalloutErrorNum)
		st.error_at = C.int(cfg.CalloutErrorAt)
	}
	if cfg.HasCalloutData {
		st.has_data = 1
		st.data_val = C.int32_t(cfg.CalloutData)
	}
	C.pcre2c_set_callout(mctx, st)
}

func populateCallouts(res *MatchResult, cfg MatchConfig, st *C.pcre2c_callout_state) {
	if !cfg.RecordCallouts || st == nil {
		return
	}
	res.CalloutCount = int(st.total_count)
	n := int(st.rec_count)
	if n <= 0 || st.records == nil {
		return
	}
	recs := unsafe.Slice(st.records, n)
	out := make([]CalloutRecord, n)
	for i := 0; i < n; i++ {
		r := recs[i]
		var cStr []byte
		if r.has_callout_string != 0 {
			if r.callout_string_length > 0 && r.callout_string != nil {
				cStr = C.GoBytes(unsafe.Pointer(r.callout_string), C.int(r.callout_string_length))
			} else {
				cStr = []byte{}
			}
		}
		var markBytes []byte
		if r.has_mark != 0 {
			if r.mark_length > 0 && r.mark != nil {
				markBytes = C.GoBytes(unsafe.Pointer(r.mark), C.int(r.mark_length))
			} else {
				markBytes = []byte{}
			}
		}
		capTop := int(r.capture_top)
		var caps []Span
		if capTop > 0 {
			caps = make([]Span, capTop)
			caps[0] = Span{Start: -1, End: -1, Set: false}
			if capTop > 1 && r.captures != nil {
				rawCaps := unsafe.Slice(r.captures, capTop*2)
				for g := 1; g < capTop; g++ {
					s := rawCaps[g*2]
					e := rawCaps[g*2+1]
					if s == C.PCRE2_UNSET {
						caps[g] = Span{Start: -1, End: -1, Set: false}
					} else {
						caps[g] = Span{Start: int(s), End: int(e), Set: true}
					}
				}
			}
		}
		out[i] = CalloutRecord{
			CalloutNumber:       uint32(r.callout_number),
			HasCalloutString:    r.has_callout_string != 0,
			CalloutString:       cStr,
			CalloutStringOffset: int(r.callout_string_offset),
			CaptureTop:          capTop,
			CaptureLast:         int(r.capture_last),
			Captures:            caps,
			StartMatch:          int(r.start_match),
			CurrentPosition:     int(r.current_position),
			PatternPosition:     int(r.pattern_position),
			NextItemLength:      int(r.next_item_length),
			HasMark:             r.has_mark != 0,
			Mark:                markBytes,
			BacktrackOccurred:   (uint32(r.callout_flags) & C.PCRE2_CALLOUT_BACKTRACK) != 0,
			StartMatchChanged:   (uint32(r.callout_flags) & C.PCRE2_CALLOUT_STARTMATCH) != 0,
		}
	}
	res.Callouts = out
}

func cMatch(h *cPatternHandle, subject []byte, cfg MatchConfig) MatchResult {
	if h == nil || h.code == nil {
		return MatchResult{ErrorCode: C.PCRE2_ERROR_NULL}
	}
	mctx := createMatchContext(cfg)
	defer C.pcre2_match_context_free_8(mctx)
	var calloutSt C.pcre2c_callout_state
	attachCallout(mctx, cfg, &calloutSt)
	defer C.pcre2c_free_callout_state(&calloutSt)

	md := C.pcre2_match_data_create_from_pattern_8(h.code, nil)
	if md == nil {
		panic("pcre2_match_data_create_from_pattern_8 returned NULL")
	}
	defer C.pcre2_match_data_free_8(md)
	C.pcre2c_reset_match_data(md)

	subjPtr, subjAlloc := guardedBytesPtr(subject)
	if subjAlloc != nil {
		defer C.free(subjAlloc)
	}
	rc := C.pcre2_match_8(h.code, subjPtr, C.PCRE2_SIZE(len(subject)), C.PCRE2_SIZE(cfg.StartOffset), C.uint32_t(cfg.Options|C.PCRE2_NO_JIT), md, mctx)
	res := extractMatchResult(int(rc), md)
	populateCallouts(&res, cfg, &calloutSt)
	return res
}

func cJITMatchPartial(h *cPatternHandle, subject []byte, cfg MatchConfig) (MatchResult, bool) {
	if h == nil || h.code == nil {
		return MatchResult{}, false
	}
	// Compile JIT onto a temporary copy of h.code so calling JITMatchPartial
	// never mutates the shared interpreter handle's executable_jit state.
	jitCode := C.pcre2_code_copy_with_tables_8(h.code)
	if jitCode == nil {
		return MatchResult{}, false
	}
	defer C.pcre2_code_free_8(jitCode)

	jrc := C.pcre2_jit_compile_8(jitCode, C.PCRE2_JIT_COMPLETE|C.PCRE2_JIT_PARTIAL_SOFT|C.PCRE2_JIT_PARTIAL_HARD)
	if jrc != 0 {
		return MatchResult{}, false
	}
	mctx := createMatchContext(cfg)
	defer C.pcre2_match_context_free_8(mctx)
	var calloutSt C.pcre2c_callout_state
	attachCallout(mctx, cfg, &calloutSt)
	defer C.pcre2c_free_callout_state(&calloutSt)

	md := C.pcre2_match_data_create_from_pattern_8(jitCode, nil)
	if md == nil {
		panic("pcre2_match_data_create_from_pattern_8 returned NULL")
	}
	defer C.pcre2_match_data_free_8(md)
	C.pcre2c_reset_match_data(md)

	subjPtr, subjAlloc := guardedBytesPtr(subject)
	if subjAlloc != nil {
		defer C.free(subjAlloc)
	}
	jitOpts := cfg.Options &^ cOptDisableRecurseLoopCheck
	rc := C.pcre2_match_8(jitCode, subjPtr, C.PCRE2_SIZE(len(subject)), C.PCRE2_SIZE(cfg.StartOffset), C.uint32_t(jitOpts), md, mctx)
	if rc == C.PCRE2_ERROR_BADOPTION || rc == C.PCRE2_ERROR_JIT_BADOPTION || md.matchedby != C.PCRE2_MATCHEDBY_JIT {
		return MatchResult{}, false
	}
	res := extractMatchResult(int(rc), md)
	populateCallouts(&res, cfg, &calloutSt)
	return res, true
}

func cJITMatchAll(h *cPatternHandle, subject []byte, cfg MatchConfig) ([]MatchResult, error, bool) {
	if h == nil || h.code == nil {
		return nil, nil, false
	}
	jitCode := C.pcre2_code_copy_with_tables_8(h.code)
	if jitCode == nil {
		return nil, nil, false
	}
	defer C.pcre2_code_free_8(jitCode)

	jrc := C.pcre2_jit_compile_8(jitCode, C.PCRE2_JIT_COMPLETE)
	if jrc != 0 {
		return nil, nil, false
	}
	mctx := createMatchContext(cfg)
	defer C.pcre2_match_context_free_8(mctx)
	var calloutSt C.pcre2c_callout_state
	attachCallout(mctx, cfg, &calloutSt)
	defer C.pcre2c_free_callout_state(&calloutSt)

	md := C.pcre2_match_data_create_from_pattern_8(jitCode, nil)
	if md == nil {
		panic("pcre2_match_data_create_from_pattern_8 returned NULL")
	}
	defer C.pcre2_match_data_free_8(md)

	subjPtr, subjAlloc := guardedBytesPtr(subject)
	if subjAlloc != nil {
		defer C.free(subjAlloc)
	}

	var results []MatchResult
	startOff := C.PCRE2_SIZE(cfg.StartOffset)
	baseOpts := cfg.Options &^ cOptDisableRecurseLoopCheck
	opts := C.uint32_t(baseOpts)
	for {
		C.pcre2c_reset_match_data(md)
		C.pcre2c_reset_callout_records(&calloutSt)
		rc := C.pcre2_match_8(jitCode, subjPtr, C.PCRE2_SIZE(len(subject)), startOff, opts, md, mctx)
		if rc == C.PCRE2_ERROR_BADOPTION || rc == C.PCRE2_ERROR_JIT_BADOPTION || md.matchedby != C.PCRE2_MATCHEDBY_JIT {
			return nil, nil, false
		}
		if rc == C.PCRE2_ERROR_NOMATCH {
			break
		}
		if rc < 0 && rc != C.PCRE2_ERROR_PARTIAL {
			return results, &MatchError{Code: int(rc), Message: cFormatError(int(rc))}, true
		}
		res := extractMatchResult(int(rc), md)
		populateCallouts(&res, cfg, &calloutSt)
		results = append(results, res)
		if C.pcre2_next_match_8(md, &startOff, &opts) == 0 {
			break
		}
		opts |= C.uint32_t(baseOpts)
	}
	return results, nil, true
}

func createDFAMatchData(h *cPatternHandle, cfg MatchConfig) *C.pcre2_match_data_8 {
	ovCount := C.uint32_t(max(cCaptureCount(h)+1, 100))
	if cfg.HasOvector {
		ovCount = C.uint32_t(cfg.Ovector)
	}
	md := C.pcre2_match_data_create_8(ovCount, nil)
	if md == nil {
		panic("pcre2_match_data_create_8 returned NULL")
	}
	return md
}

func cDFAMatch(h *cPatternHandle, subject []byte, cfg MatchConfig) MatchResult {
	if h == nil || h.code == nil {
		return MatchResult{ErrorCode: C.PCRE2_ERROR_NULL}
	}
	mctx := createMatchContext(cfg)
	defer C.pcre2_match_context_free_8(mctx)
	var calloutSt C.pcre2c_callout_state
	attachCallout(mctx, cfg, &calloutSt)
	defer C.pcre2c_free_callout_state(&calloutSt)

	md := createDFAMatchData(h, cfg)
	defer C.pcre2_match_data_free_8(md)
	C.pcre2c_reset_match_data(md)

	subjPtr, subjAlloc := guardedBytesPtr(subject)
	if subjAlloc != nil {
		defer C.free(subjAlloc)
	}
	ws := cfg.DFAWorkspace
	if len(ws) == 0 {
		ws = make([]int32, 1000)
		ws[0] = -1
	}
	wsPtr := (*C.int)(unsafe.Pointer(&ws[0]))
	rc := C.pcre2_dfa_match_8(
		h.code,
		subjPtr,
		C.PCRE2_SIZE(len(subject)),
		C.PCRE2_SIZE(cfg.StartOffset),
		C.uint32_t(cfg.Options),
		md,
		mctx,
		wsPtr,
		C.PCRE2_SIZE(len(ws)),
	)
	res := extractDFAMatchResult(int(rc), md)
	populateCallouts(&res, cfg, &calloutSt)
	return res
}

func cDFAMatchAll(h *cPatternHandle, subject []byte, cfg MatchConfig) ([]MatchResult, error) {
	if h == nil || h.code == nil {
		return nil, &MatchError{Code: C.PCRE2_ERROR_NULL, Message: cFormatError(C.PCRE2_ERROR_NULL)}
	}
	mctx := createMatchContext(cfg)
	defer C.pcre2_match_context_free_8(mctx)
	var calloutSt C.pcre2c_callout_state
	attachCallout(mctx, cfg, &calloutSt)
	defer C.pcre2c_free_callout_state(&calloutSt)

	md := createDFAMatchData(h, cfg)
	defer C.pcre2_match_data_free_8(md)

	subjPtr, subjAlloc := guardedBytesPtr(subject)
	if subjAlloc != nil {
		defer C.free(subjAlloc)
	}
	ws := make([]int32, 1000)
	ws[0] = -1
	wsPtr := (*C.int)(unsafe.Pointer(&ws[0]))

	var results []MatchResult
	startOff := C.PCRE2_SIZE(cfg.StartOffset)
	opts := C.uint32_t(cfg.Options)
	for {
		C.pcre2c_reset_match_data(md)
		C.pcre2c_reset_callout_records(&calloutSt)
		rc := C.pcre2_dfa_match_8(
			h.code,
			subjPtr,
			C.PCRE2_SIZE(len(subject)),
			startOff,
			opts,
			md,
			mctx,
			wsPtr,
			C.PCRE2_SIZE(len(ws)),
		)
		if rc == C.PCRE2_ERROR_NOMATCH {
			break
		}
		if rc < 0 && rc != C.PCRE2_ERROR_PARTIAL {
			return results, &MatchError{Code: int(rc), Message: cFormatError(int(rc))}
		}
		res := extractDFAMatchResult(int(rc), md)
		populateCallouts(&res, cfg, &calloutSt)
		results = append(results, res)
		if C.pcre2_next_match_8(md, &startOff, &opts) == 0 {
			break
		}
		opts |= C.uint32_t(cfg.Options)
	}
	return results, nil
}

func cMatchAll(h *cPatternHandle, subject []byte, cfg MatchConfig) ([]MatchResult, error) {
	if h == nil || h.code == nil {
		return nil, &MatchError{Code: C.PCRE2_ERROR_NULL, Message: cFormatError(C.PCRE2_ERROR_NULL)}
	}
	mctx := createMatchContext(cfg)
	defer C.pcre2_match_context_free_8(mctx)
	var calloutSt C.pcre2c_callout_state
	attachCallout(mctx, cfg, &calloutSt)
	defer C.pcre2c_free_callout_state(&calloutSt)

	md := C.pcre2_match_data_create_from_pattern_8(h.code, nil)
	if md == nil {
		panic("pcre2_match_data_create_from_pattern_8 returned NULL")
	}
	defer C.pcre2_match_data_free_8(md)

	subjPtr, subjAlloc := guardedBytesPtr(subject)
	if subjAlloc != nil {
		defer C.free(subjAlloc)
	}

	var results []MatchResult
	startOff := C.PCRE2_SIZE(cfg.StartOffset)
	opts := C.uint32_t(cfg.Options | C.PCRE2_NO_JIT)
	for {
		C.pcre2c_reset_match_data(md)
		C.pcre2c_reset_callout_records(&calloutSt)
		rc := C.pcre2_match_8(h.code, subjPtr, C.PCRE2_SIZE(len(subject)), startOff, opts, md, mctx)
		if rc == C.PCRE2_ERROR_NOMATCH {
			break
		}
		if rc < 0 && rc != C.PCRE2_ERROR_PARTIAL {
			return results, &MatchError{Code: int(rc), Message: cFormatError(int(rc))}
		}
		res := extractMatchResult(int(rc), md)
		populateCallouts(&res, cfg, &calloutSt)
		results = append(results, res)
		if C.pcre2_next_match_8(md, &startOff, &opts) == 0 {
			break
		}
		opts |= C.uint32_t(cfg.Options | C.PCRE2_NO_JIT)
	}
	return results, nil
}

const allCSubOptions = cOptSubstituteGlobal | cOptSubstituteExtended |
	cOptSubstituteUnsetEmpty | cOptSubstituteUnknownUnset |
	cOptSubstituteOverflowLength | cOptSubstituteLiteral |
	cOptSubstituteMatched | cOptSubstituteReplacementOnly

func cSubstitute(h *cPatternHandle, subject, replacement []byte, cfg SubstituteConfig) SubstituteResult {
	if h == nil || h.code == nil {
		return SubstituteResult{ErrorCode: C.PCRE2_ERROR_NULL, ErrorOffset: -1}
	}
	mctx := createMatchContext(cfg.MatchConfig)
	defer C.pcre2_match_context_free_8(mctx)
	var calloutSt C.pcre2c_callout_state
	attachCallout(mctx, cfg.MatchConfig, &calloutSt)
	defer C.pcre2c_free_callout_state(&calloutSt)
	var subCalloutSt C.pcre2c_sub_callout_state
	useSubCallout := cfg.SubstituteCallout || cfg.SubstituteSkip > 0 || cfg.SubstituteStop > 0
	if useSubCallout {
		subCalloutSt.skip_at = C.int(cfg.SubstituteSkip)
		subCalloutSt.stop_at = C.int(cfg.SubstituteStop)
		C.pcre2c_set_sub_callout(mctx, &subCalloutSt)
	}

	md := C.pcre2_match_data_create_from_pattern_8(h.code, nil)
	if md == nil {
		panic("pcre2_match_data_create_from_pattern_8 returned NULL")
	}
	defer C.pcre2_match_data_free_8(md)
	C.pcre2c_reset_match_data(md)

	subjPtr, subjAlloc := guardedBytesPtr(subject)
	if subjAlloc != nil {
		defer C.free(subjAlloc)
	}
	var replPtr *C.PCRE2_UCHAR8
	if len(replacement) > 0 {
		replPtr = (*C.PCRE2_UCHAR8)(unsafe.Pointer(&replacement[0]))
	}

	if (cfg.Options & cOptSubstituteMatched) != 0 {
		C.pcre2_match_8(
			h.code,
			subjPtr,
			C.PCRE2_SIZE(len(subject)),
			C.PCRE2_SIZE(cfg.StartOffset),
			C.uint32_t((cfg.Options&^allCSubOptions)|C.PCRE2_NO_JIT),
			md,
			mctx,
		)
	}

	bufCap := len(subject)*2 + len(replacement) + 256
	if bufCap < 1024 {
		bufCap = 1024
	}
	buf := make([]byte, bufCap)
	outLen := C.PCRE2_SIZE(len(buf))

	rc := C.pcre2_substitute_8(
		h.code,
		subjPtr,
		C.PCRE2_SIZE(len(subject)),
		C.PCRE2_SIZE(cfg.StartOffset),
		C.uint32_t(cfg.Options|cOptSubstituteOverflowLength|C.PCRE2_NO_JIT),
		md,
		mctx,
		replPtr,
		C.PCRE2_SIZE(len(replacement)),
		(*C.PCRE2_UCHAR8)(unsafe.Pointer(&buf[0])),
		&outLen,
	)
	if rc == C.PCRE2_ERROR_NOMEMORY && outLen > C.PCRE2_SIZE(len(buf)) {
		buf = make([]byte, int(outLen))
		C.pcre2c_reset_match_data(md)
		calloutSt.count = 0
		C.pcre2c_reset_callout_records(&calloutSt)
		subCalloutSt.count = 0
		if (cfg.Options & cOptSubstituteMatched) != 0 {
			C.pcre2_match_8(
				h.code,
				subjPtr,
				C.PCRE2_SIZE(len(subject)),
				C.PCRE2_SIZE(cfg.StartOffset),
				C.uint32_t((cfg.Options&^allCSubOptions)|C.PCRE2_NO_JIT),
				md,
				mctx,
			)
		}
		rc = C.pcre2_substitute_8(
			h.code,
			subjPtr,
			C.PCRE2_SIZE(len(subject)),
			C.PCRE2_SIZE(cfg.StartOffset),
			C.uint32_t(cfg.Options|C.PCRE2_NO_JIT),
			md,
			mctx,
			replPtr,
			C.PCRE2_SIZE(len(replacement)),
			(*C.PCRE2_UCHAR8)(unsafe.Pointer(&buf[0])),
			&outLen,
		)
	}
	var callouts []SubstituteCalloutRecord
	if useSubCallout && subCalloutSt.count > 0 {
		n := int(subCalloutSt.count)
		if n > C.PCRE2C_MAX_SUB_CALLOUTS {
			n = C.PCRE2C_MAX_SUB_CALLOUTS
		}
		callouts = make([]SubstituteCalloutRecord, n)
		for i := 0; i < n; i++ {
			rec := subCalloutSt.records[i]
			callouts[i] = SubstituteCalloutRecord{
				SubsCount:   int(rec.subscount),
				MatchStart:  int(rec.match_start),
				MatchEnd:    int(rec.match_end),
				OutputStart: int(rec.output_start),
				OutputEnd:   int(rec.output_end),
			}
		}
	}
	if rc < 0 {
		errOff := -1
		if outLen != C.PCRE2_UNSET {
			errOff = int(outLen)
		} else if rc >= C.PCRE2_ERROR_UTF8_ERR21 && rc <= C.PCRE2_ERROR_UTF8_ERR1 {
			if sc := C.pcre2_get_startchar_8(md); sc != C.PCRE2_UNSET {
				errOff = int(sc)
			}
		}
		return SubstituteResult{
			Count:       int(rc),
			ErrorCode:   int(rc),
			ErrorOffset: errOff,
			Callouts:    callouts,
		}
	}
	return SubstituteResult{
		Output:      append([]byte(nil), buf[:int(outLen)]...),
		Count:       int(rc),
		ErrorOffset: -1,
		Callouts:    callouts,
	}
}

func cSubstitutePerMatch(h *cPatternHandle, subject, replacement []byte, cfg SubstituteConfig) SubstituteResult {
	if h == nil || h.code == nil ||
		(cfg.Options&cOptSubstituteGlobal) == 0 ||
		(cfg.Options&cOptSubstituteExtended) == 0 ||
		(cfg.Options&cOptSubstituteLiteral) != 0 ||
		(cfg.Options&cOptSubstituteMatched) != 0 ||
		cfg.StartOffset < 0 || cfg.StartOffset > len(subject) ||
		((cfg.Options&(cOptPartialSoft|cOptPartialHard)) != 0 && (cfg.Options&cOptSubstituteReplacementOnly) == 0) {
		return cSubstitute(h, subject, replacement, cfg)
	}
	utf := (cEffectiveOptions(h) & cOptUTF) != 0
	if utf && (cfg.Options&cOptNoUTFCheck) == 0 && !utf8.Valid(replacement) {
		return cSubstitute(h, subject, replacement, cfg)
	}

	mctx := createMatchContext(cfg.MatchConfig)
	defer C.pcre2_match_context_free_8(mctx)
	var calloutSt C.pcre2c_callout_state
	attachCallout(mctx, cfg.MatchConfig, &calloutSt)
	defer C.pcre2c_free_callout_state(&calloutSt)

	md := C.pcre2_match_data_create_from_pattern_8(h.code, nil)
	if md == nil {
		panic("pcre2_match_data_create_from_pattern_8 returned NULL")
	}
	defer C.pcre2_match_data_free_8(md)

	subjPtr, subjAlloc := guardedBytesPtr(subject)
	if subjAlloc != nil {
		defer C.free(subjAlloc)
	}
	var replPtr *C.PCRE2_UCHAR8
	if len(replacement) > 0 {
		replPtr = (*C.PCRE2_UCHAR8)(unsafe.Pointer(&replacement[0]))
	}

	useSubCallout := cfg.SubstituteCallout || cfg.SubstituteSkip > 0 || cfg.SubstituteStop > 0
	replOnly := (cfg.Options & cOptSubstituteReplacementOnly) != 0
	curMatchOpts := C.uint32_t(((cfg.Options &^ allCSubOptions) &^ cOptCopyMatchedSubject) | C.PCRE2_NO_JIT)
	singleSubOpts := C.uint32_t(((cfg.Options & allCSubOptions) &^ cOptSubstituteGlobal) |
		cOptSubstituteMatched | cOptSubstituteReplacementOnly | cOptNoUTFCheck)

	var out []byte
	if !replOnly && cfg.StartOffset > 0 {
		out = append(out, subject[:cfg.StartOffset]...)
	}

	repCap := len(replacement) + 256
	if repCap < 1024 {
		repCap = 1024
	}
	repBuf := make([]byte, repCap)

	var callouts []SubstituteCalloutRecord
	startOff := C.PCRE2_SIZE(cfg.StartOffset)
	var goptions C.uint32_t
	subs := 0

	for {
		C.pcre2c_reset_match_data(md)
		rc := C.pcre2_match_8(
			h.code,
			subjPtr,
			C.PCRE2_SIZE(len(subject)),
			startOff,
			curMatchOpts|goptions,
			md,
			mctx,
		)
		if utf {
			curMatchOpts |= C.uint32_t(cOptNoUTFCheck)
		}
		if rc == C.PCRE2_ERROR_NOMATCH {
			break
		}
		if rc < 0 {
			errOff := -1
			if rc >= C.PCRE2_ERROR_UTF8_ERR21 && rc <= C.PCRE2_ERROR_UTF8_ERR1 {
				if sc := C.pcre2_get_startchar_8(md); sc != C.PCRE2_UNSET {
					errOff = int(sc)
				}
			}
			return SubstituteResult{
				Count:       int(rc),
				ErrorCode:   int(rc),
				ErrorOffset: errOff,
				Callouts:    callouts,
			}
		}

		ovPtr := C.pcre2_get_ovector_pointer_8(md)
		ov := unsafe.Slice(ovPtr, 2)
		ov0, ov1 := ov[0], ov[1]
		if ov1 < ov0 || ov0 < startOff {
			return SubstituteResult{
				Count:       C.PCRE2_ERROR_BADSUBSPATTERN,
				ErrorCode:   C.PCRE2_ERROR_BADSUBSPATTERN,
				ErrorOffset: -1,
				Callouts:    callouts,
			}
		}

		subs++
		if !replOnly && ov0 > startOff {
			out = append(out, subject[int(startOff):int(ov0)]...)
		}
		outStart := len(out)

		repOutLen := C.PCRE2_SIZE(len(repBuf))
		subRC := C.pcre2_substitute_8(
			h.code,
			subjPtr,
			C.PCRE2_SIZE(len(subject)),
			startOff,
			(curMatchOpts|goptions)|singleSubOpts|C.uint32_t(cOptSubstituteOverflowLength),
			md,
			nil,
			replPtr,
			C.PCRE2_SIZE(len(replacement)),
			(*C.PCRE2_UCHAR8)(unsafe.Pointer(&repBuf[0])),
			&repOutLen,
		)
		if subRC == C.PCRE2_ERROR_NOMEMORY && repOutLen > C.PCRE2_SIZE(len(repBuf)) {
			repBuf = make([]byte, int(repOutLen))
			subRC = C.pcre2_substitute_8(
				h.code,
				subjPtr,
				C.PCRE2_SIZE(len(subject)),
				startOff,
				(curMatchOpts|goptions)|singleSubOpts,
				md,
				nil,
				replPtr,
				C.PCRE2_SIZE(len(replacement)),
				(*C.PCRE2_UCHAR8)(unsafe.Pointer(&repBuf[0])),
				&repOutLen,
			)
		}
		if subRC < 0 {
			errOff := -1
			if repOutLen != C.PCRE2_UNSET {
				errOff = int(repOutLen)
			}
			return SubstituteResult{
				Count:       int(subRC),
				ErrorCode:   int(subRC),
				ErrorOffset: errOff,
				Callouts:    callouts,
			}
		}

		out = append(out, repBuf[:int(repOutLen)]...)

		stopGlobal := false
		if useSubCallout {
			if len(callouts) < C.PCRE2C_MAX_SUB_CALLOUTS {
				callouts = append(callouts, SubstituteCalloutRecord{
					SubsCount:   subs,
					MatchStart:  int(ov0),
					MatchEnd:    int(ov1),
					OutputStart: outStart,
					OutputEnd:   len(out),
				})
			}
			action := 0
			if cfg.SubstituteStop > 0 && subs == cfg.SubstituteStop {
				action = -1
			} else if cfg.SubstituteSkip > 0 && subs == cfg.SubstituteSkip {
				action = 1
			}
			if action != 0 {
				out = out[:outStart]
				if !replOnly && ov1 > ov0 {
					out = append(out, subject[int(ov0):int(ov1)]...)
				}
				if action < 0 {
					stopGlobal = true
				}
			}
		}

		if stopGlobal || C.pcre2_next_match_8(md, &startOff, &goptions) == 0 {
			startOff = ov1
			break
		}
	}

	if !replOnly && int(startOff) < len(subject) {
		out = append(out, subject[int(startOff):]...)
	}
	if out == nil {
		out = []byte{}
	}
	return SubstituteResult{
		Output:      out,
		Count:       subs,
		ErrorOffset: -1,
		Callouts:    callouts,
	}
}

func extractBaseMatchResult(rc int, md *C.pcre2_match_data_8) MatchResult {
	res := MatchResult{
		ErrorCode: rc,
		Count:     rc,
		StartChar: int(C.pcre2_get_startchar_8(md)),
		LeftChar:  int(md.leftchar),
		RightChar: int(md.rightchar),
	}
	if (md.flags & C.PCRE2_MD_COPIED_SUBJECT) != 0 {
		res.HasCopiedSubj = true
		if md.subject != nil && md.subject_length > 0 {
			res.CopiedSubject = C.GoBytes(unsafe.Pointer(md.subject), C.int(md.subject_length))
		} else {
			res.CopiedSubject = []byte{}
		}
	}
	return res
}

func extractMatchResult(rc int, md *C.pcre2_match_data_8) MatchResult {
	res := extractBaseMatchResult(rc, md)
	markPtr := C.pcre2_get_mark_8(md)
	if markPtr != nil {
		lengthPtr := (*C.PCRE2_UCHAR8)(unsafe.Add(unsafe.Pointer(markPtr), -1))
		markLen := int(*lengthPtr)
		res.Mark = C.GoBytes(unsafe.Pointer(markPtr), C.int(markLen))
		res.HasMark = true
	}
	if rc == C.PCRE2_ERROR_NOMATCH {
		return res
	}
	if rc == C.PCRE2_ERROR_PARTIAL {
		res.Partial = true
	} else if rc < 0 {
		return res
	} else {
		res.Matched = true
	}
	ovCount := int(C.pcre2_get_ovector_count_8(md))
	ovPtr := C.pcre2_get_ovector_pointer_8(md)
	ovSlice := unsafe.Slice(ovPtr, ovCount*2)
	res.Ovector = make([]Span, ovCount)
	for i := 0; i < ovCount; i++ {
		s := ovSlice[i*2]
		e := ovSlice[i*2+1]
		if s == C.PCRE2_UNSET {
			res.Ovector[i] = Span{Start: -1, End: -1, Set: false}
		} else {
			res.Ovector[i] = Span{Start: int(s), End: int(e), Set: true}
		}
	}
	return res
}

func extractDFAMatchResult(rc int, md *C.pcre2_match_data_8) MatchResult {
	res := extractBaseMatchResult(rc, md)
	if rc == C.PCRE2_ERROR_NOMATCH {
		return res
	}
	ovCount := int(C.pcre2_get_ovector_count_8(md))
	ovPtr := C.pcre2_get_ovector_pointer_8(md)
	ovSlice := unsafe.Slice(ovPtr, ovCount*2)
	if rc == C.PCRE2_ERROR_PARTIAL {
		res.Partial = true
		if ovCount > 0 {
			res.Ovector = []Span{{Start: int(ovSlice[0]), End: int(ovSlice[1]), Set: true}}
		}
		return res
	}
	if rc < 0 {
		return res
	}
	res.Matched = true
	spanCount := rc
	if rc == 0 {
		spanCount = ovCount
	}
	res.Ovector = make([]Span, spanCount)
	for i := 0; i < spanCount; i++ {
		res.Ovector[i] = Span{
			Start: int(ovSlice[i*2]),
			End:   int(ovSlice[i*2+1]),
			Set:   true,
		}
	}
	return res
}

func cJITSize(h *cPatternHandle) uint64 {
	if h == nil || h.code == nil {
		return 0
	}
	var sz C.size_t
	if C.pcre2_pattern_info_8(h.code, C.PCRE2_INFO_JITSIZE, unsafe.Pointer(&sz)) != 0 {
		return 0
	}
	return uint64(sz)
}

func cJITCompile(h *cPatternHandle) error {
	if h == nil || h.code == nil {
		return fmt.Errorf("pcre2_jit_compile_8 called on nil or closed Pattern")
	}
	rc := C.pcre2_jit_compile_8(h.code, C.PCRE2_JIT_COMPLETE)
	if rc != 0 {
		return fmt.Errorf("pcre2_jit_compile_8 error %d: %s", int(rc), cFormatError(int(rc)))
	}
	return nil
}

func cRunMatchRepeated(h *cPatternHandle, subject []byte, cfg MatchConfig, iterations int, useJIT bool) int {
	if h == nil || h.code == nil {
		return C.PCRE2_ERROR_NULL
	}
	mctx := createMatchContext(cfg)
	defer C.pcre2_match_context_free_8(mctx)

	md := C.pcre2_match_data_create_from_pattern_8(h.code, nil)
	if md == nil {
		panic("pcre2_match_data_create_from_pattern_8 returned NULL")
	}
	defer C.pcre2_match_data_free_8(md)

	subjPtr, subjAlloc := guardedBytesPtr(subject)
	if subjAlloc != nil {
		defer C.free(subjAlloc)
	}
	if useJIT {
		return int(C.pcre2c_jit_match_repeated(
			h.code,
			subjPtr,
			C.PCRE2_SIZE(len(subject)),
			C.PCRE2_SIZE(cfg.StartOffset),
			C.uint32_t(cfg.Options),
			md,
			mctx,
			C.int(iterations),
		))
	}
	return int(C.pcre2c_match_repeated(
		h.code,
		subjPtr,
		C.PCRE2_SIZE(len(subject)),
		C.PCRE2_SIZE(cfg.StartOffset),
		C.uint32_t(cfg.Options|C.PCRE2_NO_JIT),
		md,
		mctx,
		C.int(iterations),
	))
}

func cMatchRepeated(h *cPatternHandle, subject []byte, cfg MatchConfig, iterations int) int {
	return cRunMatchRepeated(h, subject, cfg, iterations, false)
}

func cMatchRepeatedJIT(h *cPatternHandle, subject []byte, cfg MatchConfig, iterations int) int {
	return cRunMatchRepeated(h, subject, cfg, iterations, true)
}

func cRunMatchBatchRepeated(h *cPatternHandle, batch BatchSubjects, cfg MatchConfig, iterations int, useJIT bool) int {
	if h == nil || h.code == nil {
		return C.PCRE2_ERROR_NULL
	}
	if len(batch.lengths) == 0 || iterations <= 0 {
		return 0
	}
	mctx := createMatchContext(cfg)
	defer C.pcre2_match_context_free_8(mctx)

	md := C.pcre2_match_data_create_from_pattern_8(h.code, nil)
	if md == nil {
		panic("pcre2_match_data_create_from_pattern_8 returned NULL")
	}
	defer C.pcre2_match_data_free_8(md)

	arenaPtr, arenaAlloc := guardedBytesPtr(batch.arena)
	if arenaAlloc != nil {
		defer C.free(arenaAlloc)
	}
	cOffsets := make([]C.PCRE2_SIZE, len(batch.offsets))
	cLengths := make([]C.PCRE2_SIZE, len(batch.lengths))
	for i := range batch.lengths {
		cOffsets[i] = C.PCRE2_SIZE(batch.offsets[i])
		cLengths[i] = C.PCRE2_SIZE(batch.lengths[i])
	}
	jitFlag := C.int(0)
	if useJIT {
		jitFlag = 1
	}
	return int(C.pcre2c_match_batch_repeated(
		h.code,
		arenaPtr,
		&cOffsets[0],
		&cLengths[0],
		C.int(len(batch.lengths)),
		C.PCRE2_SIZE(cfg.StartOffset),
		C.uint32_t(cfg.Options),
		md,
		mctx,
		C.int(iterations),
		jitFlag,
	))
}

func cMatchBatchRepeated(h *cPatternHandle, batch BatchSubjects, cfg MatchConfig, iterations int) int {
	return cRunMatchBatchRepeated(h, batch, cfg, iterations, false)
}

func cMatchBatchRepeatedJIT(h *cPatternHandle, batch BatchSubjects, cfg MatchConfig, iterations int) int {
	return cRunMatchBatchRepeated(h, batch, cfg, iterations, true)
}

func cRunMatchAllRepeated(h *cPatternHandle, subject []byte, cfg MatchConfig, iterations int, useJIT bool) int {
	if h == nil || h.code == nil {
		return C.PCRE2_ERROR_NULL
	}
	mctx := createMatchContext(cfg)
	defer C.pcre2_match_context_free_8(mctx)

	md := C.pcre2_match_data_create_from_pattern_8(h.code, nil)
	if md == nil {
		panic("pcre2_match_data_create_from_pattern_8 returned NULL")
	}
	defer C.pcre2_match_data_free_8(md)

	subjPtr, subjAlloc := guardedBytesPtr(subject)
	if subjAlloc != nil {
		defer C.free(subjAlloc)
	}
	jitFlag := C.int(0)
	if useJIT {
		jitFlag = 1
	}
	return int(C.pcre2c_match_all_repeated(
		h.code,
		subjPtr,
		C.PCRE2_SIZE(len(subject)),
		C.PCRE2_SIZE(cfg.StartOffset),
		C.uint32_t(cfg.Options),
		md,
		mctx,
		C.int(iterations),
		jitFlag,
	))
}

func cMatchAllRepeated(h *cPatternHandle, subject []byte, cfg MatchConfig, iterations int) int {
	return cRunMatchAllRepeated(h, subject, cfg, iterations, false)
}

func cMatchAllRepeatedJIT(h *cPatternHandle, subject []byte, cfg MatchConfig, iterations int) int {
	return cRunMatchAllRepeated(h, subject, cfg, iterations, true)
}

func cSubstituteRepeated(h *cPatternHandle, subject, replacement []byte, cfg SubstituteConfig, iterations int) int {
	if h == nil || h.code == nil {
		return C.PCRE2_ERROR_NULL
	}
	mctx := createMatchContext(cfg.MatchConfig)
	defer C.pcre2_match_context_free_8(mctx)

	md := C.pcre2_match_data_create_from_pattern_8(h.code, nil)
	if md == nil {
		panic("pcre2_match_data_create_from_pattern_8 returned NULL")
	}
	defer C.pcre2_match_data_free_8(md)

	subjPtr, subjAlloc := guardedBytesPtr(subject)
	if subjAlloc != nil {
		defer C.free(subjAlloc)
	}
	var replPtr *C.PCRE2_UCHAR8
	if len(replacement) > 0 {
		replPtr = (*C.PCRE2_UCHAR8)(unsafe.Pointer(&replacement[0]))
	}
	bufCap := len(subject)*2 + len(replacement) + 256
	if bufCap < 1024 {
		bufCap = 1024
	}
	buf := make([]byte, bufCap)
	rc := C.pcre2c_substitute_repeated(
		h.code,
		subjPtr,
		C.PCRE2_SIZE(len(subject)),
		C.PCRE2_SIZE(cfg.StartOffset),
		C.uint32_t(cfg.Options|C.PCRE2_NO_JIT),
		md,
		mctx,
		replPtr,
		C.PCRE2_SIZE(len(replacement)),
		(*C.PCRE2_UCHAR8)(unsafe.Pointer(&buf[0])),
		C.PCRE2_SIZE(len(buf)),
		C.int(iterations),
	)
	return int(rc)
}

func cDFAMatchRepeated(h *cPatternHandle, subject []byte, cfg MatchConfig, iterations int) int {
	if h == nil || h.code == nil {
		return C.PCRE2_ERROR_NULL
	}
	mctx := createMatchContext(cfg)
	defer C.pcre2_match_context_free_8(mctx)

	md := createDFAMatchData(h, cfg)
	defer C.pcre2_match_data_free_8(md)

	subjPtr, subjAlloc := guardedBytesPtr(subject)
	if subjAlloc != nil {
		defer C.free(subjAlloc)
	}
	ws := cfg.DFAWorkspace
	if len(ws) == 0 {
		ws = make([]int32, 1000)
		ws[0] = -1
	}
	wsPtr := (*C.int)(unsafe.Pointer(&ws[0]))
	rc := C.pcre2c_dfa_match_repeated(
		h.code,
		subjPtr,
		C.PCRE2_SIZE(len(subject)),
		C.PCRE2_SIZE(cfg.StartOffset),
		C.uint32_t(cfg.Options),
		md,
		mctx,
		wsPtr,
		C.PCRE2_SIZE(len(ws)),
		C.int(iterations),
	)
	return int(rc)
}
