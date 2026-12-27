/*
 * SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Almanack LLC
 *
 * Written here to replace contrib/gdtoa/gdtoa_fltrnds.h, whose license is
 * not stated (README.md, Vetoes). strtof.c includes it in the body of
 * strtof_l(), under Honor_FLT_ROUNDS, with its static FPI fpi0 in scope, and
 * passes fpi to strtodg_l(); it must declare fpi as an FPI pointer that
 * describes float conversion in the current rounding direction.
 *
 * The interface it relies on: gdtoa.h's FPI, whose member rounding takes
 * FPI_Round_zero (0), FPI_Round_near (1), FPI_Round_up (2) or
 * FPI_Round_down (3), the same numbers as C's FLT_ROUNDS; and gdtoaimp.h,
 * which on FreeBSD defines Honor_FLT_ROUNDS and Trust_FLT_ROUNDS, so that
 * Flt_Rounds is FLT_ROUNDS, the direction fegetround() sets. Only that case
 * is implemented.
 */
#ifndef Trust_FLT_ROUNDS
#error "this gdtoa_fltrnds.h assumes gdtoaimp.h defines Trust_FLT_ROUNDS"
#endif
	FPI fpi1, *fpi;
	int Rounding;

	Rounding = Flt_Rounds;
	fpi = &fpi0;
	if (Rounding != FPI_Round_near) {
		/* A copy of fpi0 rounding the current way. */
		fpi1 = fpi0;
		fpi1.rounding = Rounding;
		fpi = &fpi1;
	}
