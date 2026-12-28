// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#ifndef FAST_TASK_INTERNAL_CONTRACT
#define FAST_TASK_INTERNAL_CONTRACT

#include <cassert>
#include <cstdlib>

#define FT_HARDENING_NONE 0
#define FT_HARDENING_FAST 1
#define FT_HARDENING_EXTENSIVE 2
#define FT_HARDENING_DEBUG 3

#ifndef FT_HARDENING_LEVEL
    #define FT_HARDENING_LEVEL FT_HARDENING_FAST
#endif

#define FT_CONTRACT_CHECK(cond, msg) \
    do {                             \
        if (!(cond)) [[unlikely]] {  \
            assert(false && (msg));  \
            std::abort();            \
        }                            \
    } while (0)

#endif /* FAST_TASK_INTERNAL_CONTRACT */
