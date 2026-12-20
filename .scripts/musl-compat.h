/* SPDX-FileCopyrightText: 2026 Damián Búho <damian.buho@proton.me>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

/* glibc headers over a musl libc: drop the C23 redirects and fortify wrappers. */
#ifndef SYSTEMLINT_MUSL_COMPAT_H
#define SYSTEMLINT_MUSL_COMPAT_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#undef _FORTIFY_SOURCE
#define _FORTIFY_SOURCE 0

#include <features.h>

#undef __GLIBC_USE_ISOC23
#define __GLIBC_USE_ISOC23 0
#undef __GLIBC_USE_C23_STRTOL
#define __GLIBC_USE_C23_STRTOL 0

#endif
