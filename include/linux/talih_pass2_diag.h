/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_TALIH_PASS2_DIAG_H
#define _LINUX_TALIH_PASS2_DIAG_H

#include <linux/types.h>

struct path;

#ifdef CONFIG_TALIH_PASS2_SECOND_STAGE_DIAG
void talih_pass2_note_policy_load(size_t size);
bool talih_pass2_apexd_scope(void);
int talih_pass2_check_mount(const char *dev_name, const struct path *path,
			   const char *type, unsigned long flags, const void *data);
#else
static inline void talih_pass2_note_policy_load(size_t size)
{
}

static inline bool talih_pass2_apexd_scope(void)
{
	return false;
}

static inline int talih_pass2_check_mount(const char *dev_name,
					  const struct path *path,
					  const char *type, unsigned long flags,
					  const void *data)
{
	return 0;
}
#endif

#endif
