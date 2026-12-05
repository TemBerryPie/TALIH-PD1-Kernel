/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_TALIH_PASS2_DIAG_H
#define _LINUX_TALIH_PASS2_DIAG_H

#include <linux/types.h>

struct dm_ioctl;
struct file;
struct inode;
struct path;

#ifdef CONFIG_TALIH_PASS2_SECOND_STAGE_DIAG
void talih_pass2_note_policy_load(size_t size);
bool talih_pass2_apexd_scope(void);
bool talih_pass2_apexd_control(struct inode *inode);
bool talih_pass2_apexd_entropy(struct file *file);
bool talih_pass2_apexd_admin_check(void);
int talih_pass2_check_loop(unsigned int cmd, unsigned long index);
void talih_pass2_note_loop(unsigned long index, int result);
int talih_pass2_dm_capable(unsigned int command);
int talih_pass2_check_dm_create(const struct dm_ioctl *param);
void talih_pass2_note_dm_create(const struct dm_ioctl *param);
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

static inline bool talih_pass2_apexd_control(struct inode *inode)
{
	return false;
}

static inline bool talih_pass2_apexd_entropy(struct file *file)
{
	return false;
}

static inline bool talih_pass2_apexd_admin_check(void)
{
	return false;
}

static inline int talih_pass2_check_loop(unsigned int cmd, unsigned long index)
{
	return 0;
}

static inline void talih_pass2_note_loop(unsigned long index, int result)
{
}

static inline int talih_pass2_dm_capable(unsigned int command)
{
	return 0;
}

static inline int talih_pass2_check_dm_create(const struct dm_ioctl *param)
{
	return 0;
}

static inline void talih_pass2_note_dm_create(const struct dm_ioctl *param)
{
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
