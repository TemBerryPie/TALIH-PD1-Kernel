/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_TALIH_PASS2_DIAG_H
#define _LINUX_TALIH_PASS2_DIAG_H

#include <linux/types.h>

struct binder_transaction_data;
struct dentry;
struct dm_ioctl;
struct file;
struct iattr;
struct inode;
struct iovec;
struct kernfs_node;
struct loop_info64;
struct msghdr;
struct path;
struct sockaddr;
struct socket;
struct task_struct;
struct vfsmount;

enum talih_pass2_d0_role {
	TALIH_D0_NONE,
	TALIH_D0_CLIENT,
	TALIH_D0_MANAGER,
};

struct talih_pass2_d0_copy {
	u32 id;
	u32 cmd;
	s32 transport_status;
	bool status_unreadable;
};

#ifdef CONFIG_TALIH_PASS2_SECOND_STAGE_DIAG
bool talih_pass2_apex_ra_inode(const struct inode *inode);
bool talih_pass2_apex_ra_file(const struct file *file);
int talih_pass2_apex_ra_store(dev_t dev, bool ro, const char *buf, size_t count);
void talih_pass2_note_policy_load(size_t size);
void talih_pass2_note_sdcard_create(const struct path *parent, struct dentry *link,
				   const char *target);
bool talih_pass2_meta_window(const char *name);
int talih_pass2_check_meta_lookup(const char *name, struct path *path, int result, bool o_path);
int talih_pass2_guard_cmdline_attr(const struct vfsmount *mnt, struct dentry *dentry,
				  const struct iattr *attr, int result);
bool talih_pass2_usbotg_window(const char *name);
int talih_pass2_check_usbotg_create(const char *name, const struct path *parent,
				    const struct dentry *child, bool is_dir, int write_error);
int talih_pass2_begin_aee_open(const char *name, int flags);
int talih_pass2_check_aee_parent(const char *name, const struct path *parent);
int talih_pass2_guard_aee_file(const struct file *file, int result);
void talih_pass2_note_aee_open(const char *name, int result);
int talih_pass2_begin_absent_open(const char *name, int flags);
int talih_pass2_check_absent_parent(const char *name, const struct path *parent);
int talih_pass2_check_absent_leaf(const char *name, const struct path *parent,
				 struct dentry *leaf);
void talih_pass2_note_absent_no_create(const char *name);
void talih_pass2_note_absent_result(const char *name, int result);
int talih_pass2_guard_camera_limit_parent(const char *name, const struct path *parent);
int talih_pass2_guard_camera_limit_open(const struct file *file, int result);
int talih_pass2_begin_camera_oom_open(const char *name, int flags);
void talih_pass2_note_camera_oom_open(const char *name, int result);
int talih_pass2_begin_bootprof_open(const char *name, int flags);
int talih_pass2_check_bootprof_parent(const char *name, const struct path *parent);
int talih_pass2_check_bootprof_leaf(const char *name, const struct dentry *leaf);
int talih_pass2_note_bootprof_may_open(const char *name, const struct path *path, int result);
int talih_pass2_guard_bootprof_open(const struct file *file, int result);
void talih_pass2_note_bootprof_open(const char *name, int result);
int talih_pass2_begin_late_miui_mkdir(const struct path *parent, const struct dentry *child,
					umode_t mode);
void talih_pass2_note_late_miui_mkdir(int result);
void talih_pass2_note_late_miui_cgroup(const struct kernfs_node *parent,
					     struct kernfs_node *child);
int talih_pass2_guard_late_miui_attr(const struct vfsmount *mnt, struct dentry *dentry,
				    const struct iattr *attr, int result);
void talih_pass2_note_late_miui_attr(const struct vfsmount *mnt, struct dentry *dentry,
				     int result);
#define TALIH_PASS2_MIUI_CONTROLS 5
int talih_pass2_protect_late_miui_nodes(struct kernfs_node * const *nodes);
bool talih_pass2_late_miui_node_protected(const struct kernfs_node *kn);
int talih_pass2_check_camera_limit_file(const struct file *file);
void talih_pass2_note_camera_limit(int result, bool attempted);
struct cgroup_subsys_state;
struct kernfs_open_file;
struct cgroup_subsys_state *talih_pass2_lock_camera_limit(struct kernfs_open_file *of);
void talih_pass2_unlock_camera_limit(struct kernfs_open_file *of);
bool talih_pass2_apexd_scope(void);
bool talih_pass2_core_file_open(const struct file *file);
void talih_pass2_note_binder_open_stage(const struct path *path, const char *stage, int result);
void talih_pass2_note_getcon_open(const char *name, int flags, int result);
void talih_pass2_note_framework_lookup(const char *name, int result);
void talih_pass2_note_framework_stderr(const struct iovec __user *vec, unsigned long vlen,
				      ssize_t result);
void talih_pass2_note_getcon_read(const struct file *file, unsigned int fd,
				size_t count, ssize_t result);
void talih_pass2_note_getcon_vm(const char *name, unsigned long len,
			      unsigned long prot, unsigned long flags, long result);
bool talih_pass2_framework_ioctl(const struct file *file, unsigned int cmd);
bool talih_pass2_framework_looper(const struct file *file);
enum talih_pass2_d0_role talih_pass2_d0_binder_role(const struct task_struct *owner);
int talih_pass2_d0_route(const struct task_struct *from, const struct task_struct *to,
			const char *context, u32 id, u32 reply_to,
			const struct binder_transaction_data *tr);
void talih_pass2_d0_request_queued(u32 id);
void talih_pass2_d0_copyback(enum talih_pass2_d0_role role,
			     const struct talih_pass2_d0_copy *copy, int result);
void talih_pass2_note_framework_looper(const struct file *file, const char *name, int result);
void talih_pass2_note_framework_mmap(const struct file *file, int result);
void talih_pass2_note_framework_ioctl(const struct file *file, unsigned int cmd,
				      const char *name, int result);
bool talih_pass2_allow_framework_thread(unsigned long flags);
bool talih_pass2_framework_worker(void);
bool talih_pass2_framework_socket_create(int family, int type, int protocol, int kern);
void talih_pass2_note_framework_socket(const struct socket *sock, int family, int kern);
bool talih_pass2_framework_property_socket(const struct socket *sock);
bool talih_pass2_framework_socket_connect(const struct socket *sock,
					 const struct sockaddr *addr, int len);
bool talih_pass2_framework_socket_peer(const struct socket *sock, const struct path *peer);
bool talih_pass2_framework_socket_send(const struct socket *sock, const struct msghdr *msg);
bool talih_pass2_volatile_scope(void);
bool talih_pass2_volatile_dentry(const struct dentry *dentry);
bool talih_pass2_volatile_inode(const struct inode *inode);
bool talih_pass2_volatile_file(const struct file *file, bool write, bool open);
bool talih_pass2_linker_scope(void);
bool talih_pass2_linker_inode(const struct inode *inode);
bool talih_pass2_linker_file(const struct file *file);
bool talih_pass2_restorecon_allowed(const struct dentry *dentry);
bool talih_pass2_apexd_control(struct inode *inode);
bool talih_pass2_apexd_entropy(struct file *file);
bool talih_pass2_apexd_admin_check(void);
int talih_pass2_check_loop(unsigned int cmd, unsigned long index);
void talih_pass2_note_loop(unsigned long index, int result, dev_t dev);
int talih_pass2_apex_loop_get(int index, dev_t dev);
bool talih_pass2_apex_tmpfs(struct inode *inode);
bool talih_pass2_apex_ioctl(struct inode *inode, unsigned int cmd, unsigned long arg);
int talih_pass2_apex_loop_file(dev_t dev, struct file *file);
int talih_pass2_apex_loop_geometry(dev_t dev, struct file *file,
				  const struct loop_info64 *info);
void talih_pass2_note_apex_ioctl(dev_t dev, unsigned int cmd, int result, bool ro);
int talih_pass2_apex_block_capable(dev_t dev, unsigned int cmd, unsigned long arg, bool ro);
int talih_pass2_apex_xml_create(const struct dentry *dentry);
bool talih_pass2_apex_xml_file(const struct file *file);
void talih_pass2_note_apex_reap(struct task_struct *task, int status);
int talih_pass2_apex_make_private(const struct path *path);
void talih_pass2_apex_mount_report(const char *stage, long result);
int talih_pass2_apex_alias_target(const struct path *source, const struct path *target,
				 bool has_receivers, bool recurse);
bool talih_pass2_apex_mount_begin(const struct path *path);
int talih_pass2_apex_mount_target(const struct path *path, bool has_receivers);
void talih_pass2_apex_mount_end(long result);
int talih_pass2_apex_mount_bdev(dev_t dev, bool ro, bool whole, int flags);
int talih_pass2_dm_capable(unsigned int command);
int talih_pass2_check_dm_create(const struct dm_ioctl *param);
void talih_pass2_note_dm_create(const struct dm_ioctl *param);
int talih_pass2_check_mount(const char *dev_name, const struct path *path,
			   const char *type, unsigned long flags, const void *data);
#else
static inline int talih_pass2_apex_xml_create(const struct dentry *dentry)
{
	return 0;
}

static inline bool talih_pass2_apex_xml_file(const struct file *file)
{
	return false;
}

static inline void talih_pass2_note_apex_reap(struct task_struct *task, int status)
{
}

static inline bool talih_pass2_apex_ra_inode(const struct inode *inode)
{
	return false;
}

static inline bool talih_pass2_apex_ra_file(const struct file *file)
{
	return false;
}

static inline int talih_pass2_apex_ra_store(dev_t dev, bool ro,
					   const char *buf, size_t count)
{
	return 0;
}

static inline void talih_pass2_note_policy_load(size_t size)
{
}

static inline void talih_pass2_note_sdcard_create(const struct path *parent,
						 struct dentry *link, const char *target)
{
}

static inline bool talih_pass2_meta_window(const char *name)
{
	return false;
}

static inline int talih_pass2_check_meta_lookup(const char *name, struct path *path,
					      int result, bool o_path)
{
	return result;
}

static inline int talih_pass2_guard_cmdline_attr(const struct vfsmount *mnt,
					       struct dentry *dentry,
					       const struct iattr *attr, int result)
{
	return result;
}

static inline bool talih_pass2_usbotg_window(const char *name)
{
	return false;
}

static inline int talih_pass2_check_usbotg_create(const char *name, const struct path *parent,
						  const struct dentry *child, bool is_dir,
						  int write_error)
{
	return 0;
}

static inline int talih_pass2_begin_aee_open(const char *name, int flags)
{
	return 0;
}

static inline int talih_pass2_check_aee_parent(const char *name, const struct path *parent)
{
	return 0;
}

static inline int talih_pass2_guard_aee_file(const struct file *file, int result)
{
	return result;
}

static inline void talih_pass2_note_aee_open(const char *name, int result)
{
}

static inline void talih_pass2_note_getcon_open(const char *name, int flags, int result)
{
}

static inline void talih_pass2_note_framework_lookup(const char *name, int result)
{
}

static inline void talih_pass2_note_framework_stderr(const struct iovec __user *vec,
						     unsigned long vlen, ssize_t result)
{
}

static inline void talih_pass2_note_getcon_read(const struct file *file, unsigned int fd,
					       size_t count, ssize_t result)
{
}

static inline void talih_pass2_note_getcon_vm(const char *name, unsigned long len,
					      unsigned long prot, unsigned long flags, long result)
{
}

static inline void talih_pass2_note_binder_open_stage(const struct path *path,
						      const char *stage, int result)
{
}

static inline bool talih_pass2_core_file_open(const struct file *file)
{
	return true;
}

static inline bool talih_pass2_framework_ioctl(const struct file *file, unsigned int cmd)
{
	return false;
}

static inline bool talih_pass2_framework_looper(const struct file *file)
{
	return false;
}

static inline enum talih_pass2_d0_role
talih_pass2_d0_binder_role(const struct task_struct *owner)
{
	return TALIH_D0_NONE;
}

static inline int talih_pass2_d0_route(const struct task_struct *from,
				      const struct task_struct *to,
				      const char *context, u32 id, u32 reply_to,
				      const struct binder_transaction_data *tr)
{
	return 0;
}

static inline void talih_pass2_d0_request_queued(u32 id)
{
}

static inline void talih_pass2_d0_copyback(enum talih_pass2_d0_role role,
					   const struct talih_pass2_d0_copy *copy,
					   int result)
{
}

static inline void talih_pass2_note_framework_looper(const struct file *file,
						     const char *name, int result)
{
}

static inline void talih_pass2_note_framework_mmap(const struct file *file, int result)
{
}

static inline void talih_pass2_note_framework_ioctl(const struct file *file, unsigned int cmd,
						    const char *name, int result)
{
}

static inline bool talih_pass2_allow_framework_thread(unsigned long flags)
{
	return false;
}

static inline bool talih_pass2_framework_worker(void)
{
	return false;
}

static inline bool talih_pass2_framework_socket_create(int family, int type, int protocol, int kern)
{
	return false;
}

static inline void talih_pass2_note_framework_socket(const struct socket *sock,
						     int family, int kern)
{
}

static inline bool talih_pass2_framework_property_socket(const struct socket *sock)
{
	return false;
}

static inline bool talih_pass2_framework_socket_connect(const struct socket *sock,
					       const struct sockaddr *addr, int len)
{
	return false;
}

static inline bool talih_pass2_framework_socket_peer(const struct socket *sock,
					    const struct path *peer)
{
	return false;
}

static inline bool talih_pass2_framework_socket_send(const struct socket *sock,
					    const struct msghdr *msg)
{
	return true;
}

static inline bool talih_pass2_volatile_scope(void)
{
	return false;
}

static inline bool talih_pass2_volatile_dentry(const struct dentry *dentry)
{
	return false;
}

static inline bool talih_pass2_volatile_inode(const struct inode *inode)
{
	return false;
}

static inline bool talih_pass2_volatile_file(const struct file *file, bool write, bool open)
{
	return true;
}

static inline bool talih_pass2_linker_scope(void)
{
	return false;
}

static inline bool talih_pass2_linker_inode(const struct inode *inode)
{
	return false;
}

static inline bool talih_pass2_linker_file(const struct file *file)
{
	return false;
}

static inline bool talih_pass2_restorecon_allowed(const struct dentry *dentry)
{
	return true;
}

static inline int talih_pass2_begin_absent_open(const char *name, int flags)
{
	return 0;
}

static inline int talih_pass2_check_absent_parent(const char *name,
						 const struct path *parent)
{
	return 0;
}

static inline int talih_pass2_check_absent_leaf(const char *name, const struct path *parent,
					       struct dentry *leaf)
{
	return 0;
}

static inline void talih_pass2_note_absent_no_create(const char *name)
{
}

static inline void talih_pass2_note_absent_result(const char *name, int result)
{
}

static inline int talih_pass2_guard_camera_limit_parent(const char *name,
						       const struct path *parent)
{
	return 0;
}

static inline int talih_pass2_guard_camera_limit_open(const struct file *file, int result)
{
	return result;
}

static inline int talih_pass2_begin_camera_oom_open(const char *name, int flags)
{
	return 0;
}

static inline void talih_pass2_note_camera_oom_open(const char *name, int result)
{
}

static inline int talih_pass2_begin_bootprof_open(const char *name, int flags)
{
	return 0;
}

static inline int talih_pass2_check_bootprof_parent(const char *name, const struct path *parent)
{
	return 0;
}

static inline int talih_pass2_check_bootprof_leaf(const char *name, const struct dentry *leaf)
{
	return 0;
}

static inline int talih_pass2_note_bootprof_may_open(const char *name,
						      const struct path *path, int result)
{
	return result;
}

static inline int talih_pass2_guard_bootprof_open(const struct file *file, int result)
{
	return result;
}

static inline void talih_pass2_note_bootprof_open(const char *name, int result)
{
}

static inline void talih_pass2_note_camera_limit(int result, bool attempted)
{
}

static inline int talih_pass2_begin_late_miui_mkdir(const struct path *parent,
						 const struct dentry *child, umode_t mode)
{
	return 0;
}

static inline void talih_pass2_note_late_miui_mkdir(int result)
{
}

static inline void talih_pass2_note_late_miui_cgroup(const struct kernfs_node *parent,
						   struct kernfs_node *child)
{
}

static inline int talih_pass2_guard_late_miui_attr(const struct vfsmount *mnt,
						  struct dentry *dentry,
						  const struct iattr *attr, int result)
{
	return result;
}

static inline void talih_pass2_note_late_miui_attr(const struct vfsmount *mnt,
						   struct dentry *dentry, int result)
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

static inline void talih_pass2_note_loop(unsigned long index, int result, dev_t dev)
{
}

static inline int talih_pass2_apex_loop_get(int index, dev_t dev)
{
	return index;
}

static inline bool talih_pass2_apex_tmpfs(struct inode *inode)
{
	return false;
}

static inline bool talih_pass2_apex_ioctl(struct inode *inode, unsigned int cmd,
					 unsigned long arg)
{
	return false;
}

static inline int talih_pass2_apex_loop_file(dev_t dev, struct file *file)
{
	return 0;
}

static inline int talih_pass2_apex_loop_geometry(dev_t dev, struct file *file,
						 const struct loop_info64 *info)
{
	return 0;
}

static inline void talih_pass2_note_apex_ioctl(dev_t dev, unsigned int cmd, int result, bool ro)
{
}

static inline int talih_pass2_apex_block_capable(dev_t dev, unsigned int cmd,
						 unsigned long arg, bool ro)
{
	return 0;
}

static inline void talih_pass2_apex_mount_report(const char *stage, long result)
{
}

static inline int talih_pass2_apex_alias_target(const struct path *source,
					       const struct path *target,
					       bool has_receivers, bool recurse)
{
	return 0;
}

static inline bool talih_pass2_apex_mount_begin(const struct path *path)
{
	return false;
}

static inline int talih_pass2_apex_mount_target(const struct path *path, bool has_receivers)
{
	return 0;
}

static inline void talih_pass2_apex_mount_end(long result)
{
}

static inline int talih_pass2_apex_mount_bdev(dev_t dev, bool ro, bool whole, int flags)
{
	return 0;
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
