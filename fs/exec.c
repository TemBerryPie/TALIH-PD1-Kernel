/*
 *  linux/fs/exec.c
 *
 *  Copyright (C) 1991, 1992  Linus Torvalds
 */

/*
 * #!-checking implemented by tytso.
 */
/*
 * Demand-loading implemented 01.12.91 - no need to read anything but
 * the header into memory. The inode of the executable is put into
 * "current->executable", and page faults do the actual loading. Clean.
 *
 * Once more I can proudly say that linux stood up to being changed: it
 * was less than 2 hours work to get demand-loading completely implemented.
 *
 * Demand loading changed July 1993 by Eric Youngdale.   Use mmap instead,
 * current->executable is only used by the procfs.  This allows a dispatch
 * table to check for several different types  of binary formats.  We keep
 * trying until we recognize the file or we run out of supported binary
 * formats.
 */

#include <linux/slab.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/mm.h>
#include <linux/vmacache.h>
#include <linux/stat.h>
#include <linux/fcntl.h>
#include <linux/swap.h>
#include <linux/string.h>
#include <linux/init.h>
#include <linux/sched/mm.h>
#include <linux/sched/coredump.h>
#include <linux/sched/signal.h>
#include <linux/sched/numa_balancing.h>
#include <linux/sched/task.h>
#include <linux/pagemap.h>
#include <linux/perf_event.h>
#include <linux/highmem.h>
#include <linux/spinlock.h>
#include <linux/key.h>
#include <linux/personality.h>
#include <linux/binfmts.h>
#include <linux/utsname.h>
#include <linux/pid_namespace.h>
#include <linux/module.h>
#include <linux/namei.h>
#include <linux/mount.h>
#include <linux/security.h>
#include <linux/syscalls.h>
#include <linux/tsacct_kern.h>
#include <linux/cn_proc.h>
#include <linux/audit.h>
#include <linux/tracehook.h>
#include <linux/kmod.h>
#include <linux/fsnotify.h>
#include <linux/fs_struct.h>
#include <linux/pipe_fs_i.h>
#include <linux/oom.h>
#include <linux/compat.h>
#include <linux/vmalloc.h>
#ifdef CONFIG_TALIH_PASS2_BOOT_DIAG
#include <linux/crc32.h>
#include <linux/reboot.h>
#include <linux/sizes.h>
#endif
#ifdef CONFIG_TALIH_PASS2_SECOND_STAGE_DIAG
#include <linux/android/binder.h>
#include <linux/cgroup.h>
#include <linux/completion.h>
#include <linux/dm-ioctl.h>
#include <linux/kernfs.h>
#include <linux/loop.h>
#include <linux/magic.h>
#include <linux/major.h>
#include <linux/miscdevice.h>
#include <linux/net.h>
#include <linux/sched/task_stack.h>
#include <linux/talih_pass2_diag.h>
#include <linux/task_work.h>
#include <linux/uio.h>
#include <linux/un.h>
#include <linux/uprobes.h>
#include <linux/workqueue.h>
#include <asm/ptrace.h>
#include <asm/sysreg.h>
#include <trace/events/syscalls.h>
#endif

#include <linux/uaccess.h>
#ifdef CONFIG_KSU_SUSFS
#include <linux/susfs_def.h>
#endif
#include <asm/mmu_context.h>
#include <asm/tlb.h>

#include <trace/events/task.h>
#include "internal.h"

#include <trace/events/sched.h>

#include <mt-plat/mtk_pidmap.h>
#ifdef CONFIG_TALIH_PASS2_SELINUX_DIAG
#include <mt-plat/mtk_boot_common.h>
#endif
#ifdef CONFIG_KSU_MANUAL_HOOK
__attribute__((hot))
extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr,
				void *argv, void *envp, int *flags);
#endif

int suid_dumpable = 0;

static LIST_HEAD(formats);
static DEFINE_RWLOCK(binfmt_lock);

void __register_binfmt(struct linux_binfmt * fmt, int insert)
{
	BUG_ON(!fmt);
	if (WARN_ON(!fmt->load_binary))
		return;
	write_lock(&binfmt_lock);
	insert ? list_add(&fmt->lh, &formats) :
		 list_add_tail(&fmt->lh, &formats);
	write_unlock(&binfmt_lock);
}

EXPORT_SYMBOL(__register_binfmt);

void unregister_binfmt(struct linux_binfmt * fmt)
{
	write_lock(&binfmt_lock);
	list_del(&fmt->lh);
	write_unlock(&binfmt_lock);
}

EXPORT_SYMBOL(unregister_binfmt);

static inline void put_binfmt(struct linux_binfmt * fmt)
{
	module_put(fmt->module);
}

bool path_noexec(const struct path *path)
{
	return (path->mnt->mnt_flags & MNT_NOEXEC) ||
	       (path->mnt->mnt_sb->s_iflags & SB_I_NOEXEC);
}

#ifdef CONFIG_USELIB
/*
 * Note that a shared library must be both readable and executable due to
 * security reasons.
 *
 * Also note that we take the address to load from from the file itself.
 */
SYSCALL_DEFINE1(uselib, const char __user *, library)
{
	struct linux_binfmt *fmt;
	struct file *file;
	struct filename *tmp = getname(library);
	int error = PTR_ERR(tmp);
	static const struct open_flags uselib_flags = {
		.open_flag = O_LARGEFILE | O_RDONLY | __FMODE_EXEC,
		.acc_mode = MAY_READ | MAY_EXEC,
		.intent = LOOKUP_OPEN,
		.lookup_flags = LOOKUP_FOLLOW,
	};

	if (IS_ERR(tmp))
		goto out;

	file = do_filp_open(AT_FDCWD, tmp, &uselib_flags);
	putname(tmp);
	error = PTR_ERR(file);
	if (IS_ERR(file))
		goto out;

	error = -EINVAL;
	if (!S_ISREG(file_inode(file)->i_mode))
		goto exit;

	error = -EACCES;
	if (path_noexec(&file->f_path))
		goto exit;

	fsnotify_open(file);

	error = -ENOEXEC;

	read_lock(&binfmt_lock);
	list_for_each_entry(fmt, &formats, lh) {
		if (!fmt->load_shlib)
			continue;
		if (!try_module_get(fmt->module))
			continue;
		read_unlock(&binfmt_lock);
		error = fmt->load_shlib(file);
		read_lock(&binfmt_lock);
		put_binfmt(fmt);
		if (error != -ENOEXEC)
			break;
	}
	read_unlock(&binfmt_lock);
exit:
	fput(file);
out:
  	return error;
}
#endif /* #ifdef CONFIG_USELIB */

#ifdef CONFIG_MMU
/*
 * The nascent bprm->mm is not visible until exec_mmap() but it can
 * use a lot of memory, account these pages in current->mm temporary
 * for oom_badness()->get_mm_rss(). Once exec succeeds or fails, we
 * change the counter back via acct_arg_size(0).
 */
static void acct_arg_size(struct linux_binprm *bprm, unsigned long pages)
{
	struct mm_struct *mm = current->mm;
	long diff = (long)(pages - bprm->vma_pages);

	if (!mm || !diff)
		return;

	bprm->vma_pages = pages;
	add_mm_counter(mm, MM_ANONPAGES, diff);
}

static struct page *get_arg_page(struct linux_binprm *bprm, unsigned long pos,
		int write)
{
	struct page *page;
	int ret;
	unsigned int gup_flags = FOLL_FORCE;

#ifdef CONFIG_STACK_GROWSUP
	if (write) {
		ret = expand_downwards(bprm->vma, pos);
		if (ret < 0)
			return NULL;
	}
#endif

	if (write)
		gup_flags |= FOLL_WRITE;

	/*
	 * We are doing an exec().  'current' is the process
	 * doing the exec and bprm->mm is the new process's mm.
	 */
	ret = get_user_pages_remote(current, bprm->mm, pos, 1, gup_flags,
			&page, NULL, NULL);
	if (ret <= 0)
		return NULL;

	if (write) {
		unsigned long size = bprm->vma->vm_end - bprm->vma->vm_start;
		unsigned long ptr_size, limit;

		/*
		 * Since the stack will hold pointers to the strings, we
		 * must account for them as well.
		 *
		 * The size calculation is the entire vma while each arg page is
		 * built, so each time we get here it's calculating how far it
		 * is currently (rather than each call being just the newly
		 * added size from the arg page).  As a result, we need to
		 * always add the entire size of the pointers, so that on the
		 * last call to get_arg_page() we'll actually have the entire
		 * correct size.
		 */
		ptr_size = (bprm->argc + bprm->envc) * sizeof(void *);
		if (ptr_size > ULONG_MAX - size)
			goto fail;
		size += ptr_size;

		acct_arg_size(bprm, size / PAGE_SIZE);

		/*
		 * We've historically supported up to 32 pages (ARG_MAX)
		 * of argument strings even with small stacks
		 */
		if (size <= ARG_MAX)
			return page;

		/*
		 * Limit to 1/4 of the max stack size or 3/4 of _STK_LIM
		 * (whichever is smaller) for the argv+env strings.
		 * This ensures that:
		 *  - the remaining binfmt code will not run out of stack space,
		 *  - the program will have a reasonable amount of stack left
		 *    to work from.
		 */
		limit = _STK_LIM / 4 * 3;
		limit = min(limit, rlimit(RLIMIT_STACK) / 4);
		if (size > limit)
			goto fail;
	}

	return page;

fail:
	put_page(page);
	return NULL;
}

static void put_arg_page(struct page *page)
{
	put_page(page);
}

static void free_arg_pages(struct linux_binprm *bprm)
{
}

static void flush_arg_page(struct linux_binprm *bprm, unsigned long pos,
		struct page *page)
{
	flush_cache_page(bprm->vma, pos, page_to_pfn(page));
}

static int __bprm_mm_init(struct linux_binprm *bprm)
{
	int err;
	struct vm_area_struct *vma = NULL;
	struct mm_struct *mm = bprm->mm;

	bprm->vma = vma = kmem_cache_zalloc(vm_area_cachep, GFP_KERNEL);
	if (!vma)
		return -ENOMEM;

	if (down_write_killable(&mm->mmap_sem)) {
		err = -EINTR;
		goto err_free;
	}
	vma->vm_mm = mm;

	/*
	 * Place the stack at the largest stack address the architecture
	 * supports. Later, we'll move this to an appropriate place. We don't
	 * use STACK_TOP because that can depend on attributes which aren't
	 * configured yet.
	 */
	BUILD_BUG_ON(VM_STACK_FLAGS & VM_STACK_INCOMPLETE_SETUP);
	vma->vm_end = STACK_TOP_MAX;
	vma->vm_start = vma->vm_end - PAGE_SIZE;
	vma->vm_flags = VM_SOFTDIRTY | VM_STACK_FLAGS | VM_STACK_INCOMPLETE_SETUP;
	vma->vm_page_prot = vm_get_page_prot(vma->vm_flags);
	INIT_VMA(vma);

	err = insert_vm_struct(mm, vma);
	if (err)
		goto err;

	mm->stack_vm = mm->total_vm = 1;
	arch_bprm_mm_init(mm, vma);
	up_write(&mm->mmap_sem);
	bprm->p = vma->vm_end - sizeof(void *);
	return 0;
err:
	up_write(&mm->mmap_sem);
err_free:
	bprm->vma = NULL;
	kmem_cache_free(vm_area_cachep, vma);
	return err;
}

static bool valid_arg_len(struct linux_binprm *bprm, long len)
{
	return len <= MAX_ARG_STRLEN;
}

#else

static inline void acct_arg_size(struct linux_binprm *bprm, unsigned long pages)
{
}

static struct page *get_arg_page(struct linux_binprm *bprm, unsigned long pos,
		int write)
{
	struct page *page;

	page = bprm->page[pos / PAGE_SIZE];
	if (!page && write) {
		page = alloc_page(GFP_HIGHUSER|__GFP_ZERO);
		if (!page)
			return NULL;
		bprm->page[pos / PAGE_SIZE] = page;
	}

	return page;
}

static void put_arg_page(struct page *page)
{
}

static void free_arg_page(struct linux_binprm *bprm, int i)
{
	if (bprm->page[i]) {
		__free_page(bprm->page[i]);
		bprm->page[i] = NULL;
	}
}

static void free_arg_pages(struct linux_binprm *bprm)
{
	int i;

	for (i = 0; i < MAX_ARG_PAGES; i++)
		free_arg_page(bprm, i);
}

static void flush_arg_page(struct linux_binprm *bprm, unsigned long pos,
		struct page *page)
{
}

static int __bprm_mm_init(struct linux_binprm *bprm)
{
	bprm->p = PAGE_SIZE * MAX_ARG_PAGES - sizeof(void *);
	return 0;
}

static bool valid_arg_len(struct linux_binprm *bprm, long len)
{
	return len <= bprm->p;
}

#endif /* CONFIG_MMU */

/*
 * Create a new mm_struct and populate it with a temporary stack
 * vm_area_struct.  We don't have enough context at this point to set the stack
 * flags, permissions, and offset, so we use temporary values.  We'll update
 * them later in setup_arg_pages().
 */
static int bprm_mm_init(struct linux_binprm *bprm)
{
	int err;
	struct mm_struct *mm = NULL;

	bprm->mm = mm = mm_alloc();
	err = -ENOMEM;
	if (!mm)
		goto err;

	err = __bprm_mm_init(bprm);
	if (err)
		goto err;

	return 0;

err:
	if (mm) {
		bprm->mm = NULL;
		mmdrop(mm);
	}

	return err;
}

struct user_arg_ptr {
#ifdef CONFIG_COMPAT
	bool is_compat;
#endif
	union {
		const char __user *const __user *native;
#ifdef CONFIG_COMPAT
		const compat_uptr_t __user *compat;
#endif
	} ptr;
};

static const char __user *get_user_arg_ptr(struct user_arg_ptr argv, int nr)
{
	const char __user *native;

#ifdef CONFIG_COMPAT
	if (unlikely(argv.is_compat)) {
		compat_uptr_t compat;

		if (get_user(compat, argv.ptr.compat + nr))
			return ERR_PTR(-EFAULT);

		return compat_ptr(compat);
	}
#endif

	if (get_user(native, argv.ptr.native + nr))
		return ERR_PTR(-EFAULT);

	return native;
}

/*
 * count() counts the number of strings in array ARGV.
 */
static int count(struct user_arg_ptr argv, int max)
{
	int i = 0;

	if (argv.ptr.native != NULL) {
		for (;;) {
			const char __user *p = get_user_arg_ptr(argv, i);

			if (!p)
				break;

			if (IS_ERR(p))
				return -EFAULT;

			if (i >= max)
				return -E2BIG;
			++i;

			if (fatal_signal_pending(current))
				return -ERESTARTNOHAND;
			cond_resched();
		}
	}
	return i;
}

/*
 * 'copy_strings()' copies argument/environment strings from the old
 * processes's memory to the new process's stack.  The call to get_user_pages()
 * ensures the destination page is created and not swapped out.
 */
static int copy_strings(int argc, struct user_arg_ptr argv,
			struct linux_binprm *bprm)
{
	struct page *kmapped_page = NULL;
	char *kaddr = NULL;
	unsigned long kpos = 0;
	int ret;

	while (argc-- > 0) {
		const char __user *str;
		int len;
		unsigned long pos;

		ret = -EFAULT;
		str = get_user_arg_ptr(argv, argc);
		if (IS_ERR(str))
			goto out;

		len = strnlen_user(str, MAX_ARG_STRLEN);
		if (!len)
			goto out;

		ret = -E2BIG;
		if (!valid_arg_len(bprm, len))
			goto out;

		/* We're going to work our way backwords. */
		pos = bprm->p;
		str += len;
		bprm->p -= len;

		while (len > 0) {
			int offset, bytes_to_copy;

			if (fatal_signal_pending(current)) {
				ret = -ERESTARTNOHAND;
				goto out;
			}
			cond_resched();

			offset = pos % PAGE_SIZE;
			if (offset == 0)
				offset = PAGE_SIZE;

			bytes_to_copy = offset;
			if (bytes_to_copy > len)
				bytes_to_copy = len;

			offset -= bytes_to_copy;
			pos -= bytes_to_copy;
			str -= bytes_to_copy;
			len -= bytes_to_copy;

			if (!kmapped_page || kpos != (pos & PAGE_MASK)) {
				struct page *page;

				page = get_arg_page(bprm, pos, 1);
				if (!page) {
					ret = -E2BIG;
					goto out;
				}

				if (kmapped_page) {
					flush_kernel_dcache_page(kmapped_page);
					kunmap(kmapped_page);
					put_arg_page(kmapped_page);
				}
				kmapped_page = page;
				kaddr = kmap(kmapped_page);
				kpos = pos & PAGE_MASK;
				flush_arg_page(bprm, kpos, kmapped_page);
			}
			if (copy_from_user(kaddr+offset, str, bytes_to_copy)) {
				ret = -EFAULT;
				goto out;
			}
		}
	}
	ret = 0;
out:
	if (kmapped_page) {
		flush_kernel_dcache_page(kmapped_page);
		kunmap(kmapped_page);
		put_arg_page(kmapped_page);
	}
	return ret;
}

/*
 * Like copy_strings, but get argv and its values from kernel memory.
 */
int copy_strings_kernel(int argc, const char *const *__argv,
			struct linux_binprm *bprm)
{
	int r;
	mm_segment_t oldfs = get_fs();
	struct user_arg_ptr argv = {
		.ptr.native = (const char __user *const  __user *)__argv,
	};

	set_fs(KERNEL_DS);
	r = copy_strings(argc, argv, bprm);
	set_fs(oldfs);

	return r;
}
EXPORT_SYMBOL(copy_strings_kernel);

#ifdef CONFIG_MMU

/*
 * During bprm_mm_init(), we create a temporary stack at STACK_TOP_MAX.  Once
 * the binfmt code determines where the new stack should reside, we shift it to
 * its final location.  The process proceeds as follows:
 *
 * 1) Use shift to calculate the new vma endpoints.
 * 2) Extend vma to cover both the old and new ranges.  This ensures the
 *    arguments passed to subsequent functions are consistent.
 * 3) Move vma's page tables to the new range.
 * 4) Free up any cleared pgd range.
 * 5) Shrink the vma to cover only the new range.
 */
static int shift_arg_pages(struct vm_area_struct *vma, unsigned long shift)
{
	struct mm_struct *mm = vma->vm_mm;
	unsigned long old_start = vma->vm_start;
	unsigned long old_end = vma->vm_end;
	unsigned long length = old_end - old_start;
	unsigned long new_start = old_start - shift;
	unsigned long new_end = old_end - shift;
	struct mmu_gather tlb;

	BUG_ON(new_start > new_end);

	/*
	 * ensure there are no vmas between where we want to go
	 * and where we are
	 */
	if (vma != find_vma(mm, new_start))
		return -EFAULT;

	/*
	 * cover the whole range: [new_start, old_end)
	 */
	if (vma_adjust(vma, new_start, old_end, vma->vm_pgoff, NULL))
		return -ENOMEM;

	/*
	 * move the page tables downwards, on failure we rely on
	 * process cleanup to remove whatever mess we made.
	 */
	if (length != move_page_tables(vma, old_start,
				       vma, new_start, length, false))
		return -ENOMEM;

	lru_add_drain();
	tlb_gather_mmu(&tlb, mm, old_start, old_end);
	if (new_end > old_start) {
		/*
		 * when the old and new regions overlap clear from new_end.
		 */
		free_pgd_range(&tlb, new_end, old_end, new_end,
			vma->vm_next ? vma->vm_next->vm_start : USER_PGTABLES_CEILING);
	} else {
		/*
		 * otherwise, clean from old_start; this is done to not touch
		 * the address space in [new_end, old_start) some architectures
		 * have constraints on va-space that make this illegal (IA64) -
		 * for the others its just a little faster.
		 */
		free_pgd_range(&tlb, old_start, old_end, new_end,
			vma->vm_next ? vma->vm_next->vm_start : USER_PGTABLES_CEILING);
	}
	tlb_finish_mmu(&tlb, old_start, old_end);

	/*
	 * Shrink the vma to just the new range.  Always succeeds.
	 */
	vma_adjust(vma, new_start, new_end, vma->vm_pgoff, NULL);

	return 0;
}

/*
 * Finalizes the stack vm_area_struct. The flags and permissions are updated,
 * the stack is optionally relocated, and some extra space is added.
 */
int setup_arg_pages(struct linux_binprm *bprm,
		    unsigned long stack_top,
		    int executable_stack)
{
	unsigned long ret;
	unsigned long stack_shift;
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma = bprm->vma;
	struct vm_area_struct *prev = NULL;
	unsigned long vm_flags;
	unsigned long stack_base;
	unsigned long stack_size;
	unsigned long stack_expand;
	unsigned long rlim_stack;

#ifdef CONFIG_STACK_GROWSUP
	/* Limit stack size */
	stack_base = rlimit_max(RLIMIT_STACK);
	if (stack_base > STACK_SIZE_MAX)
		stack_base = STACK_SIZE_MAX;

	/* Add space for stack randomization. */
	stack_base += (STACK_RND_MASK << PAGE_SHIFT);

	/* Make sure we didn't let the argument array grow too large. */
	if (vma->vm_end - vma->vm_start > stack_base)
		return -ENOMEM;

	stack_base = PAGE_ALIGN(stack_top - stack_base);

	stack_shift = vma->vm_start - stack_base;
	mm->arg_start = bprm->p - stack_shift;
	bprm->p = vma->vm_end - stack_shift;
#else
	stack_top = arch_align_stack(stack_top);
	stack_top = PAGE_ALIGN(stack_top);

	if (unlikely(stack_top < mmap_min_addr) ||
	    unlikely(vma->vm_end - vma->vm_start >= stack_top - mmap_min_addr))
		return -ENOMEM;

	stack_shift = vma->vm_end - stack_top;

	bprm->p -= stack_shift;
	mm->arg_start = bprm->p;
#endif

	if (bprm->loader)
		bprm->loader -= stack_shift;
	bprm->exec -= stack_shift;

	if (down_write_killable(&mm->mmap_sem))
		return -EINTR;

	vm_flags = VM_STACK_FLAGS;

	/*
	 * Adjust stack execute permissions; explicitly enable for
	 * EXSTACK_ENABLE_X, disable for EXSTACK_DISABLE_X and leave alone
	 * (arch default) otherwise.
	 */
	if (unlikely(executable_stack == EXSTACK_ENABLE_X))
		vm_flags |= VM_EXEC;
	else if (executable_stack == EXSTACK_DISABLE_X)
		vm_flags &= ~VM_EXEC;
	vm_flags |= mm->def_flags;
	vm_flags |= VM_STACK_INCOMPLETE_SETUP;

	ret = mprotect_fixup(vma, &prev, vma->vm_start, vma->vm_end,
			vm_flags);
	if (ret)
		goto out_unlock;
	BUG_ON(prev != vma);

	/* Move stack pages down in memory. */
	if (stack_shift) {
		ret = shift_arg_pages(vma, stack_shift);
		if (ret)
			goto out_unlock;
	}

	/* mprotect_fixup is overkill to remove the temporary stack flags */
	vma->vm_flags &= ~VM_STACK_INCOMPLETE_SETUP;

	stack_expand = 131072UL; /* randomly 32*4k (or 2*64k) pages */
	stack_size = vma->vm_end - vma->vm_start;
	/*
	 * Align this down to a page boundary as expand_stack
	 * will align it up.
	 */
	rlim_stack = rlimit(RLIMIT_STACK) & PAGE_MASK;
#ifdef CONFIG_STACK_GROWSUP
	if (stack_size + stack_expand > rlim_stack)
		stack_base = vma->vm_start + rlim_stack;
	else
		stack_base = vma->vm_end + stack_expand;
#else
	if (stack_size + stack_expand > rlim_stack)
		stack_base = vma->vm_end - rlim_stack;
	else
		stack_base = vma->vm_start - stack_expand;
#endif
	current->mm->start_stack = bprm->p;
	ret = expand_stack(vma, stack_base);
	if (ret)
		ret = -EFAULT;

out_unlock:
	up_write(&mm->mmap_sem);
	return ret;
}
EXPORT_SYMBOL(setup_arg_pages);

#else

/*
 * Transfer the program arguments and environment from the holding pages
 * onto the stack. The provided stack pointer is adjusted accordingly.
 */
int transfer_args_to_stack(struct linux_binprm *bprm,
			   unsigned long *sp_location)
{
	unsigned long index, stop, sp;
	int ret = 0;

	stop = bprm->p >> PAGE_SHIFT;
	sp = *sp_location;

	for (index = MAX_ARG_PAGES - 1; index >= stop; index--) {
		unsigned int offset = index == stop ? bprm->p & ~PAGE_MASK : 0;
		char *src = kmap(bprm->page[index]) + offset;
		sp -= PAGE_SIZE - offset;
		if (copy_to_user((void *) sp, src, PAGE_SIZE - offset) != 0)
			ret = -EFAULT;
		kunmap(bprm->page[index]);
		if (ret)
			goto out;
	}

	*sp_location = sp;

out:
	return ret;
}
EXPORT_SYMBOL(transfer_args_to_stack);

#endif /* CONFIG_MMU */

static struct file *do_open_execat(int fd, struct filename *name, int flags)
{
	struct file *file;
	int err;
	struct open_flags open_exec_flags = {
		.open_flag = O_LARGEFILE | O_RDONLY | __FMODE_EXEC,
		.acc_mode = MAY_EXEC,
		.intent = LOOKUP_OPEN,
		.lookup_flags = LOOKUP_FOLLOW,
	};

	if ((flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0)
		return ERR_PTR(-EINVAL);
	if (flags & AT_SYMLINK_NOFOLLOW)
		open_exec_flags.lookup_flags &= ~LOOKUP_FOLLOW;
	if (flags & AT_EMPTY_PATH)
		open_exec_flags.lookup_flags |= LOOKUP_EMPTY;

	file = do_filp_open(fd, name, &open_exec_flags);
	if (IS_ERR(file))
		goto out;

	err = -EACCES;
	if (!S_ISREG(file_inode(file)->i_mode))
		goto exit;

	if (path_noexec(&file->f_path))
		goto exit;

	err = deny_write_access(file);
	if (err)
		goto exit;

	if (name->name[0] != '\0')
		fsnotify_open(file);

out:
	return file;

exit:
	fput(file);
	return ERR_PTR(err);
}

struct file *open_exec(const char *name)
{
	struct filename *filename = getname_kernel(name);
	struct file *f = ERR_CAST(filename);

	if (!IS_ERR(filename)) {
		f = do_open_execat(AT_FDCWD, filename, 0);
		putname(filename);
	}
	return f;
}
EXPORT_SYMBOL(open_exec);

int kernel_read_file(struct file *file, void **buf, loff_t *size,
		     loff_t max_size, enum kernel_read_file_id id)
{
	loff_t i_size, pos;
	ssize_t bytes = 0;
	int ret;

	if (!S_ISREG(file_inode(file)->i_mode) || max_size < 0)
		return -EINVAL;

	ret = security_kernel_read_file(file, id);
	if (ret)
		return ret;

	ret = deny_write_access(file);
	if (ret)
		return ret;

	i_size = i_size_read(file_inode(file));
	if (max_size > 0 && i_size > max_size) {
		ret = -EFBIG;
		goto out;
	}
	if (i_size <= 0) {
		ret = -EINVAL;
		goto out;
	}

	if (id != READING_FIRMWARE_PREALLOC_BUFFER)
		*buf = vmalloc(i_size);
	if (!*buf) {
		ret = -ENOMEM;
		goto out;
	}

	pos = 0;
	while (pos < i_size) {
		bytes = kernel_read(file, *buf + pos, i_size - pos, &pos);
		if (bytes < 0) {
			ret = bytes;
			goto out_free;
		}

		if (bytes == 0)
			break;
	}

	if (pos != i_size) {
		ret = -EIO;
		goto out_free;
	}

	ret = security_kernel_post_read_file(file, *buf, i_size, id);
	if (!ret)
		*size = pos;

out_free:
	if (ret < 0) {
		if (id != READING_FIRMWARE_PREALLOC_BUFFER) {
			vfree(*buf);
			*buf = NULL;
		}
	}

out:
	allow_write_access(file);
	return ret;
}
EXPORT_SYMBOL_GPL(kernel_read_file);

int kernel_read_file_from_path(const char *path, void **buf, loff_t *size,
			       loff_t max_size, enum kernel_read_file_id id)
{
	struct file *file;
	int ret;

	if (!path || !*path)
		return -EINVAL;

	file = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(file))
		return PTR_ERR(file);

	ret = kernel_read_file(file, buf, size, max_size, id);
	fput(file);
	return ret;
}
EXPORT_SYMBOL_GPL(kernel_read_file_from_path);

int kernel_read_file_from_fd(int fd, void **buf, loff_t *size, loff_t max_size,
			     enum kernel_read_file_id id)
{
	struct fd f = fdget(fd);
	int ret = -EBADF;

	if (!f.file)
		goto out;

	ret = kernel_read_file(f.file, buf, size, max_size, id);
out:
	fdput(f);
	return ret;
}
EXPORT_SYMBOL_GPL(kernel_read_file_from_fd);

ssize_t read_code(struct file *file, unsigned long addr, loff_t pos, size_t len)
{
	ssize_t res = vfs_read(file, (void __user *)addr, len, &pos);
	if (res > 0)
		flush_icache_range(addr, addr + len);
	return res;
}
EXPORT_SYMBOL(read_code);

static int exec_mmap(struct mm_struct *mm)
{
	struct task_struct *tsk;
	struct mm_struct *old_mm, *active_mm;

	/* Notify parent that we're no longer interested in the old VM */
	tsk = current;
	old_mm = current->mm;
	exec_mm_release(tsk, old_mm);

	if (old_mm) {
		sync_mm_rss(old_mm);
		/*
		 * Make sure that if there is a core dump in progress
		 * for the old mm, we get out and die instead of going
		 * through with the exec.  We must hold mmap_sem around
		 * checking core_state and changing tsk->mm.
		 */
		down_read(&old_mm->mmap_sem);
		if (unlikely(old_mm->core_state)) {
			up_read(&old_mm->mmap_sem);
			return -EINTR;
		}
	}
	task_lock(tsk);
	active_mm = tsk->active_mm;
	tsk->mm = mm;
	tsk->active_mm = mm;
	activate_mm(active_mm, mm);
	tsk->mm->vmacache_seqnum = 0;
	vmacache_flush(tsk);
	task_unlock(tsk);
	if (old_mm) {
		up_read(&old_mm->mmap_sem);
		BUG_ON(active_mm != old_mm);
		setmax_mm_hiwater_rss(&tsk->signal->maxrss, old_mm);
		mm_update_next_owner(old_mm);
		mmput(old_mm);
		return 0;
	}
	mmdrop(active_mm);
	return 0;
}

/*
 * This function makes sure the current process has its own signal table,
 * so that flush_signal_handlers can later reset the handlers without
 * disturbing other processes.  (Other processes might share the signal
 * table via the CLONE_SIGHAND option to clone().)
 */
static int de_thread(struct task_struct *tsk)
{
	struct signal_struct *sig = tsk->signal;
	struct sighand_struct *oldsighand = tsk->sighand;
	spinlock_t *lock = &oldsighand->siglock;

	if (thread_group_empty(tsk))
		goto no_thread_group;

	/*
	 * Kill all other threads in the thread group.
	 */
	spin_lock_irq(lock);
	if (signal_group_exit(sig)) {
		/*
		 * Another group action in progress, just
		 * return so that the signal is processed.
		 */
		spin_unlock_irq(lock);
		return -EAGAIN;
	}

	sig->group_exit_task = tsk;
	sig->notify_count = zap_other_threads(tsk);
	if (!thread_group_leader(tsk))
		sig->notify_count--;

	while (sig->notify_count) {
		__set_current_state(TASK_KILLABLE);
		spin_unlock_irq(lock);
		schedule();
		if (unlikely(__fatal_signal_pending(tsk)))
			goto killed;
		spin_lock_irq(lock);
	}
	spin_unlock_irq(lock);

	/*
	 * At this point all other threads have exited, all we have to
	 * do is to wait for the thread group leader to become inactive,
	 * and to assume its PID:
	 */
	if (!thread_group_leader(tsk)) {
		struct task_struct *leader = tsk->group_leader;

		for (;;) {
			cgroup_threadgroup_change_begin(tsk);
			write_lock_irq(&tasklist_lock);
			/*
			 * Do this under tasklist_lock to ensure that
			 * exit_notify() can't miss ->group_exit_task
			 */
			sig->notify_count = -1;
			if (likely(leader->exit_state))
				break;
			__set_current_state(TASK_KILLABLE);
			write_unlock_irq(&tasklist_lock);
			cgroup_threadgroup_change_end(tsk);
			schedule();
			if (unlikely(__fatal_signal_pending(tsk)))
				goto killed;
		}

		/*
		 * The only record we have of the real-time age of a
		 * process, regardless of execs it's done, is start_time.
		 * All the past CPU time is accumulated in signal_struct
		 * from sister threads now dead.  But in this non-leader
		 * exec, nothing survives from the original leader thread,
		 * whose birth marks the true age of this process now.
		 * When we take on its identity by switching to its PID, we
		 * also take its birthdate (always earlier than our own).
		 */
		tsk->start_time = leader->start_time;
		tsk->real_start_time = leader->real_start_time;

		BUG_ON(!same_thread_group(leader, tsk));
		BUG_ON(has_group_leader_pid(tsk));
		/*
		 * An exec() starts a new thread group with the
		 * TGID of the previous thread group. Rehash the
		 * two threads with a switched PID, and release
		 * the former thread group leader:
		 */

		/* Become a process group leader with the old leader's pid.
		 * The old leader becomes a thread of the this thread group.
		 * Note: The old leader also uses this pid until release_task
		 *       is called.  Odd but simple and correct.
		 */
		tsk->pid = leader->pid;
		change_pid(tsk, PIDTYPE_PID, task_pid(leader));
		transfer_pid(leader, tsk, PIDTYPE_PGID);
		transfer_pid(leader, tsk, PIDTYPE_SID);

		list_replace_rcu(&leader->tasks, &tsk->tasks);
		list_replace_init(&leader->sibling, &tsk->sibling);

		tsk->group_leader = tsk;
		leader->group_leader = tsk;

		tsk->exit_signal = SIGCHLD;
		leader->exit_signal = -1;

		BUG_ON(leader->exit_state != EXIT_ZOMBIE);
		leader->exit_state = EXIT_DEAD;

		/*
		 * We are going to release_task()->ptrace_unlink() silently,
		 * the tracer can sleep in do_wait(). EXIT_DEAD guarantees
		 * the tracer wont't block again waiting for this thread.
		 */
		if (unlikely(leader->ptrace))
			__wake_up_parent(leader, leader->parent);
		write_unlock_irq(&tasklist_lock);
		cgroup_threadgroup_change_end(tsk);

		release_task(leader);
	}

	sig->group_exit_task = NULL;
	sig->notify_count = 0;

no_thread_group:
	/* we have changed execution domain */
	tsk->exit_signal = SIGCHLD;

#ifdef CONFIG_POSIX_TIMERS
	exit_itimers(sig);
	flush_itimer_signals();
#endif

	if (atomic_read(&oldsighand->count) != 1) {
		struct sighand_struct *newsighand;
		/*
		 * This ->sighand is shared with the CLONE_SIGHAND
		 * but not CLONE_THREAD task, switch to the new one.
		 */
		newsighand = kmem_cache_alloc(sighand_cachep, GFP_KERNEL);
		if (!newsighand)
			return -ENOMEM;

		atomic_set(&newsighand->count, 1);
		memcpy(newsighand->action, oldsighand->action,
		       sizeof(newsighand->action));

		write_lock_irq(&tasklist_lock);
		spin_lock(&oldsighand->siglock);
		rcu_assign_pointer(tsk->sighand, newsighand);
		spin_unlock(&oldsighand->siglock);
		write_unlock_irq(&tasklist_lock);

		__cleanup_sighand(oldsighand);
	}

	BUG_ON(!thread_group_leader(tsk));
	return 0;

killed:
	/* protects against exit_notify() and __exit_signal() */
	read_lock(&tasklist_lock);
	sig->group_exit_task = NULL;
	sig->notify_count = 0;
	read_unlock(&tasklist_lock);
	return -EAGAIN;
}

char *__get_task_comm(char *buf, size_t buf_size, struct task_struct *tsk)
{
	task_lock(tsk);
	strncpy(buf, tsk->comm, buf_size);
	task_unlock(tsk);
	return buf;
}
EXPORT_SYMBOL_GPL(__get_task_comm);

/*
 * These functions flushes out all traces of the currently running executable
 * so that a new one can be started
 */

void __set_task_comm(struct task_struct *tsk, const char *buf, bool exec)
{
	task_lock(tsk);
	trace_task_rename(tsk, buf);
	strlcpy(tsk->comm, buf, sizeof(tsk->comm));
	task_unlock(tsk);
	perf_event_comm(tsk, exec);
	mtk_pidmap_update(tsk);
}

/*
 * Calling this is the point of no return. None of the failures will be
 * seen by userspace since either the process is already taking a fatal
 * signal (via de_thread() or coredump), or will have SEGV raised
 * (after exec_mmap()) by search_binary_handlers (see below).
 */
int flush_old_exec(struct linux_binprm * bprm)
{
	int retval;

	/*
	 * Make sure we have a private signal table and that
	 * we are unassociated from the previous thread group.
	 */
	retval = de_thread(current);
	if (retval)
		goto out;

	/*
	 * Must be called _before_ exec_mmap() as bprm->mm is
	 * not visibile until then. This also enables the update
	 * to be lockless.
	 */
	set_mm_exe_file(bprm->mm, bprm->file);

	would_dump(bprm, bprm->file);

	/*
	 * Release all of the old mmap stuff
	 */
	acct_arg_size(bprm, 0);
	retval = exec_mmap(bprm->mm);
	if (retval)
		goto out;

	/*
	 * After clearing bprm->mm (to mark that current is using the
	 * prepared mm now), we have nothing left of the original
	 * process. If anything from here on returns an error, the check
	 * in search_binary_handler() will SEGV current.
	 */
	bprm->mm = NULL;

	set_fs(USER_DS);
	current->flags &= ~(PF_RANDOMIZE | PF_FORKNOEXEC | PF_KTHREAD |
					PF_NOFREEZE | PF_NO_SETAFFINITY);
	flush_thread();
	current->personality &= ~bprm->per_clear;

	/*
	 * We have to apply CLOEXEC before we change whether the process is
	 * dumpable (in setup_new_exec) to avoid a race with a process in userspace
	 * trying to access the should-be-closed file descriptors of a process
	 * undergoing exec(2).
	 */
	do_close_on_exec(current->files);
	return 0;

out:
	return retval;
}
EXPORT_SYMBOL(flush_old_exec);

void would_dump(struct linux_binprm *bprm, struct file *file)
{
	struct inode *inode = file_inode(file);
	if (inode_permission2(file->f_path.mnt, inode, MAY_READ) < 0) {
		struct user_namespace *old, *user_ns;
		bprm->interp_flags |= BINPRM_FLAGS_ENFORCE_NONDUMP;

		/* Ensure mm->user_ns contains the executable */
		user_ns = old = bprm->mm->user_ns;
		while ((user_ns != &init_user_ns) &&
		       !privileged_wrt_inode_uidgid(user_ns, inode))
			user_ns = user_ns->parent;

		if (old != user_ns) {
			bprm->mm->user_ns = get_user_ns(user_ns);
			put_user_ns(old);
		}
	}
}
EXPORT_SYMBOL(would_dump);

void setup_new_exec(struct linux_binprm * bprm)
{
	/*
	 * Once here, prepare_binrpm() will not be called any more, so
	 * the final state of setuid/setgid/fscaps can be merged into the
	 * secureexec flag.
	 */
	bprm->secureexec |= bprm->cap_elevated;

	if (bprm->secureexec) {
		/* Make sure parent cannot signal privileged process. */
		current->pdeath_signal = 0;

		/*
		 * For secureexec, reset the stack limit to sane default to
		 * avoid bad behavior from the prior rlimits. This has to
		 * happen before arch_pick_mmap_layout(), which examines
		 * RLIMIT_STACK, but after the point of no return to avoid
		 * needing to clean up the change on failure.
		 */
		if (current->signal->rlim[RLIMIT_STACK].rlim_cur > _STK_LIM)
			current->signal->rlim[RLIMIT_STACK].rlim_cur = _STK_LIM;
	}

	arch_pick_mmap_layout(current->mm);

	current->sas_ss_sp = current->sas_ss_size = 0;

	/*
	 * Figure out dumpability. Note that this checking only of current
	 * is wrong, but userspace depends on it. This should be testing
	 * bprm->secureexec instead.
	 */
	if (bprm->interp_flags & BINPRM_FLAGS_ENFORCE_NONDUMP ||
	    !(uid_eq(current_euid(), current_uid()) &&
	      gid_eq(current_egid(), current_gid())))
		set_dumpable(current->mm, suid_dumpable);
	else
		set_dumpable(current->mm, SUID_DUMP_USER);

	arch_setup_new_exec();
	perf_event_exec();
	__set_task_comm(current, kbasename(bprm->filename), true);

	/* Set the new mm task size. We have to do that late because it may
	 * depend on TIF_32BIT which is only updated in flush_thread() on
	 * some architectures like powerpc
	 */
	current->mm->task_size = TASK_SIZE;

	/* An exec changes our domain. We are no longer part of the thread
	   group */
	WRITE_ONCE(current->self_exec_id, current->self_exec_id + 1);
	flush_signal_handlers(current, 0);
}
EXPORT_SYMBOL(setup_new_exec);

/*
 * Prepare credentials and lock ->cred_guard_mutex.
 * install_exec_creds() commits the new creds and drops the lock.
 * Or, if exec fails before, free_bprm() should release ->cred and
 * and unlock.
 */
int prepare_bprm_creds(struct linux_binprm *bprm)
{
	if (mutex_lock_interruptible(&current->signal->cred_guard_mutex))
		return -ERESTARTNOINTR;

	bprm->cred = prepare_exec_creds();
	if (likely(bprm->cred))
		return 0;

	mutex_unlock(&current->signal->cred_guard_mutex);
	return -ENOMEM;
}

static void free_bprm(struct linux_binprm *bprm)
{
	free_arg_pages(bprm);
	if (bprm->cred) {
		mutex_unlock(&current->signal->cred_guard_mutex);
		abort_creds(bprm->cred);
	}
	if (bprm->file) {
		allow_write_access(bprm->file);
		fput(bprm->file);
	}
	/* If a binfmt changed the interp, free it. */
	if (bprm->interp != bprm->filename)
		kfree(bprm->interp);
	kfree(bprm);
}

int bprm_change_interp(const char *interp, struct linux_binprm *bprm)
{
	/* If a binfmt changed the interp, free it first. */
	if (bprm->interp != bprm->filename)
		kfree(bprm->interp);
	bprm->interp = kstrdup(interp, GFP_KERNEL);
	if (!bprm->interp)
		return -ENOMEM;
	return 0;
}
EXPORT_SYMBOL(bprm_change_interp);

/*
 * install the new credentials for this executable
 */
void install_exec_creds(struct linux_binprm *bprm)
{
	security_bprm_committing_creds(bprm);

	commit_creds(bprm->cred);
	bprm->cred = NULL;

	/*
	 * Disable monitoring for regular users
	 * when executing setuid binaries. Must
	 * wait until new credentials are committed
	 * by commit_creds() above
	 */
	if (get_dumpable(current->mm) != SUID_DUMP_USER)
		perf_event_exit_task(current);
	/*
	 * cred_guard_mutex must be held at least to this point to prevent
	 * ptrace_attach() from altering our determination of the task's
	 * credentials; any time after this it may be unlocked.
	 */
	security_bprm_committed_creds(bprm);
	mutex_unlock(&current->signal->cred_guard_mutex);
}
EXPORT_SYMBOL(install_exec_creds);

/*
 * determine how safe it is to execute the proposed program
 * - the caller must hold ->cred_guard_mutex to protect against
 *   PTRACE_ATTACH or seccomp thread-sync
 */
static void check_unsafe_exec(struct linux_binprm *bprm)
{
	struct task_struct *p = current, *t;
	unsigned n_fs;

	if (p->ptrace)
		bprm->unsafe |= LSM_UNSAFE_PTRACE;

	/*
	 * This isn't strictly necessary, but it makes it harder for LSMs to
	 * mess up.
	 */
	if (task_no_new_privs(current))
		bprm->unsafe |= LSM_UNSAFE_NO_NEW_PRIVS;

	t = p;
	n_fs = 1;
	spin_lock(&p->fs->lock);
	rcu_read_lock();
	while_each_thread(p, t) {
		if (t->fs == p->fs)
			n_fs++;
	}
	rcu_read_unlock();

	if (p->fs->users > n_fs)
		bprm->unsafe |= LSM_UNSAFE_SHARE;
	else
		p->fs->in_exec = 1;
	spin_unlock(&p->fs->lock);
}

static void bprm_fill_uid(struct linux_binprm *bprm)
{
	struct inode *inode;
	unsigned int mode;
	kuid_t uid;
	kgid_t gid;

	/*
	 * Since this can be called multiple times (via prepare_binprm),
	 * we must clear any previous work done when setting set[ug]id
	 * bits from any earlier bprm->file uses (for example when run
	 * first for a setuid script then again for its interpreter).
	 */
	bprm->cred->euid = current_euid();
	bprm->cred->egid = current_egid();

	if (!mnt_may_suid(bprm->file->f_path.mnt))
		return;

	if (task_no_new_privs(current))
		return;

	inode = bprm->file->f_path.dentry->d_inode;
	mode = READ_ONCE(inode->i_mode);
	if (!(mode & (S_ISUID|S_ISGID)))
		return;

	/* Be careful if suid/sgid is set */
	inode_lock(inode);

	/* reload atomically mode/uid/gid now that lock held */
	mode = inode->i_mode;
	uid = inode->i_uid;
	gid = inode->i_gid;
	inode_unlock(inode);

	/* We ignore suid/sgid if there are no mappings for them in the ns */
	if (!kuid_has_mapping(bprm->cred->user_ns, uid) ||
		 !kgid_has_mapping(bprm->cred->user_ns, gid))
		return;

	if (mode & S_ISUID) {
		bprm->per_clear |= PER_CLEAR_ON_SETID;
		bprm->cred->euid = uid;
	}

	if ((mode & (S_ISGID | S_IXGRP)) == (S_ISGID | S_IXGRP)) {
		bprm->per_clear |= PER_CLEAR_ON_SETID;
		bprm->cred->egid = gid;
	}
}

/*
 * Fill the binprm structure from the inode.
 * Check permissions, then read the first 128 (BINPRM_BUF_SIZE) bytes
 *
 * This may be called multiple times for binary chains (scripts for example).
 */
int prepare_binprm(struct linux_binprm *bprm)
{
	int retval;
	loff_t pos = 0;

	bprm_fill_uid(bprm);

	/* fill in binprm security blob */
	retval = security_bprm_set_creds(bprm);
	if (retval)
		return retval;
	bprm->called_set_creds = 1;

	memset(bprm->buf, 0, BINPRM_BUF_SIZE);
	return kernel_read(bprm->file, bprm->buf, BINPRM_BUF_SIZE, &pos);
}

EXPORT_SYMBOL(prepare_binprm);

/*
 * Arguments are '\0' separated strings found at the location bprm->p
 * points to; chop off the first by relocating brpm->p to right after
 * the first '\0' encountered.
 */
int remove_arg_zero(struct linux_binprm *bprm)
{
	int ret = 0;
	unsigned long offset;
	char *kaddr;
	struct page *page;

	if (!bprm->argc)
		return 0;

	do {
		offset = bprm->p & ~PAGE_MASK;
		page = get_arg_page(bprm, bprm->p, 0);
		if (!page) {
			ret = -EFAULT;
			goto out;
		}
		kaddr = kmap_atomic(page);

		for (; offset < PAGE_SIZE && kaddr[offset];
				offset++, bprm->p++)
			;

		kunmap_atomic(kaddr);
		put_arg_page(page);
	} while (offset == PAGE_SIZE);

	bprm->p++;
	bprm->argc--;
	ret = 0;

out:
	return ret;
}
EXPORT_SYMBOL(remove_arg_zero);

#define printable(c) (((c)=='\t') || ((c)=='\n') || (0x20<=(c) && (c)<=0x7e))
/*
 * cycle the list of binary formats handler, until one recognizes the image
 */
int search_binary_handler(struct linux_binprm *bprm)
{
	bool need_retry = IS_ENABLED(CONFIG_MODULES);
	struct linux_binfmt *fmt;
	int retval;

	/* This allows 4 levels of binfmt rewrites before failing hard. */
	if (bprm->recursion_depth > 5)
		return -ELOOP;

	retval = security_bprm_check(bprm);
	if (retval)
		return retval;

	retval = -ENOENT;
 retry:
	read_lock(&binfmt_lock);
	list_for_each_entry(fmt, &formats, lh) {
		if (!try_module_get(fmt->module))
			continue;
		read_unlock(&binfmt_lock);
		bprm->recursion_depth++;
		retval = fmt->load_binary(bprm);
		read_lock(&binfmt_lock);
		put_binfmt(fmt);
		bprm->recursion_depth--;
		if (retval < 0 && !bprm->mm) {
			/* we got to flush_old_exec() and failed after it */
			read_unlock(&binfmt_lock);
			force_sigsegv(SIGSEGV, current);
			return retval;
		}
		if (retval != -ENOEXEC || !bprm->file) {
			read_unlock(&binfmt_lock);
			return retval;
		}
	}
	read_unlock(&binfmt_lock);

	if (need_retry) {
		if (printable(bprm->buf[0]) && printable(bprm->buf[1]) &&
		    printable(bprm->buf[2]) && printable(bprm->buf[3]))
			return retval;
		if (request_module("binfmt-%04x", *(ushort *)(bprm->buf + 2)) < 0)
			return retval;
		need_retry = false;
		goto retry;
	}

	return retval;
}
EXPORT_SYMBOL(search_binary_handler);

#ifdef CONFIG_TALIH_PASS2_BOOT_DIAG
static void __noreturn talih_pass2_stop(int err)
{
	pr_emerg("TALIH_PASS2_DIAG: handoff=%d; stopping at diagnostic boundary\n",
		 err);
	kernel_restart("bootloader");
	panic("TALIH_PASS2_DIAG: restart returned");
}

static int talih_pass2_read_init(struct linux_binprm *bprm, bool recovery)
{
	void *image = NULL;
	loff_t size;
	u32 crc;
	int err;

	if (strcmp(bprm->filename, "/system/bin/init") ||
	    (!recovery && file_inode(bprm->file)->i_sb->s_magic != 0xe0f5e1e2))
		return -EINVAL;

	err = kernel_read_file(bprm->file, &image, &size, SZ_8M,
			       READING_UNKNOWN);
	if (err)
		return err;

	crc = crc32_le(~0U, image, size) ^ ~0U;
	vfree(image);
	if (recovery) {
		pr_info("TALIH_PASS2_DIAG: ramdisk init size=%lld crc32=%08x\n",
			size, crc);
		return size == 1053896 && crc == 0x84195cce ? 0 : -EBADMSG;
	}

	pr_info("TALIH_PASS2_DIAG: EROFS init size=%lld crc32=%08x\n",
		size, crc);
	return size == 3599760 && crc == 0xdcdcab01 ? 0 : -EBADMSG;
}
#endif

#ifdef CONFIG_TALIH_PASS2_SELINUX_DIAG
static bool talih_pass2_selinux_entered;

#ifdef CONFIG_TALIH_PASS2_SECOND_STAGE_DIAG
#define TALIH_PASS2_POLICY_SIZE		1327526

/* 文件偏移与 VA 一致；这些布局由供体 init 的长度和 CRC 约束。 */
#define TALIH_PASS2_CGROUP_VTABLE	0x3590c0UL
#define TALIH_PASS2_CGROUP_THUNK		0x111b20UL
#define TALIH_PASS2_ACTION_LOCAL_RET	0xe77fcUL
#define TALIH_PASS2_ACTION_RESULT	0xe89dcUL
#define TALIH_PASS2_ACTION_CALL_RET	0xe87a8UL
#define TALIH_PASS2_ACTION_FRAME_SIZE	0xe0UL
#define TALIH_PASS2_ACTION_RESULT_SLOT	0x20UL

static const struct {
	unsigned long offset;
	const char *name;
} talih_pass2_builtins[] = {
	{ 0x152950UL, "SetupCgroupsAction" },
	{ 0x185390UL, "SetKptrRestrict" },
	{ 0x185e50UL, "TestPerfEventSelinux" },
};

struct talih_pass2_rc_command {
	unsigned int line;
	const char *args[10];
};

#define TALIH_PASS2_TAIL_START 0x8100U
#define TALIH_PASS2_INIT_USB_RC "/system/etc/init/hw/init.usb.rc"
#define TALIH_PASS2_SYSTEM_AEE_RC "/system_ext/etc/init/hw/init.aee.rc"
#define TALIH_PASS2_VENDOR_AEE_RC "/vendor/etc/init/hw/init.aee.rc"
#define TALIH_PASS2_AEE_NODE "/proc/aed/generate-oops"
#define TALIH_PASS2_USBOTG_PATH "/storage/usbotg"
#define TALIH_PASS2_COREDUMP_FILTER "/proc/self/coredump_filter"

static const struct talih_pass2_rc_command talih_pass2_vm_commands[] = {
	{ 567, { "mkdir", "/mnt/vm", "0755", "root", "root" } },
	{ 568, { "mount", "tmpfs", "tmpfs", "/mnt/vm", "nosuid", "nodev", "noexec", "rw" } },
	{ 569, { "restorecon", "/mnt/vm" } },
	{ 570, { "chown", "system", "system", "/mnt/vm" } },
	{ 571, { "chmod", "0770", "/mnt/vm" } },
	{ 572, { "mkdir", "/mnt/vm/early", "0770", "system", "system" } },
};

/* 只走实机队列的 USB、原厂 MT6771，再到 project 的临时动作。 */
static const struct talih_pass2_rc_command talih_pass2_tail_commands[] = {
	{ 29, { "setprop", "sys.usb.configfs", "0" } },
	{ 31, { "write", "/proc/bootprof", "INIT:init" } },
	{ 33, { "mkdir", "/dev/stune/io" } },
	{ 34, { "chown", "system", "system", "/dev/stune/io" } },
	{ 35, { "chown", "system", "system", "/dev/stune/io/tasks" } },
	{ 36, { "chmod", "0666", "/dev/stune/io/tasks" } },
	{ 39, { "symlink", "/sdcard", "/mnt/sdcard" } },
	{ 44, { "mkdir", "/mnt/cd-rom", "0000", "system", "system" } },
	{ 47, { "chown", "root", "system", "/proc/lk_env" } },
	{ 48, { "chmod", "0660", "/proc/lk_env" } },
	{ 51, { "write", "/proc/sys/net/core/wmem_max", "8388608" } },
	{ 52, { "write", "/proc/sys/net/core/rmem_max", "8388608" } },
	{ 55, { "write", "/dev/cpuset/foreground/cpus", "0-7" } },
	{ 56, { "write", "/dev/cpuset/foreground/boost/cpus", "0-7" } },
	{ 57, { "write", "/dev/cpuset/background/cpus", "0-3" } },
	{ 58, { "write", "/dev/cpuset/system-background/cpus", "0-5" } },
	{ 59, { "write", "/dev/cpuset/top-app/cpus", "0-7" } },
	{ 4, { "mkdir", "/mnt/media_rw/usbotg", "0700", "media_rw", "media_rw" } },
	{ 5, { "mkdir", TALIH_PASS2_USBOTG_PATH, "0700", "root", "root" } },
	{ 69, { "write", TALIH_PASS2_COREDUMP_FILTER, "39" } },
	{ 2, { "write", TALIH_PASS2_AEE_NODE, "aee0" } },
	{ 2, { "chmod", "0660", "/dev/items" } },
	{ 3, { "chown", "system", "system", "/dev/items" } },
	{ 4, { "chmod", "0444", "/proc/cmdline" } },
	{ 2, { "exec_start", "boringssl_self_test32" } },
	{ 4, { "exec_start", "boringssl_self_test64" } },
	{ 98, { "mkdir", "/dev/socket/audioserver", "0775", "audioserver", "audioserver" } },
	{ 163, { "setprop", "debug.perfetto.sdk_sysprop_guard_generation", "0" } },
	{ 164, { "setprop", "debug.hwui.skia_tracing_enabled", "false" } },
	{ 165, { "setprop", "debug.hwui.skia_use_perfetto_track_events", "false" } },
	{ 166, { "setprop", "debug.renderengine.skia_tracing_enabled", "false" } },
	{ 167, { "setprop", "debug.renderengine.skia_use_perfetto_track_events", "false" } },
	{ 3, { "setprop", "sys.ota.type", "recovery" } },
	{ 7, { "setprop", "sys.ota.type", "update_engine" } },
};

#define TALIH_PASS2_TAIL_PROJECT_FIRST 17
#define TALIH_PASS2_TAIL_SYSTEM_AEE (TALIH_PASS2_TAIL_PROJECT_FIRST + 2)
#define TALIH_PASS2_TAIL_VENDOR_AEE (TALIH_PASS2_TAIL_SYSTEM_AEE + 1)
#define TALIH_PASS2_TAIL_ITEMS_FIRST (TALIH_PASS2_TAIL_VENDOR_AEE + 1)
#define TALIH_PASS2_TAIL_CMDLINE (TALIH_PASS2_TAIL_ITEMS_FIRST + 2)
#define TALIH_PASS2_ITEMS_RC "/vendor/etc/init/hw/init.items.rc"
#define TALIH_PASS2_TAIL_SYSTEM_BSSL (TALIH_PASS2_TAIL_CMDLINE + 1)
#define TALIH_PASS2_TAIL_AUDIO (TALIH_PASS2_TAIL_SYSTEM_BSSL + 2)
#define TALIH_PASS2_TAIL_PERFETTO (TALIH_PASS2_TAIL_AUDIO + 1)
#define TALIH_PASS2_TAIL_HYPSYS (TALIH_PASS2_TAIL_PERFETTO + 5)
#define TALIH_PASS2_SYSTEM_BSSL_RC "/system/etc/init/hw/init.boringssl.zygote64_32.rc"
#define TALIH_PASS2_AUDIO_RC "/system/etc/init/audioserver.rc"
#define TALIH_PASS2_PERFETTO_RC "/system/etc/init/perfetto.rc"
#define TALIH_PASS2_HYPSYS_RC "/system_ext/etc/init/hypsys_system.rc"
#define TALIH_PASS2_TAIL_SETPROP_RET 0x108120UL
#define TALIH_PASS2_PROJECT_RC "/vendor/etc/init/hw/init.project.rc"
#define TALIH_PASS2_LK_ENV "/proc/lk_env"
#define TALIH_PASS2_SDCARD_PATH "/mnt/sdcard"
#define TALIH_PASS2_SDCARD_TARGET "/storage/self/primary"

#define TALIH_PASS2_CAMERA_START 0x8200U
#define TALIH_PASS2_CAMERA_RC "/system_ext/etc/init/init.miui.cameraopt.rc"
#define TALIH_PASS2_CAM_CPUSET(n) "/dev/cpuset/camera-daemon/limit-level" #n
#define TALIH_PASS2_CAM_CPUCTL(n) "/dev/cpuctl/camera-daemon/limit-level" #n
#define TALIH_PASS2_CAM_MEMCG "/dev/memcg/camera"

/* 只到 cameraopt on init 的最后一条 cgroup 命令，不进入 sysfs。 */
static const struct talih_pass2_rc_command talih_pass2_camera_commands[] = {
	{ 3, { "mkdir", TALIH_PASS2_CAM_CPUSET(0) } },
	{ 4, { "copy", "/dev/cpuset/cpus", TALIH_PASS2_CAM_CPUSET(0) "/cpus" } },
	{ 5, { "copy", "/dev/cpuset/mems", TALIH_PASS2_CAM_CPUSET(0) "/mems" } },
	{ 6, { "mkdir", TALIH_PASS2_CAM_CPUSET(1) } },
	{ 7, { "copy", "/dev/cpuset/cpus", TALIH_PASS2_CAM_CPUSET(1) "/cpus" } },
	{ 8, { "copy", "/dev/cpuset/mems", TALIH_PASS2_CAM_CPUSET(1) "/mems" } },
	{ 9, { "mkdir", TALIH_PASS2_CAM_CPUSET(2) } },
	{ 10, { "copy", "/dev/cpuset/cpus", TALIH_PASS2_CAM_CPUSET(2) "/cpus" } },
	{ 11, { "copy", "/dev/cpuset/mems", TALIH_PASS2_CAM_CPUSET(2) "/mems" } },
	{ 12, { "mkdir", TALIH_PASS2_CAM_CPUSET(3) } },
	{ 13, { "copy", "/dev/cpuset/cpus", TALIH_PASS2_CAM_CPUSET(3) "/cpus" } },
	{ 14, { "copy", "/dev/cpuset/mems", TALIH_PASS2_CAM_CPUSET(3) "/mems" } },
	{ 15, { "mkdir", TALIH_PASS2_CAM_CPUSET(4) } },
	{ 16, { "copy", "/dev/cpuset/cpus", TALIH_PASS2_CAM_CPUSET(4) "/cpus" } },
	{ 17, { "copy", "/dev/cpuset/mems", TALIH_PASS2_CAM_CPUSET(4) "/mems" } },
	{ 18, { "mkdir", TALIH_PASS2_CAM_CPUSET(5) } },
	{ 19, { "copy", "/dev/cpuset/cpus", TALIH_PASS2_CAM_CPUSET(5) "/cpus" } },
	{ 20, { "copy", "/dev/cpuset/mems", TALIH_PASS2_CAM_CPUSET(5) "/mems" } },
	{ 21, { "mkdir", TALIH_PASS2_CAM_CPUSET(6) } },
	{ 22, { "copy", "/dev/cpuset/cpus", TALIH_PASS2_CAM_CPUSET(6) "/cpus" } },
	{ 23, { "copy", "/dev/cpuset/mems", TALIH_PASS2_CAM_CPUSET(6) "/mems" } },
	{ 26, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(0) } },
	{ 27, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(0) "/tasks" } },
	{ 28, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(0) "/cpus" } },
	{ 29, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(0) "/cgroup.procs" } },
	{ 30, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(1) } },
	{ 31, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(1) "/tasks" } },
	{ 32, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(1) "/cpus" } },
	{ 33, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(1) "/cgroup.procs" } },
	{ 34, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(2) } },
	{ 35, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(2) "/tasks" } },
	{ 36, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(2) "/cpus" } },
	{ 37, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(2) "/cgroup.procs" } },
	{ 38, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(3) } },
	{ 39, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(3) "/tasks" } },
	{ 40, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(3) "/cpus" } },
	{ 41, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(3) "/cgroup.procs" } },
	{ 42, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(4) } },
	{ 43, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(4) "/tasks" } },
	{ 44, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(4) "/cpus" } },
	{ 45, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(4) "/cgroup.procs" } },
	{ 46, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(5) } },
	{ 47, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(5) "/tasks" } },
	{ 48, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(5) "/cpus" } },
	{ 49, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(5) "/cgroup.procs" } },
	{ 50, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(6) } },
	{ 51, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(6) "/tasks" } },
	{ 52, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(6) "/cpus" } },
	{ 53, { "chown", "system", "system", TALIH_PASS2_CAM_CPUSET(6) "/cgroup.procs" } },
	{ 56, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(0) "/tasks" } },
	{ 57, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(0) "/cpus" } },
	{ 58, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(1) "/tasks" } },
	{ 59, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(1) "/cpus" } },
	{ 60, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(2) "/tasks" } },
	{ 61, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(2) "/cpus" } },
	{ 62, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(3) "/tasks" } },
	{ 63, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(3) "/cpus" } },
	{ 64, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(4) "/tasks" } },
	{ 65, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(4) "/cpus" } },
	{ 66, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(5) "/tasks" } },
	{ 67, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(5) "/cpus" } },
	{ 68, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(6) "/tasks" } },
	{ 69, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(6) "/cpus" } },
	{ 70, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(0) "/cgroup.procs" } },
	{ 71, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(1) "/cgroup.procs" } },
	{ 72, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(2) "/cgroup.procs" } },
	{ 73, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(3) "/cgroup.procs" } },
	{ 74, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(4) "/cgroup.procs" } },
	{ 75, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(5) "/cgroup.procs" } },
	{ 76, { "chmod", "0664", TALIH_PASS2_CAM_CPUSET(6) "/cgroup.procs" } },
	{ 78, { "mkdir", TALIH_PASS2_CAM_CPUCTL(0) } },
	{ 79, { "chown", "system", "system", TALIH_PASS2_CAM_CPUCTL(0) } },
	{ 80, { "chown", "system", "system", TALIH_PASS2_CAM_CPUCTL(0) "/tasks" } },
	{ 81, { "chown", "system", "system", TALIH_PASS2_CAM_CPUCTL(0) "/cgroup.procs" } },
	{ 82, { "chown", "system", "system", TALIH_PASS2_CAM_CPUCTL(0) "/cpu.shares" } },
	{ 83, { "chmod", "0660", TALIH_PASS2_CAM_CPUCTL(0) "/tasks" } },
	{ 84, { "chmod", "0660", TALIH_PASS2_CAM_CPUCTL(0) "/cgroup.procs" } },
	{ 85, { "chmod", "0660", TALIH_PASS2_CAM_CPUCTL(0) "/cpu.shares" } },
	{ 87, { "mkdir", TALIH_PASS2_CAM_CPUCTL(1) } },
	{ 88, { "chown", "system", "system", TALIH_PASS2_CAM_CPUCTL(1) } },
	{ 89, { "chown", "system", "system", TALIH_PASS2_CAM_CPUCTL(1) "/tasks" } },
	{ 90, { "chown", "system", "system", TALIH_PASS2_CAM_CPUCTL(1) "/cgroup.procs" } },
	{ 91, { "chown", "system", "system", TALIH_PASS2_CAM_CPUCTL(1) "/cpu.shares" } },
	{ 92, { "chmod", "0666", TALIH_PASS2_CAM_CPUCTL(1) "/tasks" } },
	{ 93, { "chmod", "0660", TALIH_PASS2_CAM_CPUCTL(1) "/cgroup.procs" } },
	{ 94, { "chmod", "0660", TALIH_PASS2_CAM_CPUCTL(1) "/cpu.shares" } },
	{ 96, { "mkdir", TALIH_PASS2_CAM_CPUCTL(2) } },
	{ 97, { "chown", "system", "system", TALIH_PASS2_CAM_CPUCTL(2) } },
	{ 98, { "chown", "system", "system", TALIH_PASS2_CAM_CPUCTL(2) "/tasks" } },
	{ 99, { "chown", "system", "system", TALIH_PASS2_CAM_CPUCTL(2) "/cgroup.procs" } },
	{ 100, { "chown", "system", "system", TALIH_PASS2_CAM_CPUCTL(2) "/cpu.shares" } },
	{ 101, { "chmod", "0666", TALIH_PASS2_CAM_CPUCTL(2) "/tasks" } },
	{ 102, { "chmod", "0660", TALIH_PASS2_CAM_CPUCTL(2) "/cgroup.procs" } },
	{ 103, { "chmod", "0660", TALIH_PASS2_CAM_CPUCTL(2) "/cpu.shares" } },
	{ 105, { "mkdir", TALIH_PASS2_CAM_CPUCTL(3) } },
	{ 106, { "chown", "system", "system", TALIH_PASS2_CAM_CPUCTL(3) } },
	{ 107, { "chown", "system", "system", TALIH_PASS2_CAM_CPUCTL(3) "/tasks" } },
	{ 108, { "chown", "system", "system", TALIH_PASS2_CAM_CPUCTL(3) "/cgroup.procs" } },
	{ 109, { "chown", "system", "system", TALIH_PASS2_CAM_CPUCTL(3) "/cpu.shares" } },
	{ 110, { "chmod", "0666", TALIH_PASS2_CAM_CPUCTL(3) "/tasks" } },
	{ 111, { "chmod", "0660", TALIH_PASS2_CAM_CPUCTL(3) "/cgroup.procs" } },
	{ 112, { "chmod", "0660", TALIH_PASS2_CAM_CPUCTL(3) "/cpu.shares" } },
	{ 115, { "chown", "cameraserver", "cameraserver",
		 "/dev/cpuctl/camera-daemon/cpu.shares" } },
	{ 116, { "chown", "cameraserver", "cameraserver", "/dev/cpuctl/camera-daemon/tasks" } },
	{ 117, { "chmod", "0666", "/dev/cpuctl/camera-daemon/cpu.shares" } },
	{ 118, { "chmod", "0666", "/dev/cpuctl/camera-daemon/tasks" } },
	{ 121, { "mkdir", TALIH_PASS2_CAM_MEMCG "/", "0755", "system", "system" } },
	{ 122, { "write", TALIH_PASS2_CAM_MEMCG "/memory.swappiness", "100" } },
	{ 123, { "write", TALIH_PASS2_CAM_MEMCG "/memory.use_hierarchy", "1" } },
	{ 124, { "mkdir", TALIH_PASS2_CAM_MEMCG "/app", "0755", "system", "system" } },
	{ 125, { "mkdir", TALIH_PASS2_CAM_MEMCG "/server", "0755", "system", "system" } },
	{ 126, { "mkdir", TALIH_PASS2_CAM_MEMCG "/provider", "0755", "system", "system" } },
	{ 127, { "mkdir", TALIH_PASS2_CAM_MEMCG "/limit", "0755", "system", "system" } },
	{ 128, { "chmod", "0666", TALIH_PASS2_CAM_MEMCG "/limit/cgroup.procs" } },
};

#define TALIH_PASS2_INIT_END_START 0x8300U
#define TALIH_PASS2_INIT_END_CUST 1
#define TALIH_PASS2_INIT_END_PROP 2
#define TALIH_PASS2_INIT_END_LOCK 4
#define TALIH_PASS2_RESERVE_NODE "/sys/kernel/reserve_pool/config"
#define TALIH_PASS2_CUST_RC "/system_ext/etc/init/init.miui.cust.rc"
#define TALIH_PASS2_MIUI_EXT_RC "/system_ext/etc/init/init.miui.ext.rc"
#define TALIH_PASS2_SECUREBOOT_RC "/system_ext/etc/init/init.secureboot.rc"
#define TALIH_PASS2_LOCKSTATE "ro.secureboot.lockstate"
#define TALIH_PASS2_PROP_READ_ONLY 0x0b

static const struct talih_pass2_rc_command talih_pass2_init_end_commands[] = {
	{ 129, { "chmod", "0664", TALIH_PASS2_RESERVE_NODE } },
	{ 5, { "mkdir", "/cust", "0775", "system", "system" } },
	{ 7, { "setprop", "sys.ota.type", "recovery" } },
	{ 11, { "setprop", "sys.ota.type", "update_engine" } },
	{ 6, { "setprop", TALIH_PASS2_LOCKSTATE, "unlocked" } },
	{ 10, { "setprop", TALIH_PASS2_LOCKSTATE, "unknown" } },
};

#define TALIH_PASS2_PROPERTY_TRIGGERS 0x8600U
#define TALIH_PASS2_EARLY_FS_BOOTPROF 0x8601U
#define TALIH_PASS2_VOLD_LOOKUP 0x8602U
#define TALIH_PASS2_FS_START 0x8700U
#define TALIH_PASS2_VENDOR_HW_RC_6771 "/vendor/etc/init/hw/init.mt6771.rc"
#define TALIH_PASS2_VENDOR_HW_RC_8788 "/vendor/etc/init/hw/init.mt8788.rc"
#define TALIH_PASS2_LOGD_RC "/system/etc/init/logd.rc"
#define TALIH_PASS2_WIFI_RC "/system/etc/init/wifi.rc"
#define TALIH_PASS2_MICROTRUST_RC "/vendor/etc/init/microtrust.rc"
#define TALIH_PASS2_VOLD_RC "/system/etc/init/vold.rc"
#define TALIH_PASS2_DO_START_FN 0x108730UL
#define TALIH_PASS2_VOLD_PRECALL 0x10885cUL
#define TALIH_PASS2_SERVICE_START 0x114540UL
#define TALIH_PASS2_PROPERTY_TRIGGERS_FN 0x153220UL
#define TALIH_PASS2_ENABLE_TRIGGER_QUEUED 0x1532b0UL
#define TALIH_PASS2_ALL_PROPERTIES_QUEUED 0x1532fcUL
#define TALIH_PASS2_PROPERTY_TRIGGERS_ENABLED 0x360a58UL
#define TALIH_PASS2_ACTION_MANAGER 0x3607d8UL
#define TALIH_PASS2_BOOTPROF_NODE "/proc/bootprof"
#define TALIH_PASS2_LATE_START 0x8400U
#define TALIH_PASS2_LATE_VENDOR 14
#define TALIH_PASS2_LATE_ATRACE 16
#define TALIH_PASS2_LATE_CAMERA 307
#define TALIH_PASS2_LATE_MIUI_MEMCG 323
#define TALIH_PASS2_MEMCG_LIMIT "/dev/memcg/camera/limit"
#define TALIH_PASS2_CAMERA_HARD_LIMIT TALIH_PASS2_MEMCG_LIMIT "/memory.limit_in_bytes"
#define TALIH_PASS2_CAMERA_OOM TALIH_PASS2_MEMCG_LIMIT "/memory.oom_control"
#define TALIH_PASS2_UCLAMP_DIR "/dev/cpuctl/camera-daemon/limit-level3"
#define TALIH_PASS2_UCLAMP_MIN TALIH_PASS2_UCLAMP_DIR "/cpu.uclamp.min"
#define TALIH_PASS2_SYNTH_CONFIG "/system/etc/ftrace_synthetic_events.conf"
#define TALIH_PASS2_ATRACE_RC "/system/etc/init/atrace.rc"
#define TALIH_PASS2_TRACE_ROOT "/sys/kernel/tracing"
#define TALIH_PASS2_TRACE_COMPAT "/sys/kernel/debug/tracing"
#define TALIH_PASS2_ATR(s) TALIH_PASS2_TRACE_ROOT "/" s
#define TALIH_PASS2_ATR_DBG(s) TALIH_PASS2_TRACE_COMPAT "/" s

static const struct talih_pass2_rc_command talih_pass2_late_commands[] = {
	{ 618, { "write", "/proc/bootprof", "INIT:late-init" } },
	{ 620, { "trigger", "early-fs" } },
	{ 627, { "trigger", "factory-fs" } },
	{ 629, { "trigger", "fs" } },
	{ 630, { "trigger", "post-fs" } },
	{ 637, { "trigger", "late-fs" } },
	{ 641, { "trigger", "post-fs-data" } },
	{ 644, { "trigger", "load-bpf-programs" } },
	{ 645, { "trigger", "bpf-progs-loaded" } },
	{ 649, { "trigger", "perf_pin_init" } },
	{ 653, { "trigger", "zygote-start" } },
	{ 656, { "trigger", "firmware_mounts_complete" } },
	{ 658, { "trigger", "early-boot" } },
	{ 659, { "trigger", "boot" } },
	{ 62, { "write", "/proc/bootprof", "INIT:late-init" } },
	{ 64, { "write", "/sys/kernel/rcu_expedited", "1" } },
	{ 6, { "chmod", "0222", TALIH_PASS2_ATR_DBG("trace_marker") } },
	{ 7, { "chmod", "0222", TALIH_PASS2_ATR("trace_marker") } },
	{ 10, { "write", "/proc/sys/kernel/sched_schedstats", "1" } },
	{ 14, { "chmod", "0666", TALIH_PASS2_ATR_DBG("trace_clock") } },
	{ 15, { "chmod", "0666", TALIH_PASS2_ATR("trace_clock") } },
	{ 16, { "chmod", "0666", TALIH_PASS2_ATR_DBG("buffer_percent") } },
	{ 17, { "chmod", "0666", TALIH_PASS2_ATR("buffer_percent") } },
	{ 18, { "chmod", "0666", TALIH_PASS2_ATR_DBG("buffer_size_kb") } },
	{ 19, { "chmod", "0666", TALIH_PASS2_ATR("buffer_size_kb") } },
	{ 20, { "chmod", "0666", TALIH_PASS2_ATR_DBG("options/overwrite") } },
	{ 21, { "chmod", "0666", TALIH_PASS2_ATR("options/overwrite") } },
	{ 22, { "chmod", "0666", TALIH_PASS2_ATR_DBG("options/print-tgid") } },
	{ 23, { "chmod", "0666", TALIH_PASS2_ATR("options/print-tgid") } },
	{ 24, { "chmod", "0666", TALIH_PASS2_ATR_DBG("options/record-tgid") } },
	{ 25, { "chmod", "0666", TALIH_PASS2_ATR("options/record-tgid") } },
	{ 26, { "chmod", "0666", TALIH_PASS2_ATR_DBG("saved_cmdlines_size") } },
	{ 27, { "chmod", "0666", TALIH_PASS2_ATR("saved_cmdlines_size") } },
	{ 28, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/sched/sched_switch/enable") } },
	{ 29, { "chmod", "0666", TALIH_PASS2_ATR("events/sched/sched_switch/enable") } },
	{ 30, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/sched/sched_wakeup/enable") } },
	{ 31, { "chmod", "0666", TALIH_PASS2_ATR("events/sched/sched_wakeup/enable") } },
	{ 32, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/sched/sched_blocked_reason/enable") } },
	{ 33, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/sched/sched_blocked_reason/enable") } },
	{ 34, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/sched/sched_cpu_hotplug/enable") } },
	{ 35, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/sched/sched_cpu_hotplug/enable") } },
	{ 36, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/sched/sched_pi_setprio/enable") } },
	{ 37, { "chmod", "0666", TALIH_PASS2_ATR("events/sched/sched_pi_setprio/enable") } },
	{ 38, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/sched/sched_process_exit/enable") } },
	{ 39, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/sched/sched_process_exit/enable") } },
	{ 40, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/sched/sched_process_free/enable") } },
	{ 41, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/sched/sched_process_free/enable") } },
	{ 42, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/sched/sched_waking/enable") } },
	{ 43, { "chmod", "0666", TALIH_PASS2_ATR("events/sched/sched_waking/enable") } },
	{ 44, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/sched/sched_wakeup_new/enable") } },
	{ 45, { "chmod", "0666", TALIH_PASS2_ATR("events/sched/sched_wakeup_new/enable") } },
	{ 46, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/cgroup/enable") } },
	{ 47, { "chmod", "0666", TALIH_PASS2_ATR("events/cgroup/enable") } },
	{ 48, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/power/cpu_frequency/enable") } },
	{ 49, { "chmod", "0666", TALIH_PASS2_ATR("events/power/cpu_frequency/enable") } },
	{ 50, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/power/cpu_idle/enable") } },
	{ 51, { "chmod", "0666", TALIH_PASS2_ATR("events/power/cpu_idle/enable") } },
	{ 52, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/power/clock_enable/enable") } },
	{ 53, { "chmod", "0666", TALIH_PASS2_ATR("events/power/clock_enable/enable") } },
	{ 54, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/power/clock_disable/enable") } },
	{ 55, { "chmod", "0666", TALIH_PASS2_ATR("events/power/clock_disable/enable") } },
	{ 56, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/power/clock_set_rate/enable") } },
	{ 57, { "chmod", "0666", TALIH_PASS2_ATR("events/power/clock_set_rate/enable") } },
	{ 58, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/power/cpu_frequency_limits/enable") } },
	{ 59, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/power/cpu_frequency_limits/enable") } },
	{ 60, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/cpuhp/cpuhp_enter/enable") } },
	{ 61, { "chmod", "0666", TALIH_PASS2_ATR("events/cpuhp/cpuhp_enter/enable") } },
	{ 62, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/cpuhp/cpuhp_exit/enable") } },
	{ 63, { "chmod", "0666", TALIH_PASS2_ATR("events/cpuhp/cpuhp_exit/enable") } },
	{ 64, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/cpuhp/cpuhp_pause/enable") } },
	{ 65, { "chmod", "0666", TALIH_PASS2_ATR("events/cpuhp/cpuhp_pause/enable") } },
	{ 74, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/power/suspend_resume/enable") } },
	{ 75, { "chmod", "0666", TALIH_PASS2_ATR("events/power/suspend_resume/enable") } },
	{ 76, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/cpufreq_interactive/enable") } },
	{ 77, { "chmod", "0666", TALIH_PASS2_ATR("events/cpufreq_interactive/enable") } },
	{ 78, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/vmscan/mm_vmscan_direct_reclaim_begin/enable") } },
	{ 79, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/vmscan/mm_vmscan_direct_reclaim_begin/enable") } },
	{ 80, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/vmscan/mm_vmscan_direct_reclaim_end/enable") } },
	{ 81, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/vmscan/mm_vmscan_direct_reclaim_end/enable") } },
	{ 82, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/vmscan/mm_vmscan_kswapd_wake/enable") } },
	{ 83, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/vmscan/mm_vmscan_kswapd_wake/enable") } },
	{ 84, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/vmscan/mm_vmscan_kswapd_sleep/enable") } },
	{ 85, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/vmscan/mm_vmscan_kswapd_sleep/enable") } },
	{ 86, { "chmod", "0666", TALIH_PASS2_ATR_DBG("tracing_on") } },
	{ 87, { "chmod", "0666", TALIH_PASS2_ATR("tracing_on") } },
	{ 88, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/binder/binder_transaction/enable") } },
	{ 89, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/binder/binder_transaction/enable") } },
	{ 90, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/binder/binder_transaction_received/enable") } },
	{ 91, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/binder/binder_transaction_received/enable") } },
	{ 92, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/binder/binder_transaction_alloc_buf/enable") } },
	{ 93, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/binder/binder_transaction_alloc_buf/enable") } },
	{ 94, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/binder/binder_lock/enable") } },
	{ 95, { "chmod", "0666", TALIH_PASS2_ATR("events/binder/binder_lock/enable") } },
	{ 96, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/binder/binder_locked/enable") } },
	{ 97, { "chmod", "0666", TALIH_PASS2_ATR("events/binder/binder_locked/enable") } },
	{ 98, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/binder/binder_unlock/enable") } },
	{ 99, { "chmod", "0666", TALIH_PASS2_ATR("events/binder/binder_unlock/enable") } },
	{ 100, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/binder/binder_set_priority/enable") } },
	{ 101, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/binder/binder_set_priority/enable") } },
	{ 102, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/binder/binder_command/enable") } },
	{ 103, { "chmod", "0666", TALIH_PASS2_ATR("events/binder/binder_command/enable") } },
	{ 104, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/binder/binder_return/enable") } },
	{ 105, { "chmod", "0666", TALIH_PASS2_ATR("events/binder/binder_return/enable") } },
	{ 106, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/i2c/enable") } },
	{ 107, { "chmod", "0666", TALIH_PASS2_ATR("events/i2c/enable") } },
	{ 108, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/i2c/i2c_read/enable") } },
	{ 109, { "chmod", "0666", TALIH_PASS2_ATR("events/i2c/i2c_read/enable") } },
	{ 110, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/i2c/i2c_write/enable") } },
	{ 111, { "chmod", "0666", TALIH_PASS2_ATR("events/i2c/i2c_write/enable") } },
	{ 112, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/i2c/i2c_result/enable") } },
	{ 113, { "chmod", "0666", TALIH_PASS2_ATR("events/i2c/i2c_result/enable") } },
	{ 114, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/i2c/i2c_reply/enable") } },
	{ 115, { "chmod", "0666", TALIH_PASS2_ATR("events/i2c/i2c_reply/enable") } },
	{ 116, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/i2c/smbus_read/enable") } },
	{ 117, { "chmod", "0666", TALIH_PASS2_ATR("events/i2c/smbus_read/enable") } },
	{ 118, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/i2c/smbus_write/enable") } },
	{ 119, { "chmod", "0666", TALIH_PASS2_ATR("events/i2c/smbus_write/enable") } },
	{ 120, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/i2c/smbus_result/enable") } },
	{ 121, { "chmod", "0666", TALIH_PASS2_ATR("events/i2c/smbus_result/enable") } },
	{ 122, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/i2c/smbus_reply/enable") } },
	{ 123, { "chmod", "0666", TALIH_PASS2_ATR("events/i2c/smbus_reply/enable") } },
	{ 124, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/lowmemorykiller/enable") } },
	{ 125, { "chmod", "0666", TALIH_PASS2_ATR("events/lowmemorykiller/enable") } },
	{ 126, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/sync/enable") } },
	{ 127, { "chmod", "0666", TALIH_PASS2_ATR("events/sync/enable") } },
	{ 128, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/fence/enable") } },
	{ 129, { "chmod", "0666", TALIH_PASS2_ATR("events/fence/enable") } },
	{ 130, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/dma_fence/enable") } },
	{ 131, { "chmod", "0666", TALIH_PASS2_ATR("events/dma_fence/enable") } },
	{ 132, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/kmem/rss_stat/enable") } },
	{ 133, { "chmod", "0666", TALIH_PASS2_ATR("events/kmem/rss_stat/enable") } },
	{ 134, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/kmem/ion_heap_grow/enable") } },
	{ 135, { "chmod", "0666", TALIH_PASS2_ATR("events/kmem/ion_heap_grow/enable") } },
	{ 136, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/kmem/ion_heap_shrink/enable") } },
	{ 137, { "chmod", "0666", TALIH_PASS2_ATR("events/kmem/ion_heap_shrink/enable") } },
	{ 138, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/ion/ion_stat/enable") } },
	{ 139, { "chmod", "0666", TALIH_PASS2_ATR("events/ion/ion_stat/enable") } },
	{ 140, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/mm_event/mm_event_record/enable") } },
	{ 141, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/mm_event/mm_event_record/enable") } },
	{ 142, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/signal/signal_generate/enable") } },
	{ 143, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/signal/signal_generate/enable") } },
	{ 144, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/signal/signal_deliver/enable") } },
	{ 145, { "chmod", "0666", TALIH_PASS2_ATR("events/signal/signal_deliver/enable") } },
	{ 146, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/mm_event/mm_event_record/enable") } },
	{ 147, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/mm_event/mm_event_record/enable") } },
	{ 148, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/lowmemorykiller/lowmemory_kill/enable") } },
	{ 149, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/lowmemorykiller/lowmemory_kill/enable") } },
	{ 150, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/oom/oom_score_adj_update/enable") } },
	{ 151, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/oom/oom_score_adj_update/enable") } },
	{ 152, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/oom/mark_victim/enable") } },
	{ 153, { "chmod", "0666", TALIH_PASS2_ATR("events/oom/mark_victim/enable") } },
	{ 154, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/task/task_rename/enable") } },
	{ 155, { "chmod", "0666", TALIH_PASS2_ATR("events/task/task_rename/enable") } },
	{ 156, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/task/task_newtask/enable") } },
	{ 157, { "chmod", "0666", TALIH_PASS2_ATR("events/task/task_newtask/enable") } },
	{ 158, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/gpu_mem/gpu_mem_total/enable") } },
	{ 159, { "chmod", "0666", TALIH_PASS2_ATR("events/gpu_mem/gpu_mem_total/enable") } },
	{ 160, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/irq/enable") } },
	{ 161, { "chmod", "0666", TALIH_PASS2_ATR("events/irq/enable") } },
	{ 162, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/irq/irq_handler_entry/enable") } },
	{ 163, { "chmod", "0666", TALIH_PASS2_ATR("events/irq/irq_handler_entry/enable") } },
	{ 164, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/irq/irq_handler_exit/enable") } },
	{ 165, { "chmod", "0666", TALIH_PASS2_ATR("events/irq/irq_handler_exit/enable") } },
	{ 166, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/irq/softirq_entry/enable") } },
	{ 167, { "chmod", "0666", TALIH_PASS2_ATR("events/irq/softirq_entry/enable") } },
	{ 168, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/irq/softirq_exit/enable") } },
	{ 169, { "chmod", "0666", TALIH_PASS2_ATR("events/irq/softirq_exit/enable") } },
	{ 170, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/irq/softirq_raise/enable") } },
	{ 171, { "chmod", "0666", TALIH_PASS2_ATR("events/irq/softirq_raise/enable") } },
	{ 172, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/irq/tasklet_entry/enable") } },
	{ 173, { "chmod", "0666", TALIH_PASS2_ATR("events/irq/tasklet_entry/enable") } },
	{ 174, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/irq/tasklet_exit/enable") } },
	{ 175, { "chmod", "0666", TALIH_PASS2_ATR("events/irq/tasklet_exit/enable") } },
	{ 176, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/irq/tasklet_hi_entry/enable") } },
	{ 177, { "chmod", "0666", TALIH_PASS2_ATR("events/irq/tasklet_hi_entry/enable") } },
	{ 178, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/irq/tasklet_hi_exit/enable") } },
	{ 179, { "chmod", "0666", TALIH_PASS2_ATR("events/irq/tasklet_hi_exit/enable") } },
	{ 180, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/ipi/enable") } },
	{ 181, { "chmod", "0666", TALIH_PASS2_ATR("events/ipi/enable") } },
	{ 182, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/ipi/ipi_entry/enable") } },
	{ 183, { "chmod", "0666", TALIH_PASS2_ATR("events/ipi/ipi_entry/enable") } },
	{ 184, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/ipi/ipi_exit/enable") } },
	{ 185, { "chmod", "0666", TALIH_PASS2_ATR("events/ipi/ipi_exit/enable") } },
	{ 186, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/ipi/ipi_raise/enable") } },
	{ 187, { "chmod", "0666", TALIH_PASS2_ATR("events/ipi/ipi_raise/enable") } },
	{ 188, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/clk/clk_enable/enable") } },
	{ 189, { "chmod", "0666", TALIH_PASS2_ATR("events/clk/clk_disable/enable") } },
	{ 190, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/clk/clk_disable/enable") } },
	{ 191, { "chmod", "0666", TALIH_PASS2_ATR("events/clk/clk_enable/enable") } },
	{ 192, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/clk/clk_set_rate/enable") } },
	{ 193, { "chmod", "0666", TALIH_PASS2_ATR("events/clk/clk_set_rate/enable") } },
	{ 194, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/printk/console/enable") } },
	{ 195, { "chmod", "0666", TALIH_PASS2_ATR("events/printk/console/enable") } },
	{ 197, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/bpf_trace/bpf_trace_printk/enable") } },
	{ 198, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/bpf_trace/bpf_trace_printk/enable") } },
	{ 203, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/f2fs/f2fs_get_data_block/enable") } },
	{ 204, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/f2fs/f2fs_get_data_block/enable") } },
	{ 205, { "chmod", "0666", TALIH_PASS2_ATR("events/f2fs/f2fs_iget/enable") } },
	{ 206, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/f2fs/f2fs_iget/enable") } },
	{ 207, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/f2fs/f2fs_sync_file_enter/enable") } },
	{ 208, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/f2fs/f2fs_sync_file_enter/enable") } },
	{ 209, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/f2fs/f2fs_sync_file_exit/enable") } },
	{ 210, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/f2fs/f2fs_sync_file_exit/enable") } },
	{ 211, { "chmod", "0666", TALIH_PASS2_ATR("events/f2fs/f2fs_write_begin/enable") } },
	{ 212, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/f2fs/f2fs_write_begin/enable") } },
	{ 213, { "chmod", "0666", TALIH_PASS2_ATR("events/f2fs/f2fs_write_end/enable") } },
	{ 214, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/f2fs/f2fs_write_end/enable") } },
	{ 215, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/ext4/ext4_da_write_begin/enable") } },
	{ 216, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/ext4/ext4_da_write_begin/enable") } },
	{ 217, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/ext4/ext4_da_write_end/enable") } },
	{ 218, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/ext4/ext4_da_write_end/enable") } },
	{ 219, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/ext4/ext4_es_lookup_extent_enter/enable") } },
	{ 220, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/ext4/ext4_es_lookup_extent_enter/enable") } },
	{ 221, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/ext4/ext4_es_lookup_extent_exit/enable") } },
	{ 222, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/ext4/ext4_es_lookup_extent_exit/enable") } },
	{ 223, { "chmod", "0666", TALIH_PASS2_ATR("events/ext4/ext4_load_inode/enable") } },
	{ 224, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/ext4/ext4_load_inode/enable") } },
	{ 225, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/ext4/ext4_sync_file_enter/enable") } },
	{ 226, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/ext4/ext4_sync_file_enter/enable") } },
	{ 227, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/ext4/ext4_sync_file_exit/enable") } },
	{ 228, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/ext4/ext4_sync_file_exit/enable") } },
	{ 229, { "chmod", "0666", TALIH_PASS2_ATR("events/block/block_rq_issue/enable") } },
	{ 230, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/block/block_rq_issue/enable") } },
	{ 231, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/block/block_rq_complete/enable") } },
	{ 232, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/block/block_rq_complete/enable") } },
	{ 234, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/block/block_rq_insert/enable") } },
	{ 235, { "chmod", "0666", TALIH_PASS2_ATR("events/block/block_rq_insert/enable") } },
	{ 236, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/block/block_bio_remap/enable") } },
	{ 237, { "chmod", "0666", TALIH_PASS2_ATR("events/block/block_bio_remap/enable") } },
	{ 238, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/block/block_bio_queue/enable") } },
	{ 239, { "chmod", "0666", TALIH_PASS2_ATR("events/block/block_bio_queue/enable") } },
	{ 240, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/block/block_bio_complete/enable") } },
	{ 241, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/block/block_bio_complete/enable") } },
	{ 242, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/ufs/ufshcd_command/enable") } },
	{ 243, { "chmod", "0666", TALIH_PASS2_ATR("events/ufs/ufshcd_command/enable") } },
	{ 247, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/filemap/mm_filemap_add_to_page_cache/enable") } },
	{ 248, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/filemap/mm_filemap_add_to_page_cache/enable") } },
	{ 249, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/filemap/mm_filemap_delete_from_page_cache/enable") } },
	{ 250, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/filemap/mm_filemap_delete_from_page_cache/enable") } },
	{ 253, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/thermal/thermal_temperature/enable") } },
	{ 254, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/thermal/thermal_temperature/enable") } },
	{ 255, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/thermal/cdev_update/enable") } },
	{ 256, { "chmod", "0666", TALIH_PASS2_ATR("events/thermal/cdev_update/enable") } },
	{ 259, { "chmod", "0666", TALIH_PASS2_ATR_DBG("trace") } },
	{ 260, { "chmod", "0666", TALIH_PASS2_ATR("trace") } },
	{ 265, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu0/trace") } },
	{ 266, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu0/trace") } },
	{ 267, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu1/trace") } },
	{ 268, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu1/trace") } },
	{ 269, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu2/trace") } },
	{ 270, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu2/trace") } },
	{ 271, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu3/trace") } },
	{ 272, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu3/trace") } },
	{ 273, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu4/trace") } },
	{ 274, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu4/trace") } },
	{ 275, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu5/trace") } },
	{ 276, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu5/trace") } },
	{ 277, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu6/trace") } },
	{ 278, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu6/trace") } },
	{ 279, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu7/trace") } },
	{ 280, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu7/trace") } },
	{ 281, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu8/trace") } },
	{ 282, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu8/trace") } },
	{ 283, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu9/trace") } },
	{ 284, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu9/trace") } },
	{ 285, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu10/trace") } },
	{ 286, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu10/trace") } },
	{ 287, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu11/trace") } },
	{ 288, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu11/trace") } },
	{ 289, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu12/trace") } },
	{ 290, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu12/trace") } },
	{ 291, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu13/trace") } },
	{ 292, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu13/trace") } },
	{ 293, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu14/trace") } },
	{ 294, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu14/trace") } },
	{ 295, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu15/trace") } },
	{ 296, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu15/trace") } },
	{ 297, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu16/trace") } },
	{ 298, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu16/trace") } },
	{ 299, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu17/trace") } },
	{ 300, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu17/trace") } },
	{ 301, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu18/trace") } },
	{ 302, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu18/trace") } },
	{ 303, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu19/trace") } },
	{ 304, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu19/trace") } },
	{ 305, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu20/trace") } },
	{ 306, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu20/trace") } },
	{ 307, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu21/trace") } },
	{ 308, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu21/trace") } },
	{ 309, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu22/trace") } },
	{ 310, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu22/trace") } },
	{ 311, { "chmod", "0666", TALIH_PASS2_ATR_DBG("per_cpu/cpu23/trace") } },
	{ 312, { "chmod", "0666", TALIH_PASS2_ATR("per_cpu/cpu23/trace") } },
	{ 315, { "chmod", "0666", TALIH_PASS2_ATR("synthetic_events") } },
	{ 316, { "chmod", "0666", TALIH_PASS2_ATR_DBG("synthetic_events") } },
	{ 317, { "copy", TALIH_PASS2_SYNTH_CONFIG, TALIH_PASS2_ATR("synthetic_events") } },
	{ 318, { "copy", TALIH_PASS2_SYNTH_CONFIG, TALIH_PASS2_ATR_DBG("synthetic_events") } },
	{ 321, { "chmod", "0666", TALIH_PASS2_ATR("events/kmem/rss_stat/trigger") } },
	{ 322, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/kmem/rss_stat/trigger") } },
	{ 325, { "chmod", "0666", TALIH_PASS2_ATR("events/synthetic/rss_stat_throttled/enable") } },
	{ 326, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/synthetic/rss_stat_throttled/enable") } },
	{ 329, { "chmod", "0666", TALIH_PASS2_ATR("events/power/suspend_resume/trigger") } },
	{ 330, { "chmod", "0666", TALIH_PASS2_ATR_DBG("events/power/suspend_resume/trigger") } },
	{ 333, { "chmod", "0666",
		 TALIH_PASS2_ATR("events/synthetic/suspend_resume_minimal/enable") } },
	{ 334, { "chmod", "0666",
		 TALIH_PASS2_ATR_DBG("events/synthetic/suspend_resume_minimal/enable") } },
	{ 337, { "write", TALIH_PASS2_ATR_DBG("tracing_on"), "0" } },
	{ 338, { "write", TALIH_PASS2_ATR("tracing_on"), "0" } },
	{ 132, { "write", "/dev/cpuset/camera-daemon/limit-level0/cpus", "0-1" } },
	{ 133, { "write", "/dev/cpuset/camera-daemon/limit-level1/cpus", "0-2" } },
	{ 134, { "write", "/dev/cpuset/camera-daemon/limit-level2/cpus", "0-3" } },
	{ 135, { "write", "/dev/cpuset/camera-daemon/limit-level3/cpus", "0-4" } },
	{ 136, { "write", "/dev/cpuset/camera-daemon/limit-level4/cpus", "4-7" } },
	{ 137, { "write", "/dev/cpuset/camera-daemon/limit-level5/cpus", "0-5" } },
	{ 138, { "write", "/dev/cpuset/camera-daemon/limit-level6/cpus", "0-7" } },
	{ 139, { "write", "/dev/cpuctl/camera-daemon/cpu.shares", "4096" } },
	{ 140, { "write", "/dev/cpuctl/camera-daemon/limit-level0/cpu.shares", "8192" } },
	{ 141, { "write", "/dev/cpuctl/camera-daemon/limit-level1/cpu.shares", "16384" } },
	{ 142, { "write", "/dev/cpuctl/camera-daemon/limit-level2/cpu.shares", "8192" } },
	{ 143, { "write", "/dev/cpuctl/camera-daemon/limit-level3/cpu.shares", "32768" } },
	{ 144, { "write", TALIH_PASS2_UCLAMP_MIN, "50" } },
	{ 145, { "write", "/dev/memcg/camera/provider/memory.soft_limit_in_bytes",
		 "36818038505472" } },
	{ 146, { "write", TALIH_PASS2_CAMERA_HARD_LIMIT, "300m" } },
	{ 147, { "write", TALIH_PASS2_CAMERA_OOM, "1" } },
	{ 19, { "mkdir", "/dev/memcg/game", "0750", "system", "system" } },
	{ 20, { "chown", "system", "system", "/dev/memcg/cgroup.procs" } },
	{ 21, { "chmod", "0660", "/dev/memcg/cgroup.procs" } },
	{ 22, { "chown", "system", "system", "/dev/memcg/game/tasks" } },
	{ 23, { "chmod", "0660", "/dev/memcg/game/tasks" } },
	{ 24, { "chown", "system", "system", "/dev/memcg/game/cgroup.procs" } },
	{ 25, { "chmod", "0660", "/dev/memcg/game/cgroup.procs" } },
	{ 26, { "chown", "system", "system", "/dev/memcg/game/memory.max_usage_in_bytes" } },
	{ 27, { "chmod", "0660", "/dev/memcg/game/memory.max_usage_in_bytes" } },
	{ 28, { "chown", "system", "system", "/dev/memcg/game/memory.memsw.max_usage_in_bytes" } },
	{ 29, { "chmod", "0660", "/dev/memcg/game/memory.memsw.max_usage_in_bytes" } },
	{ 31, { "mkdir", "/dev/memcg/protect_memcg_1", "0750", "system", "system" } },
	{ 32, { "mkdir", "/dev/memcg/protect_memcg_2", "0750", "system", "system" } },
	{ 33, { "mkdir", "/dev/memcg/protect_memcg_3", "0750", "system", "system" } },
};

static const struct talih_pass2_rc_command talih_pass2_sdcard_system = {
	349, { "symlink", TALIH_PASS2_SDCARD_TARGET, TALIH_PASS2_SDCARD_PATH },
};

/* 主 init.rc 的 early-init 前缀：来源、参数和顺序必须匹配。 */
static const struct talih_pass2_rc_command talih_pass2_early_init[] = {
	{ 17, { "write", "/proc/bootprof", "INIT:early-init" } },
	{ 21, { "write", "/proc/sys/kernel/sysrq", "0" } },
	{ 26, { "write", "/proc/sys/kernel/modprobe", "\n" } },
	{ 29, { "restorecon", "/adb_keys" } },
	{ 32, { "restorecon", "/postinstall" } },
	{ 35, { "chown", "root", "system", "/dev/memcg/memory.pressure_level" } },
	{ 36, { "chmod", "0040", "/dev/memcg/memory.pressure_level" } },
	{ 39, { "write", "/proc/sys/vm/swappiness", "100" } },
	{ 40, { "write", "/dev/memcg/memory.swappiness", "100" } },
	{ 43, { "mkdir", "/dev/memcg/freeze-app", "0755", "system", "system" } },
	{ 44, { "write", "/dev/memcg/freeze-app/memory.swappiness", "60" } },
	{ 45, { "mkdir", "/dev/memcg/protected-app", "0755", "system", "system" } },
	{ 49, { "mkdir", "/dev/memcg/apps/", "0755", "system", "system" } },
	{ 51, { "write", "/dev/memcg/apps/memory.swappiness", "100" } },
	{ 55, { "mkdir", "/dev/memcg/system", "0550", "system", "system" } },
	{ 57, { "write", "/dev/memcg/system/memory.swappiness", "100" } },
	{ 61, { "mkdir", "/dev/net", "0755", "root", "root" } },
	{ 62, { "symlink", "../tun", "/dev/net/tun" } },
	{ 65, { "setrlimit", "nice", "40", "40" } },
	{ 68, { "setrlimit", "nofile", "32768", "32768" } },
	{ 71, { "setrlimit", "memlock", "65536", "65536" } },
	{ 74, { "mkdir", "/linkerconfig/bootstrap", "0755" } },
	{ 75, { "mkdir", "/linkerconfig/default", "0755" } },
	{ 79, { "write", "/sys/module/dm_bufio/parameters/max_age_seconds", "86400" } },
	{ 83, { "write", "/sys/module/dm_verity/parameters/prefetch_cluster", "0" } },
	{ 87, { "write", "/linkerconfig/bootstrap/ld.config.txt", "#" } },
	{ 88, { "write", "/linkerconfig/default/ld.config.txt", "#" } },
	{ 89, { "chmod", "644", "/linkerconfig/bootstrap/ld.config.txt" } },
	{ 90, { "chmod", "644", "/linkerconfig/default/ld.config.txt" } },
	{ 93, { "mount", "none", "/linkerconfig/bootstrap", "/linkerconfig", "bind", "rec" } },
	{ 95, { "start", "ueventd" } },
	{ 98, { "mount", "tracefs", "tracefs", "/sys/kernel/tracing", "gid=3012" } },
	{ 103, { "exec_start", "apexd-bootstrap" } },
	{ 104, { "perform_apex_config", "--bootstrap" } },
};

#define TALIH_PASS2_FOLLOWUP_START \
	(ARRAY_SIZE(talih_pass2_builtins) + ARRAY_SIZE(talih_pass2_early_init))
#define TALIH_PASS2_SNAPUSERD_BRANCH	0x152c6cUL
#define TALIH_PASS2_TRADEIN_BRANCH	0x19ac60UL

enum talih_pass2_followup_builtin {
	TALIH_PASS2_CONNECT_SNAPUSERD = 0x8000,
	TALIH_PASS2_WAIT_COLDBOOT,
	TALIH_PASS2_TRADEIN,
	TALIH_PASS2_MMAP_RND,
	TALIH_PASS2_KEYCHORD,
	TALIH_PASS2_PRNG,
	TALIH_PASS2_BSSL32,
	TALIH_PASS2_BSSL64,
};

static const struct {
	unsigned long offset;
	const char *name;
} talih_pass2_followup_builtins[] = {
	{ 0x152c40UL, "ConnectEarlyStageSnapuserd" },
	{ 0x1530f0UL, "wait_for_coldboot_done" },
	{ 0x1531f0UL, "CheckTradeInModeStatus" },
	{ 0x185060UL, "SetMmapRndBits" },
	{ 0, "KeychordInit" },
};

enum talih_pass2_followup_phase {
	TALIH_PASS2_MAIN_EARLY,
	TALIH_PASS2_IMPORTS,
	TALIH_PASS2_INIT,
	TALIH_PASS2_MANAGER_INIT,
};

enum talih_pass2_import {
	TALIH_PASS2_ENVIRON,
	TALIH_PASS2_VENDOR_HW,
	TALIH_PASS2_VENDOR_USB,
	TALIH_PASS2_SYSTEM_PRNG,
	TALIH_PASS2_SYSTEM_CUST,
	TALIH_PASS2_SYSTEM_POWEROFF,
	TALIH_PASS2_VENDOR_BSSL,
	TALIH_PASS2_VENDOR_NET,
};

/* 文件身份固定；只采用实机 early-init 队列中的动作范围。 */
static const struct talih_pass2_rc_profile {
	const char *path;
	u32 size, crc;
	u16 first, last;
	bool vendor;
} talih_pass2_rc_profiles[] = {
	[TALIH_PASS2_ENVIRON] = { "/init.environ.rc", 621, 0x4116e4b7, 3, 12 },
	[TALIH_PASS2_VENDOR_HW] = {
		"/vendor/etc/init/hw/init.mt6771.rc", 34818, 0x41258973, 23, 28, true,
	},
	[TALIH_PASS2_VENDOR_USB] = {
		"/vendor/etc/init/hw/init.mt6771.usb.rc", 46372, 0x0a283b9b, 2, 2, true,
	},
	[TALIH_PASS2_SYSTEM_PRNG] = {
		"/system/etc/init/prng_seeder.rc", 307, 0x3d18e8c1, 6, 6,
	},
	[TALIH_PASS2_SYSTEM_CUST] = {
		"/system_ext/etc/init/init.miui.cust.rc", 1191, 0x40f21eef, 2, 2,
	},
	[TALIH_PASS2_SYSTEM_POWEROFF] = {
		"/system_ext/etc/init/mtk_usermodehelper.rc", 71, 0x5d892281, 2, 2,
	},
	[TALIH_PASS2_VENDOR_BSSL] = {
		"/vendor/etc/init/boringssl_self_test.rc", 751, 0x9085819c, 3, 5, true,
	},
	[TALIH_PASS2_VENDOR_NET] = {
		"/vendor/etc/init/networksetting.rc", 512, 0x7261bc5c, 3, 11, true,
	},
};

static const struct talih_pass2_ram_mount {
	u16 line;
	const char *type, *source, *target, *parent, *options;
	unsigned long flags;
} talih_pass2_ram_mounts[] = {
	{ 125, "tmpfs", "tmpfs", "/tmp", "/" },
	{ 290, "configfs", "none", "/config", "/", NULL,
	  MS_NODEV | MS_NOEXEC | MS_NOSUID },
	{ 296, "binder", "binder", "/dev/binderfs", "/dev", "stats=global" },
	{ 300, "fusectl", "none", "/sys/fs/fuse/connections", "/sys/fs/fuse" },
	{ 509, "bpf", "bpf", "/sys/fs/bpf", "/sys/fs", NULL,
	  MS_NODEV | MS_NOEXEC | MS_NOSUID },
	{ 568, "tmpfs", "tmpfs", "/mnt/vm", "/mnt", NULL,
	  MS_NODEV | MS_NOEXEC | MS_NOSUID },
};

#define TALIH_PASS2_MAIN_RC "/system/etc/init/hw/init.rc"

struct talih_pass2_probe {
	unsigned long offset;
	u32 insn;
	unsigned long pc;
	struct uprobe_consumer consumer;
};

static bool talih_pass2_policy_loaded;
static bool talih_pass2_second_attempted;
static struct mm_struct *talih_pass2_second_mm;
static unsigned long talih_pass2_init_bias;
static unsigned int talih_pass2_next_action;
static unsigned int talih_pass2_rc_errors;
static bool talih_pass2_action_active;
static unsigned long talih_pass2_action;
static unsigned long talih_pass2_command;
static unsigned long talih_pass2_action_sp, talih_pass2_original_command;
static unsigned long talih_pass2_result;
static u32 talih_pass2_followup_tag;
static bool talih_pass2_sdcard_eexist;
static bool talih_pass2_followup_result_seen;
static struct callback_head talih_pass2_check_work;
static struct callback_head talih_pass2_result_work;
static struct callback_head talih_pass2_return_work;

static struct inode *talih_pass2_init_inode;
static struct task_struct *talih_pass2_ueventd_task;
static struct mm_struct *talih_pass2_ueventd_mm;
static unsigned long talih_pass2_config_path;
static bool talih_pass2_config_ok;
static struct callback_head talih_pass2_config_work;
static struct callback_head talih_pass2_publish_work;
static DECLARE_COMPLETION(talih_pass2_ueventd_done);
static DECLARE_COMPLETION(talih_pass2_ueventd_parked);
static DECLARE_COMPLETION(talih_pass2_cold_boot_written);
static bool talih_pass2_ueventd_enabled;
static unsigned int talih_pass2_ueventd_phase;
static unsigned int talih_pass2_worker_forks;
static unsigned int talih_pass2_worker_reaps;
static int talih_pass2_ueventd_result;
static u32 talih_pass2_publish_result;
static const char talih_pass2_tracefs_path[] = "/sys/kernel/tracing";
static struct path talih_pass2_tracefs_target;
static bool talih_pass2_tracefs_used;
static bool talih_pass2_apexd_enabled;
static struct task_struct *talih_pass2_apexd_task;
static struct mm_struct *talih_pass2_apexd_mm;
static DECLARE_COMPLETION(talih_pass2_apexd_done);
static DECLARE_COMPLETION(talih_pass2_apexd_parked);
static unsigned int talih_pass2_apexd_phase;
static int talih_pass2_apexd_result;
static atomic_t talih_pass2_apexd_reported = ATOMIC_INIT(0);
static struct callback_head talih_pass2_apexd_work;
static unsigned long talih_pass2_apexd_sp;
static unsigned long talih_pass2_apexd_probe;
static unsigned long talih_pass2_apexd_loops;
static unsigned long talih_pass2_apexd_arg;
static struct path talih_pass2_loop_control;
static struct path talih_pass2_dm_control;
static u64 talih_pass2_loop_seen;
static unsigned int talih_pass2_loop_new;
static unsigned int talih_pass2_loop_old;
static unsigned int talih_pass2_dm_count;
static char talih_pass2_dm_name[DM_NAME_LEN];
static bool talih_pass2_dm_created;
static bool talih_pass2_dm_admin;
static unsigned long talih_pass2_dm_pos;
static unsigned long talih_pass2_dm_end;

static const struct {
	const char *file;
	const char *target;
	loff_t size;
	u64 payload;
} talih_pass2_apex_files[] = {
	{ "com.android.virt.apex", "com.android.virt@3", 95117312, 94883840 },
	{ "com.android.vndk.v30.apex", "com.android.vndk.v30@1", 114765824, 114651136 },
	{ "com.android.runtime.apex", "com.android.runtime@1", 12025856, 11915264 },
	{ "com.android.i18n.apex", "com.android.i18n@1", 41447424, 41320448 },
	{ "com.android.tzdata.apex", "com.android.tzdata@360499999", 946176, 856064 },
};

static struct path talih_pass2_apex_root;
static bool talih_pass2_apex_xml_window;
static bool talih_pass2_apex_xml_ok;
static bool talih_pass2_apex_reaped;
static struct path talih_pass2_apex_xml_output;
static const char talih_pass2_apex_xml_path[] = "/apex/apex-info-list.xml";
static bool talih_pass2_linker_enabled;
static unsigned long talih_pass2_linker_claimed;
static bool talih_pass2_linker_committed;
static bool talih_pass2_linker_reaped;
static int talih_pass2_linker_exit;
static struct task_struct *talih_pass2_linker_task;
static struct path talih_pass2_linker_root, talih_pass2_linker_exe;
#define TALIH_PASS2_LINKERCONFIG "/apex/com.android.runtime/bin/linkerconfig"
static unsigned int talih_pass2_followup_line;
static enum talih_pass2_followup_phase talih_pass2_followup_phase;
static u16 talih_pass2_phase_last, talih_pass2_import_last[ARRAY_SIZE(talih_pass2_rc_profiles)];
static unsigned long talih_pass2_import_verified;
static unsigned int talih_pass2_builtin_index;
static struct callback_head talih_pass2_shutdown_work, talih_pass2_core_reap_work;
static unsigned long talih_pass2_reap_service, talih_pass2_reap_info;
static bool talih_pass2_reap_from_wait;
static atomic_t talih_pass2_shutdown_requested = ATOMIC_INIT(0);
static struct callback_head talih_pass2_branch_work, talih_pass2_queue_work;
static unsigned long talih_pass2_queue_manager, talih_pass2_queue_first;
static unsigned int talih_pass2_queue_step;
static unsigned int talih_pass2_post_late_next;
static int talih_pass2_property_queue_reply;
static unsigned long talih_pass2_property_queue_sp, talih_pass2_property_queue_sret;
static bool talih_pass2_early_fs_bootprof_eacces;
static struct {
	struct path path;
	int open_result;
	int may_result;
	int lsm_result;
	unsigned int aux_seen;
	bool active;
	bool started;
	bool parent_seen;
	bool leaf_seen;
	bool may_seen;
	bool lsm_seen;
	bool veto;
	bool invalid;
} talih_pass2_early_fs_bootprof;
static bool talih_pass2_branch_seen, talih_pass2_branch_safe;
#define TALIH_PASS2_PRNG_PATH "/system/bin/prng_seeder"
static bool talih_pass2_prng_enabled;
static DECLARE_COMPLETION(talih_pass2_prng_exec);
static struct task_struct *talih_pass2_prng_task;
static struct path talih_pass2_prng_rng;
static struct path talih_pass2_bssl_root;
static unsigned int talih_pass2_bssl_pending;
#define TALIH_PASS2_BSSL_SYSTEM_FIRST 2
static const struct talih_pass2_bssl_image {
	const char *path, *interpreter, *domain;
	u32 size, crc;
	u16 line;
} talih_pass2_bssl_images[] = {
	{ "/vendor/bin/boringssl_self_test32", "/system/bin/linker",
	  "u:r:vendor_boringssl_self_test:s0", 3328, 0xc574ccbd, TALIH_PASS2_BSSL32 },
	{ "/vendor/bin/boringssl_self_test64", "/system/bin/linker64",
	  "u:r:vendor_boringssl_self_test:s0", 11312, 0x367522ec, TALIH_PASS2_BSSL64 },
	{ "/system/bin/boringssl_self_test32", "/system/bin/linker",
	  "u:r:boringssl_self_test:s0", 2780, 0x2a60a733,
	  TALIH_PASS2_TAIL_START + TALIH_PASS2_TAIL_SYSTEM_BSSL },
	{ "/system/bin/boringssl_self_test64", "/system/bin/linker64",
	  "u:r:boringssl_self_test:s0", 51144, 0x89369f92,
	  TALIH_PASS2_TAIL_START + TALIH_PASS2_TAIL_SYSTEM_BSSL + 1 },
};

static struct talih_pass2_bssl_state {
	struct task_struct *task;
	bool enabled, committed, reap_allowed, reaped;
	int status;
} talih_pass2_bssl_state[ARRAY_SIZE(talih_pass2_bssl_images)];

static int talih_pass2_bssl_index(unsigned int line)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(talih_pass2_bssl_images); i++)
		if (talih_pass2_bssl_images[i].line == line)
			return i;
	return -1;
}

enum talih_pass2_core_service {
	TALIH_PASS2_LOGD,
	TALIH_PASS2_LMKD,
	TALIH_PASS2_MANAGER,
	TALIH_PASS2_HWMANAGER,
	TALIH_PASS2_VNDMANAGER,
};

static const char talih_pass2_vnd_argv[] = "/vendor/bin/vndservicemanager\0/dev/vndbinder";

static const struct talih_pass2_core_image {
	const char *name, *path, *rc, *interpreter, *domain;
	u32 size, crc, rc_size, rc_crc;
	u16 line;
	const char *binder_name, *argv, *ready_name;
	u16 argv_size;
	u32 fs_magic;
	unsigned long thread_flags;
} talih_pass2_core_images[] = {
	[TALIH_PASS2_LOGD] = {
		"logd", "/system/bin/logd", "/system/etc/init/logd.rc",
		"/system/bin/linker64", "u:r:logd:s0", 832848, 0x086e6462, 1253, 0x2cbd9fb3, 552,
	},
	[TALIH_PASS2_LMKD] = {
		"lmkd", "/system/bin/lmkd", "/system/etc/init/lmkd.rc",
		"/system/bin/linker64", "u:r:lmkd:s0", 153776, 0x30c19f43, 2745, 0x97925c79, 559,
	},
	[TALIH_PASS2_MANAGER] = {
		"servicemanager", "/system/bin/servicemanager",
		"/system/etc/init/servicemanager.rc", "/system/bin/bootstrap/linker64",
		"u:r:servicemanager:s0", 120616, 0xf49b3ca3, 719, 0xef9b5956, 562,
		.binder_name = "binder",
		.ready_name = "servicemanager.ready",
		.thread_flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
				CLONE_THREAD | CLONE_SYSVSEM | CLONE_SETTLS |
				CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID,
	},
	[TALIH_PASS2_HWMANAGER] = {
		"hwservicemanager", "/system/system_ext/bin/hwservicemanager",
		"/system_ext/etc/init/hwservicemanager.rc", "/system/bin/bootstrap/linker64",
		"u:r:hwservicemanager:s0", 136600, 0xdffc30bd, 497, 0x655b367e, 563,
		.binder_name = "hwbinder",
	},
	[TALIH_PASS2_VNDMANAGER] = {
		"vndservicemanager", "/vendor/bin/vndservicemanager",
		"/vendor/etc/init/vndservicemanager.rc", "/system/bin/linker64",
		"u:r:vndservicemanager:s0", 54768, 0x0643bd90, 199, 0x8c577be6, 564,
		.binder_name = "vndbinder",
		.argv = talih_pass2_vnd_argv,
		.argv_size = sizeof(talih_pass2_vnd_argv),
		.fs_magic = EXT4_SUPER_MAGIC,
	},
};

static struct talih_pass2_core_state {
	struct task_struct *task;
	struct mm_struct *mm;
	struct path binder, access, property;
	const struct socket *property_sock;
	struct completion done;
	struct callback_head park;
	unsigned long clone_claimed, socket_claimed;
	unsigned int stderr_reports;
	int result;
	bool enabled, committed;
} talih_pass2_core_states[ARRAY_SIZE(talih_pass2_core_images)];
static struct talih_pass2_core_state * const talih_pass2_manager =
	&talih_pass2_core_states[TALIH_PASS2_MANAGER];
static struct path talih_pass2_binder_nodes[ARRAY_SIZE(talih_pass2_core_images)];
static struct path talih_pass2_service_kmsg;
static const char talih_pass2_property_socket_name[] = "/dev/socket/property_service";
static struct path talih_pass2_service_cgroup, talih_pass2_service_create;
static DECLARE_COMPLETION(talih_pass2_core_park);
static struct callback_head talih_pass2_manager_ready_work;
static bool talih_pass2_manager_ctx_registered, talih_pass2_manager_loop_entered;
static unsigned long talih_pass2_manager_ready_name, talih_pass2_manager_ready_value;
static int talih_pass2_manager_ready_result;
static enum talih_pass2_manager_step {
	TALIH_MANAGER_START,
	TALIH_MANAGER_ADDED,
	TALIH_MANAGER_BINDER_FD,
	TALIH_MANAGER_TIMER,
	TALIH_MANAGER_TIMER_ARMED,
	TALIH_MANAGER_TIMER_FD,
	TALIH_MANAGER_SETTING_READY,
	TALIH_MANAGER_READY_RETURNED,
	TALIH_MANAGER_POLLING,
} talih_pass2_manager_step;
static void talih_pass2_park_core(struct callback_head *work);
static void talih_pass2_finish_binder_core(unsigned int i, int result);
static void talih_pass2_finish_manager(int result);

static const struct talih_pass2_ram_mount *talih_pass2_followup_mount;
static struct path talih_pass2_mount_target, talih_pass2_restorecon_root;
static struct path talih_pass2_vm_root, talih_pass2_stune_root;
static struct path talih_pass2_sdcard_parent, talih_pass2_sdcard_original;
static struct inode *talih_pass2_sdcard_inode;
struct talih_pass2_meta_profile {
	const char *name, *parent;
	unsigned long magic;
	umode_t mode;
	bool pid1;
};

static const struct talih_pass2_meta_profile talih_pass2_lk_meta = {
	TALIH_PASS2_LK_ENV, "/proc", PROC_SUPER_MAGIC,
};
static const struct talih_pass2_meta_profile talih_pass2_items_meta = {
	"/dev/items", "/dev", TMPFS_MAGIC,
};
/* 保留实装第一阶段 init 收紧后的模式，不恢复 procfs 的创建默认值。 */
static const struct talih_pass2_meta_profile talih_pass2_cmdline_meta = {
	"/proc/cmdline", "/proc", PROC_SUPER_MAGIC, 0440,
};
static const struct talih_pass2_meta_profile talih_pass2_reserve_meta = {
	.name = TALIH_PASS2_RESERVE_NODE,
	.parent = "/sys",
	.magic = SYSFS_MAGIC,
	.pid1 = true,
};

static struct {
	struct task_struct *task;
	struct mm_struct *mm;
	const struct talih_pass2_meta_profile *profile;
	struct path root, node;
	u32 line;
	int cmdline_result;
	bool o_path, seen, cmdline_vetoed, cmdline_error_matched;
} talih_pass2_meta;
static unsigned int talih_pass2_tail_next, talih_pass2_camera_next, talih_pass2_init_end_next;
static unsigned int talih_pass2_late_next;
static bool talih_pass2_late_bootprof_eacces;
static struct {
	const struct talih_pass2_rc_command *entry;
	const char *name;
	struct path parent;
	bool compat, opened, negative, no_create, native_error;
	int result;
} talih_pass2_absent;
static struct {
	const struct talih_pass2_rc_command *entry;
	struct path root, node;
	bool present, seen;
} talih_pass2_trace_mode;
static int talih_pass2_tail_setprop_result;
static int talih_pass2_lockstate_reply;
static struct callback_head talih_pass2_lockstate_work;
static struct {
	unsigned long name, value, status;
	unsigned int index;
} talih_pass2_lockstate_wire;
static struct path talih_pass2_cust_path;
static bool talih_pass2_cust_erofs;
static bool talih_pass2_mount_used;
static bool talih_pass2_tmp_mounted, talih_pass2_config_mounted, talih_pass2_binder_mounted;
static bool talih_pass2_apex_isolating;
static struct path talih_pass2_apex_paths[ARRAY_SIZE(talih_pass2_apex_files)];
static dev_t talih_pass2_cold_loops[64];
static dev_t talih_pass2_loop_nodes[64];
static unsigned long talih_pass2_apex_devices;
static unsigned long talih_pass2_apex_packages;
static unsigned long talih_pass2_apex_verified;
static unsigned long talih_pass2_apex_aliased;

struct talih_pass2_apex_worker {
	struct task_struct *task;
	struct callback_head work;
	struct callback_head cleanup;
	unsigned long probe, sp, arg;
	struct path mount_path;
	struct path version_mount;
	struct path ra_path;
	dev_t dev;
	int index;
	unsigned int package;
	bool bound, geometry, block_size, avb, flushed, direct;
	bool mount_armed, mount_checked, mount_open, mounted, ra_done, admin;
	bool stopping;
	bool binding, alias_done;
};

static struct talih_pass2_apex_worker talih_pass2_apex_workers[ARRAY_SIZE(talih_pass2_apex_files)];

static struct talih_pass2_apex_worker *talih_pass2_current_apex_worker(void)
{
	unsigned int i;

	if (READ_ONCE(talih_pass2_apexd_phase) != 8)
		return NULL;
	for (i = 0; i < ARRAY_SIZE(talih_pass2_apex_workers); i++)
		if (READ_ONCE(talih_pass2_apex_workers[i].task) == current &&
		    !talih_pass2_apex_workers[i].stopping)
			return &talih_pass2_apex_workers[i];
	return NULL;
}

static bool talih_pass2_apexd_leader(void)
{
	return current == READ_ONCE(talih_pass2_apexd_task);
}

static void talih_pass2_ueventd_timeout(struct work_struct *work)
{
	pr_emerg("TALIH_PASS2_DIAG: early-init deadline, ueventd phase=%u forks=%u reaps=%u apexd phase=%u\n",
		 READ_ONCE(talih_pass2_ueventd_phase),
		 READ_ONCE(talih_pass2_worker_forks),
		 READ_ONCE(talih_pass2_worker_reaps),
		 READ_ONCE(talih_pass2_apexd_phase));
	talih_pass2_stop(-ETIMEDOUT);
}

static DECLARE_DELAYED_WORK(talih_pass2_ueventd_watchdog,
			    talih_pass2_ueventd_timeout);

void talih_pass2_note_policy_load(size_t size)
{
	if (talih_pass2_selinux_entered)
		talih_pass2_policy_loaded = size == TALIH_PASS2_POLICY_SIZE;
}

static bool talih_pass2_read_user(unsigned long addr, void *buf, size_t size)
{
	addr = untagged_addr(addr);
	return addr && addr <= TASK_SIZE - size &&
	       access_process_vm(current, addr, buf, size, 0) == size;
}

static bool talih_pass2_match_string(unsigned long addr, const char *expected)
{
	union {
		u64 words[3];
		u8 bytes[24];
	} str;
	size_t len = strlen(expected);
	char data[128];

	if (len >= sizeof(data) || !talih_pass2_read_user(addr, &str, sizeof(str)))
		return false;

	/* 供体 libc++ 字符串：短串在首字节后，长串为大小及带标签指针。 */
	if (!(str.bytes[0] & 1))
		return len <= 22 && (str.bytes[0] >> 1) == len &&
		       !memcmp(str.bytes + 1, expected, len + 1);

	return str.words[1] == len &&
	       talih_pass2_read_user(str.words[2], data, len + 1) &&
	       !memcmp(data, expected, len + 1);
}

static bool talih_pass2_match_rc(const struct talih_pass2_rc_command *entry,
				unsigned long action, unsigned long cmd,
				unsigned long begin, unsigned long end,
				const char *source)
{
	u32 line;
	unsigned int i;

	if (!talih_pass2_read_user(cmd + 0x50, &line, sizeof(line)) ||
	    line != entry->line ||
	    !talih_pass2_match_string(action + 0x58, source))
		return false;

	for (i = 0; i < ARRAY_SIZE(entry->args); i++, begin += 24) {
		if (!entry->args[i])
			return begin == end;
		if (end - begin < 24 ||
		    !talih_pass2_match_string(begin, entry->args[i]))
			return false;
	}
	return false;
}

static void __noreturn talih_pass2_stop_service(int status);

static int talih_pass2_prepare_apex_root(void)
{
	int ret;

	ret = kern_path("/apex", LOOKUP_DIRECTORY, &talih_pass2_apex_root);
	if (ret)
		return ret;
	talih_pass2_apex_isolating = true;
	ret = talih_pass2_apex_make_private(&talih_pass2_apex_root);
	talih_pass2_apex_isolating = false;
	if (ret) {
		path_put(&talih_pass2_apex_root);
		memset(&talih_pass2_apex_root, 0, sizeof(talih_pass2_apex_root));
	}
	return ret;
}

static int talih_pass2_prepare_linker(void)
{
	struct path dev;
	struct inode *inode;
	int ret;

	ret = kern_path("/linkerconfig", LOOKUP_DIRECTORY, &talih_pass2_linker_root);
	if (ret)
		return ret;
	ret = kern_path("/dev", LOOKUP_DIRECTORY, &dev);
	if (ret)
		goto out_root;
	inode = d_inode(talih_pass2_linker_root.dentry);
	if (inode->i_sb->s_magic != TMPFS_MAGIC || inode->i_sb == dev.dentry->d_sb ||
	    talih_pass2_linker_root.dentry != talih_pass2_linker_root.mnt->mnt_root ||
	    talih_pass2_linker_root.dentry->d_parent != inode->i_sb->s_root ||
	    strcmp(talih_pass2_linker_root.dentry->d_name.name, "bootstrap"))
		ret = -EXDEV;
	path_put(&dev);
	if (!ret)
		ret = kern_path(TALIH_PASS2_LINKERCONFIG, LOOKUP_FOLLOW, &talih_pass2_linker_exe);
	if (!ret) {
		inode = d_inode(talih_pass2_linker_exe.dentry);
		if (inode->i_sb->s_magic == EXT4_SUPER_MAGIC && S_ISREG(inode->i_mode) &&
		    __mnt_is_readonly(talih_pass2_linker_exe.mnt))
			return 0;
		path_put(&talih_pass2_linker_exe);
		ret = -EXDEV;
	}
out_root:
	path_put(&talih_pass2_linker_root);
	return ret;
}

static int talih_pass2_verify_rc(const char *path, u32 expected_size, u32 expected_crc)
{
	struct file *file;
	void *image = NULL;
	loff_t size;
	u32 crc;
	int ret;

	file = filp_open(path, O_RDONLY | O_NOFOLLOW, 0);
	if (IS_ERR(file))
		return PTR_ERR(file);
	if (!S_ISREG(file_inode(file)->i_mode) || !__mnt_is_readonly(file->f_path.mnt)) {
		fput(file);
		return -EXDEV;
	}
	ret = kernel_read_file(file, &image, &size, SZ_128K, READING_UNKNOWN);
	fput(file);
	if (ret)
		return ret;
	crc = crc32_le(~0U, image, size) ^ ~0U;
	vfree(image);
	pr_info("TALIH_PASS2_DIAG: rc profile %s bytes=%lld crc32=%08x\n", path, size, crc);
	return size == expected_size && crc == expected_crc ? 0 : -EBADMSG;
}

static int talih_pass2_arm_getcon(void);

static int talih_pass2_followup_ready(void)
{
	static const struct {
		const char *path;
		unsigned long magic;
	} targets[] = {
		{ "/dev", TMPFS_MAGIC },
		{ "/dev/cpuctl", CGROUP_SUPER_MAGIC },
		{ "/dev/blkio", CGROUP_SUPER_MAGIC },
		{ "/proc", PROC_SUPER_MAGIC },
	};
	unsigned int i;
	int ret;

	ret = talih_pass2_verify_rc(TALIH_PASS2_MAIN_RC, 76289, 0x9c8091a1);
	if (ret)
		return ret;

	for (i = 0; i < ARRAY_SIZE(targets); i++) {
		struct path path;
		bool match;

		ret = kern_path(targets[i].path, LOOKUP_DIRECTORY, &path);
		if (ret)
			return ret;
		match = path.dentry == path.mnt->mnt_root &&
			path.dentry->d_sb->s_magic == targets[i].magic;
		path_put(&path);
		if (!match)
			return -EXDEV;
	}
	return talih_pass2_arm_getcon();
}

static int talih_pass2_prepare_ram_mount(const struct talih_pass2_ram_mount *entry)
{
	struct path parent, target;
	int ret;

	ret = kern_path(entry->parent, LOOKUP_DIRECTORY, &parent);
	if (ret)
		return ret;
	ret = kern_path(entry->target, LOOKUP_DIRECTORY, &target);
	if (ret)
		goto out;
	if (target.mnt != parent.mnt || target.dentry->d_parent != parent.dentry ||
	    ((entry->line == 296 || entry->line == 568) &&
	     parent.dentry->d_sb->s_magic != TMPFS_MAGIC) ||
	    ((entry->line == 300 || entry->line == 509) &&
	     parent.dentry->d_sb->s_magic != SYSFS_MAGIC)) {
		path_put(&target);
		ret = -EXDEV;
		goto out;
	}
	talih_pass2_mount_target = target;
	talih_pass2_mount_used = false;
	talih_pass2_followup_mount = entry;
out:
	path_put(&parent);
	return ret;
}

static int talih_pass2_prepare_followup(u16 line)
{
	struct path path;
	struct inode *inode;
	unsigned int i;
	int ret;

	if ((line >= 126 && line <= 128 && !talih_pass2_tmp_mounted) ||
	    ((line == 291 || line == 292) && !talih_pass2_config_mounted) ||
	    ((line == 297 || (line >= 302 && line <= 308)) && !talih_pass2_binder_mounted))
		return -EXDEV;
	for (i = 0; i < ARRAY_SIZE(talih_pass2_ram_mounts); i++)
		if (talih_pass2_ram_mounts[i].line == line)
			return talih_pass2_prepare_ram_mount(&talih_pass2_ram_mounts[i]);

	if (line == 288) {
		ret = kern_path("/mnt", LOOKUP_DIRECTORY, &path);
		if (ret)
			return ret;
		if (path.dentry == path.mnt->mnt_root &&
		    path.dentry->d_sb->s_magic == TMPFS_MAGIC) {
			talih_pass2_restorecon_root = path;
			return 0;
		}
		path_put(&path);
		return -EXDEV;
	}

	if (line != 150 && line != 151)
		return 0;
	ret = kern_path("/dev/urandom", LOOKUP_FOLLOW, &path);
	if (ret)
		return ret;
	inode = d_inode(path.dentry);
	ret = S_ISCHR(inode->i_mode) && inode->i_rdev == MKDEV(1, 9) &&
	      inode->i_sb->s_magic == TMPFS_MAGIC ? 0 : -EXDEV;
	path_put(&path);
	return ret;
}

bool talih_pass2_restorecon_allowed(const struct dentry *dentry)
{
	if (task_pid_nr(current) != 1)
		return true;
	if (talih_pass2_followup_line == 569)
		return talih_pass2_action_active && dentry == talih_pass2_vm_root.dentry;
	if (talih_pass2_followup_line != 288)
		return true;
	return talih_pass2_action_active &&
	       dentry->d_sb == talih_pass2_restorecon_root.dentry->d_sb &&
	       is_subdir((struct dentry *)dentry, talih_pass2_restorecon_root.dentry);
}

static int talih_pass2_tradein_ready(void)
{
	struct path path;
	bool readonly;
	int ret;

	ret = kern_path("/metadata", LOOKUP_DIRECTORY, &path);
	if (ret)
		return ret;
	readonly = path.dentry == path.mnt->mnt_root &&
		   path.dentry->d_sb->s_magic == EXT4_SUPER_MAGIC &&
		   (path.dentry->d_sb->s_flags & SB_RDONLY) && __mnt_is_readonly(path.mnt);
	path_put(&path);
	if (!readonly)
		return -EXDEV;

	/* 只证明当次只读视图不可见，不修改或读取擦除标记。 */
	ret = kern_path("/metadata/tradeinmode/wipe", LOOKUP_FOLLOW, &path);
	if (!ret) {
		path_put(&path);
		return -EPERM;
	}
	return ret == -ENOENT ? 0 : ret;
}

static int talih_pass2_check_followup_builtin(u16 id, unsigned long action,
					     const unsigned long *command,
					     unsigned long begin, unsigned long end)
{
	unsigned int i = id - TALIH_PASS2_CONNECT_SNAPUSERD;
	unsigned long functor[3], invoke, bias = talih_pass2_init_bias;
	int ret = 0;

	if (i >= ARRAY_SIZE(talih_pass2_followup_builtins) || end - begin != 24 ||
	    !talih_pass2_match_string(action + 0x58, "<Builtin Action>") ||
	    !talih_pass2_match_string(begin, talih_pass2_followup_builtins[i].name) ||
	    !talih_pass2_read_user(command[0], functor, sizeof(functor)))
		return -ECANCELED;

	if (id == TALIH_PASS2_KEYCHORD) {
		if (functor[0] != bias + 0x359150UL ||
		    !untagged_addr(functor[1]) || untagged_addr(functor[1]) >= TASK_SIZE ||
		    !untagged_addr(functor[2]) || untagged_addr(functor[2]) >= TASK_SIZE ||
		    !talih_pass2_read_user(functor[0] + 0x30, &invoke, sizeof(invoke)) ||
		    invoke != bias + 0x1548e0UL)
			return -ECANCELED;
	} else if (functor[0] != bias + TALIH_PASS2_CGROUP_VTABLE ||
		   functor[1] != bias + talih_pass2_followup_builtins[i].offset ||
		   !talih_pass2_read_user(functor[0] + 0x30, &invoke, sizeof(invoke)) ||
		   invoke != bias + TALIH_PASS2_CGROUP_THUNK) {
		return -ECANCELED;
	}

	if (id == TALIH_PASS2_TRADEIN)
		ret = talih_pass2_tradein_ready();
	pr_info("TALIH_PASS2_DIAG: binder prefix builtin %s prerequisite=%d\n",
		talih_pass2_followup_builtins[i].name, ret);
	return ret;
}

static void talih_pass2_report_followup_source(unsigned long action, u32 line, u16 expected)
{
	unsigned long str[3];
	char buf[96];
	unsigned int len, i;
	const u8 *bytes = (const u8 *)str;

	if (!talih_pass2_read_user(action + 0x58, str, sizeof(str)))
		goto unreadable;
	if (bytes[0] & 1) {
		if (str[1] >= sizeof(buf))
			goto unreadable;
		len = str[1];
		if (!talih_pass2_read_user(str[2], buf, len))
			goto unreadable;
	} else {
		len = bytes[0] >> 1;
		if (len > 22)
			goto unreadable;
		memcpy(buf, bytes + 1, len);
	}
	for (i = 0; i < len; i++)
		if (buf[i] < ' ' || buf[i] > '~')
			buf[i] = '?';
	buf[len] = '\0';
	if (!expected)
		pr_info("TALIH_PASS2_DIAG: pending action source=%s first_line=%u\n", buf, line);
	else
		pr_emerg("TALIH_PASS2_DIAG: binder prefix rejected expected=%u source=%s line=%u\n",
			 expected, buf, line);
	return;

unreadable:
	if (expected)
		pr_emerg("TALIH_PASS2_DIAG: binder prefix rejected expected=%u line=%u source unreadable\n",
			 expected, line);
}

static int talih_pass2_prepare_prng(void)
{
	struct inode *inode;
	int ret;

	ret = kern_path("/dev/hw_random", LOOKUP_FOLLOW, &talih_pass2_prng_rng);
	if (ret)
		return ret;
	inode = d_inode(talih_pass2_prng_rng.dentry);
	if (!S_ISCHR(inode->i_mode) || inode->i_rdev != MKDEV(MISC_MAJOR, HWRNG_MINOR) ||
	    inode->i_sb->s_magic != TMPFS_MAGIC) {
		path_put(&talih_pass2_prng_rng);
		return -EXDEV;
	}
	/* 向唯一 PRNG 子进程发布已固定的熵源路径。 */
	smp_store_release(&talih_pass2_prng_enabled, true);
	return 0;
}

static int talih_pass2_pseudo_target(unsigned long arg, unsigned long magic)
{
	unsigned long str[3];
	struct path path;
	char name[128];
	const u8 *bytes = (const u8 *)str;
	unsigned int len;
	int ret;

	if (!talih_pass2_read_user(arg, str, sizeof(str)))
		return -EFAULT;
	if (bytes[0] & 1) {
		if (str[1] >= sizeof(name))
			return -EINVAL;
		len = str[1];
		if (!talih_pass2_read_user(str[2], name, len))
			return -EFAULT;
	} else {
		len = bytes[0] >> 1;
		if (len > 22)
			return -EINVAL;
		memcpy(name, bytes + 1, len);
	}
	if (!len || name[0] != '/' || memchr(name, '\0', len))
		return -EINVAL;
	name[len] = '\0';
	ret = kern_path(name, LOOKUP_FOLLOW, &path);
	if (ret == -ENOENT) {
		char *last = strrchr(name, '/');

		if (last == name)
			return -EXDEV;
		*last = '\0';
		ret = kern_path(name, LOOKUP_DIRECTORY, &path);
		if (ret == -ENOENT)
			return 0;
	}
	if (ret)
		return ret;
	ret = path.dentry->d_sb->s_magic == magic ? 0 : -EXDEV;
	path_put(&path);
	return ret;
}

static int talih_pass2_cust_target(void)
{
	struct path root, path;
	int ret;

	ret = kern_path("/", LOOKUP_DIRECTORY, &root);
	if (ret)
		return ret;
	if (!__mnt_is_readonly(root.mnt)) {
		ret = -EROFS;
		goto out;
	}
	ret = kern_path("/cust", LOOKUP_FOLLOW, &path);
	if (!ret) {
		if (path.mnt != root.mnt || path.dentry->d_parent != root.dentry)
			ret = -EXDEV;
		path_put(&path);
	} else if (ret == -ENOENT) {
		ret = 0;
	}
out:
	path_put(&root);
	return ret;
}

static int talih_pass2_prepare_bssl(unsigned int i)
{
	struct path *root = &talih_pass2_bssl_root;
	int ret;

	if (i >= ARRAY_SIZE(talih_pass2_bssl_images) || !talih_pass2_bssl_images[i].size ||
	    !talih_pass2_bssl_images[i].interpreter || !talih_pass2_bssl_images[i].domain)
		return -EOPNOTSUPP;
	if (i < TALIH_PASS2_BSSL_SYSTEM_FIRST && !root->dentry) {
		struct path dev;

		ret = kern_path("/dev", LOOKUP_DIRECTORY, &dev);
		if (ret)
			return ret;
		ret = kern_path("/dev/boringssl/selftest", LOOKUP_DIRECTORY, root);
		if (!ret && (root->mnt != dev.mnt || root->dentry->d_sb->s_magic != TMPFS_MAGIC ||
		    root->dentry->d_parent->d_parent != dev.dentry)) {
			path_put(root);
			ret = -EXDEV;
		}
		path_put(&dev);
		if (ret)
			return ret;
	}
	/* 发布单独的子进程入口；只为已验的 vendor 路径保留标记目录。 */
	smp_store_release(&talih_pass2_bssl_state[i].enabled, true);
	return 0;
}

static int talih_pass2_prepare_import(unsigned int id, u32 line,
				      unsigned long begin, unsigned long end, u16 *action)
{
	if (id == TALIH_PASS2_ENVIRON)
		return end - begin == 72 && talih_pass2_match_string(begin, "export") ? 0 : -EINVAL;
	if (id == TALIH_PASS2_SYSTEM_PRNG) {
		if (end - begin != 48 || !talih_pass2_match_string(begin, "start") ||
		    !talih_pass2_match_string(begin + 24, "prng_seeder") ||
		    READ_ONCE(talih_pass2_prng_enabled))
			return -EINVAL;
		*action = TALIH_PASS2_PRNG;
		return talih_pass2_prepare_prng();
	}
	if (id == TALIH_PASS2_SYSTEM_CUST)
		return talih_pass2_match_string(begin, "mkdir") ?
		       talih_pass2_cust_target() : -EINVAL;
	if (id == TALIH_PASS2_VENDOR_BSSL) {
		static const char * const names[] = {
			"boringssl_self_test32_vendor", "boringssl_self_test64_vendor",
		};
		unsigned int i = line == 5;

		if ((line != 3 && line != 5) || end - begin != 48 ||
		    !talih_pass2_match_string(begin, "exec_start") ||
		    !talih_pass2_match_string(begin + 24, names[i]))
			return -EINVAL;
		*action = TALIH_PASS2_BSSL32 + i;
		return talih_pass2_prepare_bssl(i);
	}
	if (id == TALIH_PASS2_VENDOR_HW && line == 27) {
		/* 保留常规 mount guard 的实际拒绝，不伪造 debugfs 已挂载。 */
		return talih_pass2_match_string(begin, "mount") ? 0 : -EINVAL;
	}
	if (id == TALIH_PASS2_VENDOR_HW && line == 28) {
		if (end - begin != 72 || !talih_pass2_match_string(begin, "chmod"))
			return -EINVAL;
		return talih_pass2_pseudo_target(begin + 48, SYSFS_MAGIC);
	}
	if (end - begin != 72 || !talih_pass2_match_string(begin, "write"))
		return -EINVAL;
	return talih_pass2_pseudo_target(begin + 24, id == TALIH_PASS2_VENDOR_USB ||
					(id == TALIH_PASS2_VENDOR_HW && line == 26) ?
					SYSFS_MAGIC : PROC_SUPER_MAGIC);
}

static int talih_pass2_check_import(unsigned long action, u32 line,
				    unsigned long begin, unsigned long end,
				    bool subcontext, u16 *id)
{
	unsigned int i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(talih_pass2_rc_profiles); i++) {
		const struct talih_pass2_rc_profile *profile = &talih_pass2_rc_profiles[i];

		if (line < profile->first || line > profile->last ||
		    (subcontext && !profile->vendor) ||
		    !talih_pass2_match_string(action + 0x58, profile->path))
			continue;
		if (line <= talih_pass2_import_last[i])
			return -ECANCELED;
		if (!test_bit(i, &talih_pass2_import_verified)) {
			ret = talih_pass2_verify_rc(profile->path, profile->size, profile->crc);
			if (ret)
				return ret;
			set_bit(i, &talih_pass2_import_verified);
		}
		ret = talih_pass2_prepare_import(i, line, begin, end, id);
		if (!ret) {
			talih_pass2_import_last[i] = line;
			pr_info("TALIH_PASS2_DIAG: native import %s:%u admitted subcontext=%d\n",
				profile->path, line, subcontext);
		}
		return ret;
	}
	return -ECANCELED;
}

static int talih_pass2_check_core_descriptors(unsigned int i)
{
	static const char * const names[] = {
		"/dev/socket/logd", "/dev/socket/logdr", "/dev/socket/logdw",
		"/dev/ylog_buffer", "/dev/socket/lmkd",
	};
	struct path path;
	unsigned int n;
	int ret;

	if (talih_pass2_core_images[i].binder_name)
		return 0;
	ret = kern_path("/dev/socket", LOOKUP_DIRECTORY, &path);
	if (ret)
		return ret;
	ret = path.mnt == talih_pass2_service_kmsg.mnt &&
	      path.dentry->d_parent == talih_pass2_service_kmsg.dentry->d_parent ? 0 : -EXDEV;
	path_put(&path);
	if (ret)
		return ret;
	for (n = i == TALIH_PASS2_LOGD ? 0 : 4; n < (i == TALIH_PASS2_LOGD ? 4 : 5); n++) {
		ret = kern_path(names[n], 0, &path);
		if (!ret) {
			path_put(&path);
			return -EEXIST;
		}
		if (ret != -ENOENT)
			return ret;
	}
	return 0;
}

#if defined(CONFIG_TRACEPOINTS) && defined(CONFIG_HAVE_SYSCALL_TRACEPOINTS)
#define TALIH_PASS2_MANAGER_SYSCALLS	24
static struct {
	long nr, result;
	unsigned long arg0;
	bool returned;
} talih_pass2_manager_syscalls[TALIH_PASS2_MANAGER_SYSCALLS];
static unsigned int talih_pass2_manager_syscalls_seen;

static int talih_pass2_current_binder(bool committed);
static bool talih_pass2_framework_committed(void);

static void talih_pass2_manager_sys_enter(void *data, struct pt_regs *regs, long id)
{
	unsigned int slot;

	if (talih_pass2_current_binder(true) < 0)
		return;
	slot = talih_pass2_manager_syscalls_seen++ % TALIH_PASS2_MANAGER_SYSCALLS;
	talih_pass2_manager_syscalls[slot].nr = id;
	switch (id) {
	case __NR_writev:
	case __NR_prctl:
	case __NR_socket:
	case __NR_connect:
	case __NR_clone:
	case __NR_epoll_ctl:
	case __NR_epoll_pwait:
	case __NR_timerfd_create:
	case __NR_timerfd_settime:
	case __NR_exit_group:
		talih_pass2_manager_syscalls[slot].arg0 = regs->orig_x0;
		break;
	default:
		talih_pass2_manager_syscalls[slot].arg0 = 0;
		break;
	}
	talih_pass2_manager_syscalls[slot].returned = false;
}

static void talih_pass2_manager_sys_exit(void *data, struct pt_regs *regs, long result)
{
	unsigned int slot;

	if (talih_pass2_current_binder(true) < 0 || !talih_pass2_manager_syscalls_seen)
		return;
	slot = (talih_pass2_manager_syscalls_seen - 1) % TALIH_PASS2_MANAGER_SYSCALLS;
	if (talih_pass2_manager_syscalls[slot].nr != syscall_get_nr(current, regs))
		return;
	talih_pass2_manager_syscalls[slot].result = result;
	talih_pass2_manager_syscalls[slot].returned = true;
	if (talih_pass2_manager_syscalls[slot].nr == __NR_clone)
		pr_info_ratelimited("TALIH_PASS2_DIAG: framework clone flags=%#lx result=%ld\n",
				    talih_pass2_manager_syscalls[slot].arg0, result);
	if (talih_pass2_manager_syscalls[slot].nr == __NR_epoll_pwait &&
	    talih_pass2_framework_committed() &&
	    READ_ONCE(talih_pass2_manager_step) == TALIH_MANAGER_POLLING) {
		int status = result > 0 ? talih_pass2_manager_ready_result : -ENODATA;

		pr_info_ratelimited("TALIH_PASS2_DIAG: framework epoll wait fd=%lu result=%ld\n",
				    talih_pass2_manager_syscalls[slot].arg0, result);
		if (result >= 0)
			talih_pass2_finish_manager(status);
	}
}

static int talih_pass2_arm_manager_trace(void)
{
	int ret;

	talih_pass2_manager_syscalls_seen = 0;
	ret = register_trace_sys_enter(talih_pass2_manager_sys_enter, NULL);
	if (ret)
		return ret;
	ret = register_trace_sys_exit(talih_pass2_manager_sys_exit, NULL);
	if (ret) {
		unregister_trace_sys_enter(talih_pass2_manager_sys_enter, NULL);
		tracepoint_synchronize_unregister();
	}
	return ret;
}

static void talih_pass2_finish_manager_trace(bool report)
{
	unsigned int first, seen, i;

	unregister_trace_sys_exit(talih_pass2_manager_sys_exit, NULL);
	unregister_trace_sys_enter(talih_pass2_manager_sys_enter, NULL);
	tracepoint_synchronize_unregister();
	if (!report)
		return;
	seen = talih_pass2_manager_syscalls_seen;
	first = seen - min_t(unsigned int, seen, TALIH_PASS2_MANAGER_SYSCALLS);
	pr_info("TALIH_PASS2_DIAG: framework syscalls seen=%u\n", seen);
	for (i = first; i < seen; i++) {
		unsigned int slot = i % TALIH_PASS2_MANAGER_SYSCALLS;
		bool returned = talih_pass2_manager_syscalls[slot].returned;

		pr_info("TALIH_PASS2_DIAG: framework syscall seq=%u nr=%ld arg0=%#lx returned=%d result=%ld\n",
			i, talih_pass2_manager_syscalls[slot].nr,
			talih_pass2_manager_syscalls[slot].arg0, returned,
			returned ? talih_pass2_manager_syscalls[slot].result : 0L);
	}
}
#else
static inline int talih_pass2_arm_manager_trace(void) { return 0; }
static inline void talih_pass2_finish_manager_trace(bool report) { }
#endif

static const char * const talih_pass2_config_names[] = {
	"/linkerconfig", "/linkerconfig/ld.config.txt",
};
static struct path talih_pass2_init_config[ARRAY_SIZE(talih_pass2_config_names)];

static void talih_pass2_report_config_view(bool manager)
{
	const char *owner = manager ? "manager" : "init";
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(talih_pass2_config_names); i++) {
		const char *name = talih_pass2_config_names[i];
		struct path *init = &talih_pass2_init_config[i];
		struct path path;
		struct kstat stat;
		int ret = kern_path(name, LOOKUP_FOLLOW, &path);

		if (ret) {
			pr_info("TALIH_PASS2_DIAG: framework config view owner=%s path=%s result=%d\n",
				owner, name, ret);
			continue;
		}
		ret = vfs_getattr(&path, &stat, STATX_TYPE | STATX_SIZE, AT_STATX_DONT_SYNC);
		pr_info("TALIH_PASS2_DIAG: framework config view owner=%s path=%s fs=%s getattr=%d root=%pd\n",
			owner, name, path.dentry->d_sb->s_type->name, ret, path.mnt->mnt_root);
		if (!manager) {
			*init = path;
			continue;
		}
		if (init->dentry)
			pr_info("TALIH_PASS2_DIAG: framework config compare path=%s sb=%d root=%d node=%d mount=%d\n",
				name, path.mnt->mnt_sb == init->mnt->mnt_sb,
				path.mnt->mnt_root == init->mnt->mnt_root,
				path.dentry == init->dentry, path.mnt == init->mnt);
		path_put(&path);
	}
}

static int talih_pass2_prepare_core(u32 line, unsigned long begin, unsigned long end)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(talih_pass2_core_images); i++) {
		const struct talih_pass2_core_image *image = &talih_pass2_core_images[i];
		struct talih_pass2_core_state *state = &talih_pass2_core_states[i];
		int ret;

		if (line != image->line)
			continue;
		if (end - begin != 48 || !talih_pass2_match_string(begin, "start") ||
		    !talih_pass2_match_string(begin + 24, image->name) || READ_ONCE(state->enabled))
			return -ECANCELED;
		ret = talih_pass2_verify_rc(image->rc, image->rc_size, image->rc_crc);
		if (!ret)
			ret = talih_pass2_check_core_descriptors(i);
		if (!ret && image->binder_name) {
			if (i == TALIH_PASS2_MANAGER)
				talih_pass2_report_config_view(false);
			ret = talih_pass2_arm_manager_trace();
		}
		if (ret)
			return ret;
		init_completion(&state->done);
		init_task_work(&state->park, talih_pass2_park_core);
		/* 向该次原生 start 的子任务发布已核对的服务窗口。 */
		smp_store_release(&state->enabled, true);
		return 0;
	}
	return talih_pass2_match_string(begin, "start") ? -ECANCELED :
	       talih_pass2_prepare_followup(line);
}

static int talih_pass2_check_init_child(const char *name, const char *parent_name,
					unsigned long magic, umode_t type)
{
	struct path parent, path;
	int ret = kern_path(parent_name, LOOKUP_DIRECTORY, &parent);

	if (ret)
		return ret;
	if (parent.dentry->d_sb->s_magic != magic || __mnt_is_readonly(parent.mnt)) {
		ret = -EXDEV;
		goto out;
	}
	ret = kern_path(name, 0, &path);
	if (!type && ret == -ENOENT)
		ret = 0;
	else if (!ret) {
		if (!type)
			ret = -EEXIST;
		else if (path.mnt != parent.mnt || path.dentry->d_parent != parent.dentry ||
			 (d_inode(path.dentry)->i_mode & S_IFMT) != type)
			ret = -EXDEV;
		path_put(&path);
	}
out:
	path_put(&parent);
	return ret;
}

#define TALIH_PASS2_STUNE_PATH "/dev/stune"

static bool talih_pass2_is_stune_root(const struct path *path)
{
#if defined(CONFIG_CGROUPS) && defined(CONFIG_SCHED_TUNE)
	const unsigned int flags = MNT_NOSUID | MNT_NODEV | MNT_NOEXEC;
	struct super_block *sb = path->dentry->d_sb;
	struct kernfs_root *root;
	struct cgroup *cgrp;

	if (sb->s_magic != CGROUP_SUPER_MAGIC || path->dentry != path->mnt->mnt_root ||
	    path->dentry != sb->s_root || (path->mnt->mnt_flags & flags) != flags ||
	    __mnt_is_readonly(path->mnt))
		return false;
	root = kernfs_root_from_sb(sb);
	cgrp = root->kn->priv;
	return READ_ONCE(cgrp->root->subsys_mask) == BIT(schedtune_cgrp_id);
#else
	return false;
#endif
}

static int talih_pass2_create_stune(const struct path *dev)
{
	struct path parent, target;
	struct dentry *dentry;
	umode_t mode = 0755 & ~current_umask();
	int ret;

	dentry = kern_path_create(AT_FDCWD, TALIH_PASS2_STUNE_PATH, &parent, LOOKUP_DIRECTORY);
	if (IS_ERR(dentry))
		return PTR_ERR(dentry);
	ret = -EXDEV;
	if (path_equal(&parent, dev) && dentry->d_parent == dev->dentry) {
		ret = security_path_mkdir(&parent, dentry, mode);
		if (!ret)
			ret = vfs_mkdir2(parent.mnt, d_inode(parent.dentry), dentry, mode);
	}
	if (!ret) {
		target.mnt = parent.mnt;
		target.dentry = dentry;
		path_get(&target);
	}
	done_path_create(&parent, dentry);
	pr_info("TALIH_PASS2_DIAG: stune mkdir=%d\n", ret);
	if (!ret) {
		ret = talih_pass2_mount_stune(&target);
		pr_info("TALIH_PASS2_DIAG: stune cgroup mount=%d\n", ret);
		path_put(&target);
	}
	return ret;
}

/* 仅本诊断底座补足旧 vendor 的真实控制器；不替换 A16 的 cgroup 配置。 */
static int talih_pass2_setup_stune(void)
{
	struct path dev, stune;
	int ret;

	if (!IS_ENABLED(CONFIG_CGROUPS) || !IS_ENABLED(CONFIG_SCHED_TUNE))
		return -EOPNOTSUPP;
	ret = kern_path("/dev", LOOKUP_DIRECTORY, &dev);
	if (ret)
		return ret;
	if (dev.dentry != dev.mnt->mnt_root || dev.dentry->d_sb->s_magic != TMPFS_MAGIC ||
	    __mnt_is_readonly(dev.mnt)) {
		ret = -EXDEV;
		goto out;
	}
	ret = kern_path(TALIH_PASS2_STUNE_PATH, 0, &stune);
	if (ret == -ENOENT) {
		ret = talih_pass2_create_stune(&dev);
		if (!ret)
			ret = kern_path(TALIH_PASS2_STUNE_PATH, 0, &stune);
	}
	if (!ret) {
		if (stune.mnt == dev.mnt || !talih_pass2_is_stune_root(&stune)) {
			path_put(&stune);
			ret = -EXDEV;
		} else {
			talih_pass2_stune_root = stune;
		}
	}
out:
	path_put(&dev);
	return ret;
}

static int talih_pass2_check_stune_root(void)
{
	struct path path;
	int ret = kern_path(TALIH_PASS2_STUNE_PATH, 0, &path);

	if (!ret) {
		if (!path_equal(&path, &talih_pass2_stune_root) ||
		    !talih_pass2_is_stune_root(&path))
			ret = -EXDEV;
		path_put(&path);
	}
	return ret;
}

static int talih_pass2_verify_stune_io(void)
{
	struct path group, tasks;
	struct inode *inode;
	int ret;

	ret = talih_pass2_check_stune_root();
	if (ret)
		return ret;
	ret = kern_path("/dev/stune/io", 0, &group);
	if (ret)
		return ret;
	inode = d_inode(group.dentry);
	if (group.mnt != talih_pass2_stune_root.mnt ||
	    group.dentry->d_parent != talih_pass2_stune_root.dentry ||
	    !S_ISDIR(inode->i_mode) || i_uid_read(inode) != 1000 || i_gid_read(inode) != 1000) {
		ret = -EXDEV;
		goto out;
	}
	ret = kern_path("/dev/stune/io/tasks", 0, &tasks);
	if (!ret) {
		inode = d_inode(tasks.dentry);
		if (tasks.mnt != group.mnt || tasks.dentry->d_parent != group.dentry ||
		    !S_ISREG(inode->i_mode) || (inode->i_mode & S_IALLUGO) != 0666 ||
		    i_uid_read(inode) != 1000 || i_gid_read(inode) != 1000)
			ret = -EXDEV;
		path_put(&tasks);
	}
out:
	path_put(&group);
	return ret;
}

static int talih_pass2_prepare_vm(u32 line)
{
	struct path path;
	int ret;

	if (line == 567)
		return talih_pass2_check_init_child("/mnt/vm", "/mnt", TMPFS_MAGIC, 0);
	if (line == 568)
		return talih_pass2_prepare_followup(line);
	ret = kern_path("/mnt/vm", LOOKUP_DIRECTORY, &path);
	if (ret)
		return ret;
	if (!path_equal(&path, &talih_pass2_vm_root))
		ret = -EXDEV;
	path_put(&path);
	if (ret || line != 572)
		return ret;
	return talih_pass2_check_init_child("/mnt/vm/early", "/mnt/vm", TMPFS_MAGIC, 0);
}

static int talih_pass2_get_tail_mnt(struct path *mnt)
{
	int ret = kern_path("/mnt", LOOKUP_DIRECTORY, mnt);

	if (!ret && (mnt->dentry != mnt->mnt->mnt_root ||
		     mnt->dentry->d_sb->s_magic != TMPFS_MAGIC || __mnt_is_readonly(mnt->mnt))) {
		path_put(mnt);
		ret = -EXDEV;
	}
	return ret;
}

static int talih_pass2_lookup_mnt_child(const struct path *mnt, const char *name,
				       umode_t type, struct path *child)
{
	int ret = kern_path(name, 0, child);

	if (!ret && (child->mnt != mnt->mnt || child->dentry->d_parent != mnt->dentry ||
		     (d_inode(child->dentry)->i_mode & S_IFMT) != type)) {
		path_put(child);
		ret = -EXDEV;
	}
	return ret;
}

/* 只观察原生成功创建及其内核参数，不读取既有链接的内容。 */
void talih_pass2_note_sdcard_create(const struct path *parent, struct dentry *link,
				   const char *target)
{
	struct inode *inode;

	if (task_pid_nr(current) != 1 || current->mm != READ_ONCE(talih_pass2_second_mm) ||
	    !talih_pass2_action_active || talih_pass2_followup_line != 349 ||
	    talih_pass2_sdcard_inode || !path_equal(parent, &talih_pass2_sdcard_parent) ||
	    link->d_parent != parent->dentry || strcmp(link->d_name.name, "sdcard") ||
	    strcmp(target, TALIH_PASS2_SDCARD_TARGET))
		return;
	inode = d_inode(link);
	if (!inode || !S_ISLNK(inode->i_mode) || inode->i_sb != parent->dentry->d_sb)
		return;
	talih_pass2_sdcard_original.mnt = parent->mnt;
	talih_pass2_sdcard_original.dentry = link;
	path_get(&talih_pass2_sdcard_original);
	ihold(inode);
	talih_pass2_sdcard_inode = inode;
}

static int talih_pass2_verify_sdcard(void)
{
	struct path link;
	int ret;

	if (!talih_pass2_sdcard_inode)
		return -ENODATA;
	ret = talih_pass2_lookup_mnt_child(&talih_pass2_sdcard_parent,
					 TALIH_PASS2_SDCARD_PATH, S_IFLNK, &link);
	if (!ret) {
		if (!path_equal(&link, &talih_pass2_sdcard_original) ||
		    d_inode(link.dentry) != talih_pass2_sdcard_inode)
			ret = -EXDEV;
		path_put(&link);
	}
	return ret;
}

static int talih_pass2_finish_sdcard(bool verify)
{
	bool recorded = talih_pass2_sdcard_inode != NULL;
	int ret = verify ? talih_pass2_verify_sdcard() : -EIO;

	if (recorded) {
		path_put(&talih_pass2_sdcard_original);
		iput(talih_pass2_sdcard_inode);
		talih_pass2_sdcard_inode = NULL;
	}
	path_put(&talih_pass2_sdcard_parent);
	pr_info("TALIH_PASS2_DIAG: sdcard link boundary recorded=%d result=%d\n", recorded, ret);
	return ret;
}

static int talih_pass2_verify_cd_rom(void)
{
	struct path mnt, dir;
	int ret = talih_pass2_get_tail_mnt(&mnt);

	if (ret)
		return ret;
	ret = talih_pass2_lookup_mnt_child(&mnt, "/mnt/cd-rom", S_IFDIR, &dir);
	if (!ret) {
		struct inode *inode = d_inode(dir.dentry);

		if (i_uid_read(inode) != 1000 || i_gid_read(inode) != 1000 ||
		    (inode->i_mode & S_IALLUGO))
			ret = -EXDEV;
		path_put(&dir);
	}
	path_put(&mnt);
	return ret;
}

static bool talih_pass2_is_proc_root(const struct path *path)
{
	return path->dentry == path->mnt->mnt_root &&
	       path->dentry->d_sb->s_magic == PROC_SUPER_MAGIC;
}

static bool talih_pass2_meta_mode(const struct path *path, umode_t mode)
{
	umode_t actual = READ_ONCE(d_inode(path->dentry)->i_mode);

	return S_ISREG(actual) && (actual & S_IALLUGO) == mode;
}

static int talih_pass2_check_reserve_ancestry(const struct path *root)
{
	struct path kernel, parent;
	int ret = kern_path("/sys/kernel", 0, &kernel);

	if (ret)
		return ret;
	ret = -EXDEV;
	if (kernel.mnt != root->mnt || kernel.dentry->d_parent != root->dentry ||
	    !d_is_dir(kernel.dentry))
		goto out;
	ret = kern_path("/sys/kernel/reserve_pool", 0, &parent);
	if (ret == -ENOENT) {
		ret = 0;
	} else if (!ret) {
		if (parent.mnt != root->mnt || parent.dentry->d_parent != kernel.dentry ||
		    !d_is_dir(parent.dentry))
			ret = -EXDEV;
		path_put(&parent);
	}
out:
	path_put(&kernel);
	return ret;
}

static int talih_pass2_pin_meta(const struct talih_pass2_meta_profile *profile)
{
	struct path *root = &talih_pass2_meta.root;
	struct path *node = &talih_pass2_meta.node;
	int ret = kern_path(profile->parent, LOOKUP_DIRECTORY, root);

	if (ret)
		return ret;
	ret = -EXDEV;
	if (root->dentry != root->mnt->mnt_root || root->dentry->d_sb->s_magic != profile->magic)
		goto out_root;
	if (profile == &talih_pass2_reserve_meta) {
		ret = talih_pass2_check_reserve_ancestry(root);
		if (ret)
			goto out_root;
	}
	ret = kern_path(profile->name, 0, node);
	pr_info("TALIH_PASS2_DIAG: %s boundary PID1 lookup=%d\n", kbasename(profile->name), ret);
	if (ret == -ENOENT && !profile->mode)
		return 0;
	if (ret)
		goto out_root;
	if (profile->mode) {
		umode_t mode = READ_ONCE(d_inode(node->dentry)->i_mode);
		bool same_mount = node->mnt == root->mnt;
		bool same_parent = node->dentry->d_parent == root->dentry;

		pr_info("TALIH_PASS2_DIAG: %s PID1 target mode=%#o same_mount=%d same_parent=%d\n",
			kbasename(profile->name), mode, same_mount, same_parent);
		if (same_mount && same_parent && S_ISREG(mode) &&
		    (mode & S_IALLUGO) == profile->mode)
			return 0;
	}
	path_put(node);
	ret = profile->mode ? -EXDEV : -EEXIST;
out_root:
	path_put(root);
	return ret;
}

static struct task_struct *talih_pass2_vendor_task(unsigned long action)
{
	static const char domain[] = "u:r:vendor_init:s0";
	struct task_struct *task;
	unsigned long subcontext;
	char *ctx;
	u32 sid, len;
	pid_t pid;
	int ret;

	if (!talih_pass2_read_user(action + 0x50, &subcontext, sizeof(subcontext)))
		return ERR_PTR(-EFAULT);
	subcontext = untagged_addr(subcontext);
	/* 实装 Subcontext::Fork 在 +0x60 保存原生子进程 PID。 */
	if (!subcontext || subcontext > TASK_SIZE - 0x68 ||
	    !talih_pass2_match_string(subcontext + 0x48, domain) ||
	    !talih_pass2_read_user(subcontext + 0x60, &pid, sizeof(pid)) || pid <= 1)
		return ERR_PTR(-EINVAL);

	rcu_read_lock();
	task = find_task_by_vpid(pid);
	if (task && rcu_dereference(task->real_parent) == current)
		get_task_struct(task);
	else
		task = NULL;
	rcu_read_unlock();
	if (!task)
		return ERR_PTR(-ESRCH);

	security_task_getsecid(task, &sid);
	ret = security_secid_to_secctx(sid, &ctx, &len);
	if (!ret) {
		if ((len != sizeof(domain) && len != sizeof(domain) - 1) ||
		    memcmp(ctx, domain, len))
			ret = -EACCES;
		security_release_secctx(ctx, len);
	}
	if (ret) {
		put_task_struct(task);
		return ERR_PTR(ret);
	}
	return task;
}

static int talih_pass2_bind_vendor_init(unsigned long action, struct task_struct **taskp,
					struct mm_struct **mmp)
{
	struct task_struct *task;
	struct mm_struct *mm;
	struct file *exe;
	int ret;

	task = talih_pass2_vendor_task(action);
	if (IS_ERR(task))
		return PTR_ERR(task);
	mm = get_task_mm(task);
	if (!mm) {
		ret = -ESRCH;
		goto out_task;
	}
	exe = get_mm_exe_file(mm);
	ret = !exe || file_inode(exe) != talih_pass2_init_inode ||
	      mm == talih_pass2_second_mm ? -ENOEXEC : 0;
	if (exe)
		fput(exe);
	if (ret) {
		mmput(mm);
		goto out_task;
	}
	*taskp = task;
	*mmp = mm;
	return 0;

out_task:
	put_task_struct(task);
	return ret;
}

static int talih_pass2_prepare_meta(unsigned long action, u32 line, bool o_path,
				   const struct talih_pass2_meta_profile *profile)
{
	struct task_struct *task;
	struct mm_struct *mm;
	int ret;

	if (READ_ONCE(talih_pass2_meta.task) || task_pid_nr(current) != 1)
		return -EBUSY;
	if (profile->pid1) {
		if (!current->mm || current->mm != READ_ONCE(talih_pass2_second_mm))
			return -ENOEXEC;
		mm = get_task_mm(current);
		if (!mm)
			return -ESRCH;
		task = current;
		get_task_struct(task);
	} else {
		ret = talih_pass2_bind_vendor_init(action, &task, &mm);
		if (ret)
			return ret;
	}
	ret = talih_pass2_pin_meta(profile);
	if (ret) {
		mmput(mm);
		put_task_struct(task);
		return ret;
	}

	talih_pass2_meta.mm = mm;
	talih_pass2_meta.profile = profile;
	talih_pass2_meta.line = line;
	talih_pass2_meta.o_path = o_path;
	talih_pass2_meta.seen = false;
	talih_pass2_meta.cmdline_result = -EINPROGRESS;
	talih_pass2_meta.cmdline_vetoed = false;
	talih_pass2_meta.cmdline_error_matched = false;
	/* 先固定身份和父对象，再向实际查找发布窗口。 */
	smp_store_release(&talih_pass2_meta.task, task);
	return 0;
}

static const struct talih_pass2_meta_profile *talih_pass2_meta_match(const char *name)
{
	const struct talih_pass2_meta_profile *profile;

	if (!name)
		return NULL;
	/* 等准备阶段发布完整 profile，再匹配当前命令的名字。 */
	if (!smp_load_acquire(&talih_pass2_meta.task))
		return NULL;
	profile = READ_ONCE(talih_pass2_meta.profile);
	return strcmp(name, profile->name) ? NULL : profile;
}

static bool talih_pass2_trace_match(const char *name)
{
	const struct talih_pass2_rc_command *entry;

	/* 等准备阶段发布已固定的 tracefs 对象。 */
	entry = smp_load_acquire(&talih_pass2_trace_mode.entry);
	return entry && name && task_pid_nr(current) == 1 &&
	       current->mm == READ_ONCE(talih_pass2_second_mm) && !strcmp(name, entry->args[2]);
}

static int talih_pass2_trace_lookup(struct path *path, int result, bool o_path)
{
	bool bound = task_pid_nr(current) == 1 &&
		     current->mm == READ_ONCE(talih_pass2_second_mm) && o_path;
	bool present = READ_ONCE(talih_pass2_trace_mode.present);

	if (!result) {
		if (!bound || !present || !path_equal(path, &talih_pass2_trace_mode.node)) {
			path_put(path);
			return -EPERM;
		}
	} else if (!bound || present || result != -ENOENT) {
		return result;
	}
	/* 只认原生、无跟随的 O_PATH 查找；不把预查找当成回执。 */
	smp_store_release(&talih_pass2_trace_mode.seen, true);
	return result;
}

bool talih_pass2_meta_window(const char *name)
{
	return talih_pass2_meta_match(name) || talih_pass2_trace_match(name);
}

int talih_pass2_check_meta_lookup(const char *name, struct path *path, int result, bool o_path)
{
	const struct talih_pass2_meta_profile *profile = talih_pass2_meta_match(name);
	struct path root;
	bool bound;
	int ret;

	if (talih_pass2_trace_match(name))
		return talih_pass2_trace_lookup(path, result, o_path);
	if (!profile)
		return result;
	bound = current == READ_ONCE(talih_pass2_meta.task) &&
		current->mm == talih_pass2_meta.mm && o_path == talih_pass2_meta.o_path;
	if (!result) {
		if (!profile->mode || !bound || path->dentry != talih_pass2_meta.node.dentry ||
		    path->mnt->mnt_root != talih_pass2_meta.root.dentry ||
		    !talih_pass2_meta_mode(path, profile->mode)) {
			path_put(path);
			pr_info("TALIH_PASS2_DIAG: %s target refused before open or setattr\n",
				kbasename(name));
			return -EPERM;
		}
	} else {
		if (profile->mode || result != -ENOENT || !bound)
			return result;
		ret = kern_path(profile->parent, LOOKUP_DIRECTORY, &root);
		if (ret)
			return ret == -ENOENT ? -EXDEV : ret;
		if (root.dentry != root.mnt->mnt_root ||
		    root.dentry != talih_pass2_meta.root.dentry)
			ret = -EXDEV;
		if (!ret && profile == &talih_pass2_reserve_meta) {
			ret = root.mnt == talih_pass2_meta.root.mnt ?
			      talih_pass2_check_reserve_ancestry(&root) : -EXDEV;
		}
		path_put(&root);
		if (ret)
			return ret;
	}
	/* 只在已绑定任务的实际查找满足分支条件后发布回执。 */
	smp_store_release(&talih_pass2_meta.seen, true);
	pr_info("TALIH_PASS2_DIAG: %s native %s line=%u pid=%d opath=%d result=%d\n",
		kbasename(name), profile->mode ? "target" : "miss", talih_pass2_meta.line,
		task_pid_nr(current), o_path, result);
	return result;
}

int talih_pass2_guard_cmdline_attr(const struct vfsmount *mnt, struct dentry *dentry,
				  const struct iattr *attr, int result)
{
	/* 与准备阶段配对；窗口外不介入 procfs 权限调整。 */
	struct task_struct *task = smp_load_acquire(&talih_pass2_meta.task);
	bool vetoed = !result;
	int error = result ?: -EPERM;

	if (!task || READ_ONCE(talih_pass2_meta.profile) != &talih_pass2_cmdline_meta ||
	    dentry != READ_ONCE(talih_pass2_meta.node.dentry))
		return result;
	if (current != task || current->mm != talih_pass2_meta.mm || !mnt ||
	    mnt->mnt_root != talih_pass2_meta.root.dentry ||
	    attr->ia_valid != (ATTR_MODE | ATTR_CTIME) || attr->ia_mode != (S_IFREG | 0444) ||
	    !talih_pass2_meta_mode(&talih_pass2_meta.node, talih_pass2_cmdline_meta.mode))
		return error;
	/* 只认先经过原生 O_PATH 查找的请求。 */
	if (!smp_load_acquire(&talih_pass2_meta.seen))
		return error;
	if (READ_ONCE(talih_pass2_meta.cmdline_result) != -EINPROGRESS)
		error = -EALREADY;
	WRITE_ONCE(talih_pass2_meta.cmdline_vetoed, vetoed);
	/* 在修改 inode 前交付检查结果，拒绝增加其他用户的读权限。 */
	smp_store_release(&talih_pass2_meta.cmdline_result, error);
	pr_info("TALIH_PASS2_DIAG: cmdline setattr check pid=%d lsm=%d veto=%d result=%d\n",
		task_pid_nr(current), result, vetoed, error);
	return result ?: -EPERM;
}

static int talih_pass2_finish_meta(u32 line, u32 tag)
{
	const struct talih_pass2_meta_profile *profile = talih_pass2_meta.profile;
	bool cmdline = profile == &talih_pass2_cmdline_meta;
	/* 与子进程记录的原生查找回执配对。 */
	bool seen = smp_load_acquire(&talih_pass2_meta.seen);
	int ret = -EIO;

	if (line == talih_pass2_meta.line && seen &&
	    (cmdline ? tag == 1 && talih_pass2_meta.cmdline_error_matched : !tag)) {
		ret = 0;
		if (profile->mode && !talih_pass2_meta_mode(&talih_pass2_meta.node, profile->mode))
			ret = -EXDEV;
	}
	if (cmdline)
		pr_info("TALIH_PASS2_DIAG: cmdline protected boundary seen=%d setattr=%d veto=%d result=%d\n",
			seen, READ_ONCE(talih_pass2_meta.cmdline_result),
			READ_ONCE(talih_pass2_meta.cmdline_vetoed), ret);
	else
		pr_info("TALIH_PASS2_DIAG: %s absence boundary line=%u seen=%d result=%d\n",
			kbasename(profile->name), line, seen, ret);
	if (!ret) {
		struct task_struct *task = READ_ONCE(talih_pass2_meta.task);

		WRITE_ONCE(talih_pass2_meta.task, NULL);
		if (profile->mode)
			path_put(&talih_pass2_meta.node);
		path_put(&talih_pass2_meta.root);
		mmput(talih_pass2_meta.mm);
		put_task_struct(task);
	}
	return ret;
}

static const char *talih_pass2_tail_source(unsigned int i)
{
	if (!i)
		return TALIH_PASS2_INIT_USB_RC;
	if (i == TALIH_PASS2_TAIL_SYSTEM_AEE)
		return TALIH_PASS2_SYSTEM_AEE_RC;
	if (i == TALIH_PASS2_TAIL_VENDOR_AEE)
		return TALIH_PASS2_VENDOR_AEE_RC;
	if (i >= TALIH_PASS2_TAIL_HYPSYS)
		return TALIH_PASS2_HYPSYS_RC;
	if (i >= TALIH_PASS2_TAIL_PERFETTO)
		return TALIH_PASS2_PERFETTO_RC;
	if (i == TALIH_PASS2_TAIL_AUDIO)
		return TALIH_PASS2_AUDIO_RC;
	if (i >= TALIH_PASS2_TAIL_SYSTEM_BSSL)
		return TALIH_PASS2_SYSTEM_BSSL_RC;
	if (i >= TALIH_PASS2_TAIL_ITEMS_FIRST)
		return TALIH_PASS2_ITEMS_RC;
	if (i >= TALIH_PASS2_TAIL_PROJECT_FIRST)
		return TALIH_PASS2_PROJECT_RC;
	return talih_pass2_rc_profiles[TALIH_PASS2_VENDOR_HW].path;
}

static int talih_pass2_check_cpuset_tail(const char *name)
{
#if defined(CONFIG_CGROUPS) && defined(CONFIG_CPUSETS)
	struct path root, path;
	struct cgroup *cgrp;
	int ret = kern_path("/dev/cpuset", LOOKUP_DIRECTORY, &root);

	if (ret)
		return ret;
	ret = -EXDEV;
	if (root.dentry == root.mnt->mnt_root && root.dentry == root.dentry->d_sb->s_root &&
	    root.dentry->d_sb->s_magic == CGROUP_SUPER_MAGIC && !__mnt_is_readonly(root.mnt)) {
		cgrp = kernfs_root_from_sb(root.dentry->d_sb)->kn->priv;
		if (READ_ONCE(cgrp->root->subsys_mask) != BIT(cpuset_cgrp_id))
			goto out;
		ret = kern_path(name, 0, &path);
		if (!ret) {
			if (path.mnt != root.mnt || !is_subdir(path.dentry, root.dentry) ||
			    !S_ISREG(d_inode(path.dentry)->i_mode))
				ret = -EXDEV;
			path_put(&path);
		}
	}
out:
	path_put(&root);
	return ret;
#else
	return -EOPNOTSUPP;
#endif
}

static int talih_pass2_check_media_usbotg(umode_t type)
{
	return talih_pass2_check_init_child("/mnt/media_rw/usbotg", "/mnt/media_rw",
					    TMPFS_MAGIC, type);
}

static struct {
	struct task_struct *task;
	struct mm_struct *mm;
	struct path parent;
	struct dentry *root;
	bool denied, native_erofs;
} talih_pass2_usbotg;

static bool talih_pass2_ro_erofs(const struct path *path)
{
	struct super_block *sb = path->dentry->d_sb;

	return !strcmp(sb->s_type->name, "erofs") && sb_rdonly(sb) &&
	       __mnt_is_readonly(path->mnt);
}

static int talih_pass2_pin_usbotg_parent(struct path *parent)
{
	struct path child;
	int ret = kern_path("/storage", LOOKUP_DIRECTORY, parent);

	if (ret)
		return ret;
	ret = -EXDEV;
	if (talih_pass2_ro_erofs(parent)) {
		ret = kern_path(TALIH_PASS2_USBOTG_PATH, 0, &child);
		if (ret == -ENOENT)
			return 0;
		if (!ret) {
			path_put(&child);
			ret = -EEXIST;
		}
	}
	path_put(parent);
	return ret;
}

static int talih_pass2_prepare_usbotg(unsigned long action)
{
	struct task_struct *task;
	struct mm_struct *mm;
	int ret;

	if (READ_ONCE(talih_pass2_usbotg.task) || task_pid_nr(current) != 1)
		return -EBUSY;
	ret = talih_pass2_bind_vendor_init(action, &task, &mm);
	if (ret)
		return ret;
	ret = talih_pass2_pin_usbotg_parent(&talih_pass2_usbotg.parent);
	if (ret) {
		mmput(mm);
		put_task_struct(task);
		return ret;
	}
	talih_pass2_usbotg.mm = mm;
	talih_pass2_usbotg.root = talih_pass2_usbotg.parent.mnt->mnt_root;
	talih_pass2_usbotg.denied = false;
	/* 先固定父路径与子进程，再将唯一的探测窗口发布给 VFS。 */
	smp_store_release(&talih_pass2_usbotg.task, task);
	return 0;
}

bool talih_pass2_usbotg_window(const char *name)
{
	/* 与窗口发布配对；未开启时不触碰父路径。 */
	return smp_load_acquire(&talih_pass2_usbotg.task) &&
	       !strcmp(name, TALIH_PASS2_USBOTG_PATH);
}

int talih_pass2_check_usbotg_create(const char *name, const struct path *parent,
				    const struct dentry *child, bool is_dir, int write_error)
{
	if (!talih_pass2_usbotg_window(name))
		return 0;
	if (!is_dir || current != READ_ONCE(talih_pass2_usbotg.task) ||
	    current->mm != talih_pass2_usbotg.mm ||
	    parent->dentry != talih_pass2_usbotg.parent.dentry ||
	    parent->mnt->mnt_root != talih_pass2_usbotg.root ||
	    !talih_pass2_ro_erofs(parent) || d_is_positive(child) || write_error != -EROFS)
		return -EPERM;
	/* 只消费原生 mnt_want_write() 的拒绝，filename_create 仍原样返回。 */
	smp_store_release(&talih_pass2_usbotg.denied, true);
	pr_info("TALIH_PASS2_DIAG: project L5 native mkdir pid=%d write=%d\n",
		task_pid_nr(current), write_error);
	return 0;
}

static int talih_pass2_finish_usbotg(u32 tag)
{
	struct path parent;
	/* 只接受实际 mkdir 的拒绝，不接受仅有用户态错误文本。 */
	bool denied = smp_load_acquire(&talih_pass2_usbotg.denied);
	int ret = -EIO;

	if (tag && denied && talih_pass2_usbotg.native_erofs) {
		ret = talih_pass2_pin_usbotg_parent(&parent);
		if (!ret) {
			if (!path_equal(&parent, &talih_pass2_usbotg.parent))
				ret = -EXDEV;
			path_put(&parent);
		}
	}
	pr_info("TALIH_PASS2_DIAG: project L5 read-only boundary denied=%d result=%d\n",
		denied, ret);
	if (!ret) {
		struct task_struct *task = READ_ONCE(talih_pass2_usbotg.task);

		WRITE_ONCE(talih_pass2_usbotg.task, NULL);
		path_put(&talih_pass2_usbotg.parent);
		mmput(talih_pass2_usbotg.mm);
		put_task_struct(task);
	}
	return ret;
}

static int talih_pass2_check_coredump_filter(void)
{
	struct path proc, self, pid;
	int ret = kern_path("/proc", LOOKUP_DIRECTORY, &proc);

	if (ret)
		return ret;
	ret = -EXDEV;
	if (!talih_pass2_is_proc_root(&proc) || __mnt_is_readonly(proc.mnt))
		goto out;
	ret = kern_path(TALIH_PASS2_COREDUMP_FILTER, LOOKUP_FOLLOW, &self);
	if (ret)
		goto out;
	ret = kern_path("/proc/1/coredump_filter", 0, &pid);
	if (!ret) {
		if (self.mnt != proc.mnt || !path_equal(&self, &pid) ||
		    !S_ISREG(d_inode(self.dentry)->i_mode))
			ret = -EXDEV;
		path_put(&pid);
	}
	path_put(&self);
out:
	path_put(&proc);
	return ret;
}

static struct {
	struct task_struct *task;
	struct mm_struct *mm;
	struct path node;
	int open_result;
	bool open_active, vetoed, native_error;
} talih_pass2_vendor_aee;

static int talih_pass2_pin_aee_node(struct path *node)
{
	struct path proc, parent;
	int ret = kern_path("/proc", LOOKUP_DIRECTORY, &proc);

	if (ret)
		return ret;
	ret = -EXDEV;
	if (!talih_pass2_is_proc_root(&proc))
		goto out_proc;
	ret = kern_path("/proc/aed", LOOKUP_DIRECTORY, &parent);
	if (ret)
		goto out_proc;
	ret = -EXDEV;
	if (parent.mnt != proc.mnt || parent.dentry->d_parent != proc.dentry ||
	    d_inode(parent.dentry)->i_op->create || d_inode(parent.dentry)->i_op->atomic_open)
		goto out_parent;
	ret = kern_path(TALIH_PASS2_AEE_NODE, 0, node);
	if (!ret && (node->mnt != parent.mnt || node->dentry->d_parent != parent.dentry ||
		     !S_ISREG(d_inode(node->dentry)->i_mode))) {
		path_put(node);
		ret = -EXDEV;
	}
out_parent:
	path_put(&parent);
out_proc:
	path_put(&proc);
	return ret;
}

static int talih_pass2_prepare_vendor_aee(unsigned long action)
{
	struct task_struct *task;
	struct mm_struct *mm;
	int ret;

	if (READ_ONCE(talih_pass2_vendor_aee.task) || task_pid_nr(current) != 1)
		return -EBUSY;
	ret = talih_pass2_bind_vendor_init(action, &task, &mm);
	if (ret)
		return ret;
	ret = talih_pass2_pin_aee_node(&talih_pass2_vendor_aee.node);
	if (ret) {
		mmput(mm);
		put_task_struct(task);
		return ret;
	}
	talih_pass2_vendor_aee.mm = mm;
	/* 发布任务指针前固定 procfs 目标和原生子进程 mm。 */
	smp_store_release(&talih_pass2_vendor_aee.task, task);
	return 0;
}

static bool talih_pass2_current_aee(void)
{
	/* 与准备窗口的发布配对，仅认实际执行原生命令的线程。 */
	return current == smp_load_acquire(&talih_pass2_vendor_aee.task) &&
	       current->mm == talih_pass2_vendor_aee.mm;
}

int talih_pass2_begin_aee_open(const char *name, int flags)
{
	unsigned int mask = O_ACCMODE | O_NOFOLLOW | O_PATH | __O_TMPFILE |
			    O_EXCL | O_APPEND | O_CREAT | O_TRUNC;
	int result;

	if (!READ_ONCE(talih_pass2_vendor_aee.task) || strcmp(name, TALIH_PASS2_AEE_NODE))
		return 0;
	if (!talih_pass2_current_aee() ||
	    (flags & mask) != (O_WRONLY | O_NOFOLLOW | O_CREAT | O_TRUNC) ||
	    talih_pass2_vendor_aee.open_active)
		return -EPERM;
	result = READ_ONCE(talih_pass2_vendor_aee.open_result);
	if (result && result != -EINTR)
		return -EPERM;
	talih_pass2_vendor_aee.open_active = true;
	talih_pass2_vendor_aee.vetoed = false;
	return 0;
}

int talih_pass2_check_aee_parent(const char *name, const struct path *parent)
{
	const struct path *node = &talih_pass2_vendor_aee.node;

	if (!talih_pass2_current_aee() || !talih_pass2_vendor_aee.open_active ||
	    strcmp(name, TALIH_PASS2_AEE_NODE))
		return 0;
	if (parent->dentry != node->dentry->d_parent ||
	    parent->mnt->mnt_root != node->mnt->mnt_root ||
	    d_inode(parent->dentry)->i_op->create || d_inode(parent->dentry)->i_op->atomic_open)
		return -EXDEV;
	return 0;
}

int talih_pass2_guard_aee_file(const struct file *file, int result)
{
	const struct path *node = &talih_pass2_vendor_aee.node;

	if (!talih_pass2_current_aee() || !talih_pass2_vendor_aee.open_active)
		return result;
	if (file->f_path.dentry != node->dentry ||
	    file->f_path.mnt->mnt_root != node->mnt->mnt_root || !(file->f_mode & FMODE_WRITE))
		return -EXDEV;
	if (result)
		return result;
	/* 保留原生权限结果；若它允许，在 f_op->open 和截断前主动拒绝。 */
	talih_pass2_vendor_aee.vetoed = true;
	return -EPERM;
}

void talih_pass2_note_aee_open(const char *name, int result)
{
	if (!talih_pass2_current_aee() || !talih_pass2_vendor_aee.open_active ||
	    strcmp(name, TALIH_PASS2_AEE_NODE))
		return;
	talih_pass2_vendor_aee.open_active = false;
	/* 先记录拒绝来源，再发布实际返回给原生 open 的 errno。 */
	smp_store_release(&talih_pass2_vendor_aee.open_result, result);
	pr_info("TALIH_PASS2_DIAG: vendor AEE open pid=%d result=%d veto=%d\n",
		task_pid_nr(current), result, talih_pass2_vendor_aee.vetoed);
}

static int talih_pass2_finish_vendor_aee(u32 tag)
{
	struct path node;
	/* 原生子进程的 open 完成后才观察来源与失败码。 */
	int open_result = smp_load_acquire(&talih_pass2_vendor_aee.open_result);
	bool vetoed = talih_pass2_vendor_aee.vetoed;
	int ret = -EIO;

	if (tag && talih_pass2_vendor_aee.native_error &&
	    (open_result == -EPERM || (!vetoed && open_result == -EACCES))) {
		ret = talih_pass2_pin_aee_node(&node);
		if (!ret) {
			if (!path_equal(&node, &talih_pass2_vendor_aee.node))
				ret = -EXDEV;
			path_put(&node);
		}
	}
	pr_info("TALIH_PASS2_DIAG: vendor AEE protected boundary open=%d veto=%d result=%d\n",
		open_result, vetoed, ret);
	if (!ret) {
		struct task_struct *task = READ_ONCE(talih_pass2_vendor_aee.task);

		WRITE_ONCE(talih_pass2_vendor_aee.task, NULL);
		path_put(&talih_pass2_vendor_aee.node);
		mmput(talih_pass2_vendor_aee.mm);
		put_task_struct(task);
	}
	return ret;
}

static int talih_pass2_audio_dir(bool created)
{
	const char *name = "/dev/socket/audioserver";
	struct path path;
	struct inode *inode;
	int ret = talih_pass2_check_init_child(name, "/dev/socket", TMPFS_MAGIC,
					     created ? S_IFDIR : 0);

	if (ret || !created)
		return ret;
	ret = kern_path(name, LOOKUP_DIRECTORY, &path);
	if (ret)
		return ret;
	inode = d_inode(path.dentry);
	if (i_uid_read(inode) != 1041 || i_gid_read(inode) != 1041 ||
	    (READ_ONCE(inode->i_mode) & S_IALLUGO) != 0775)
		ret = -EXDEV;
	path_put(&path);
	return ret;
}

static int talih_pass2_camera_path(const char *name, umode_t type, bool create,
				   int owner, umode_t mode, struct path *pin)
{
#if defined(CONFIG_CGROUPS) && defined(CONFIG_CPUSETS) && \
	defined(CONFIG_CGROUP_SCHED) && defined(CONFIG_MEMCG)
	struct path root, parent, path;
	struct cgroup *cgrp;
	struct inode *inode;
	const char *root_name;
	unsigned long mask;
	char parent_name[64], *slash;
	size_t len;
	int ret;

	if (!strncmp(name, "/dev/cpuset/", sizeof("/dev/cpuset/") - 1)) {
		root_name = "/dev/cpuset";
		mask = BIT(cpuset_cgrp_id);
	} else if (!strncmp(name, "/dev/cpuctl/", sizeof("/dev/cpuctl/") - 1)) {
		root_name = "/dev/cpuctl";
		mask = BIT(cpu_cgrp_id);
	} else if (!strncmp(name, "/dev/memcg/", sizeof("/dev/memcg/") - 1)) {
		root_name = "/dev/memcg";
		mask = BIT(memory_cgrp_id);
	} else {
		return -EPERM;
	}
	len = strlcpy(parent_name, name, sizeof(parent_name));
	if (!len || len >= sizeof(parent_name))
		return -EINVAL;
	if (parent_name[len - 1] == '/')
		parent_name[len - 1] = '\0';
	slash = strrchr(parent_name, '/');
	if (!slash || slash == parent_name)
		return -EINVAL;
	*slash = '\0';

	ret = kern_path(root_name, LOOKUP_DIRECTORY, &root);
	if (ret)
		return ret;
	ret = -EXDEV;
	if (root.dentry != root.mnt->mnt_root || root.dentry != root.dentry->d_sb->s_root ||
	    root.dentry->d_sb->s_magic != CGROUP_SUPER_MAGIC || __mnt_is_readonly(root.mnt))
		goto out_root;
	cgrp = kernfs_root_from_sb(root.dentry->d_sb)->kn->priv;
	if (!cgrp || !(READ_ONCE(cgrp->root->subsys_mask) & mask))
		goto out_root;
	ret = kern_path(parent_name, LOOKUP_DIRECTORY, &parent);
	if (ret)
		goto out_root;
	ret = -EXDEV;
	if (parent.mnt != root.mnt ||
	    (parent.dentry != root.dentry && !is_subdir(parent.dentry, root.dentry)))
		goto out_parent;
	ret = kern_path(name, 0, &path);
	if (ret == -ENOENT && create && !pin) {
		ret = 0;
	} else if (!ret) {
		inode = d_inode(path.dentry);
		if (path.mnt != root.mnt || path.dentry->d_parent != parent.dentry ||
		    (READ_ONCE(inode->i_mode) & S_IFMT) != type ||
		    (mode && (READ_ONCE(inode->i_mode) & S_IALLUGO) != mode) ||
		    (owner >= 0 && (i_uid_read(inode) != owner || i_gid_read(inode) != owner)))
			ret = -EXDEV;
		if (!ret && pin)
			*pin = path;
		else
			path_put(&path);
	}
out_parent:
	path_put(&parent);
out_root:
	path_put(&root);
	return ret;
#else
	return -EOPNOTSUPP;
#endif
}

static int talih_pass2_camera_target(const char *name, umode_t type, bool create,
				     int owner, umode_t mode)
{
	return talih_pass2_camera_path(name, type, create, owner, mode, NULL);
}

static int talih_pass2_check_camera(const struct talih_pass2_rc_command *cmd, bool done)
{
	const char *op = cmd->args[0], *name = cmd->args[1];
	umode_t type = S_IFREG;
	unsigned int mode = 0;
	int owner = -1, ret;
	bool create = false;

	if (!strcmp(op, "mkdir")) {
		create = !done;
		type = S_IFDIR;
		if (done && cmd->args[2]) {
			mode = 0755;
			owner = 1000;
		}
	} else if (!strcmp(op, "chown")) {
		name = cmd->args[3];
		if (!strncmp(kbasename(name), "limit-level", sizeof("limit-level") - 1))
			type = S_IFDIR;
		if (done)
			owner = !strcmp(cmd->args[1], "system") ? 1000 : 1047;
	} else if (!strcmp(op, "chmod")) {
		name = cmd->args[2];
		if (done && kstrtouint(cmd->args[1], 8, &mode))
			return -EINVAL;
	} else if (!strcmp(op, "copy")) {
		if (!done) {
			ret = talih_pass2_camera_target(name, S_IFREG, false, -1, 0);
			if (ret)
				return ret;
		}
		name = cmd->args[2];
	} else if (strcmp(op, "write")) {
		return -ECANCELED;
	}
	return talih_pass2_camera_target(name, type, create, owner, mode);
}

static int talih_pass2_prepare_camera(unsigned long action, unsigned long cmd,
				     unsigned long begin, unsigned long end,
				     bool subcontext, u16 *id)
{
	unsigned int i = talih_pass2_camera_next;
	const struct talih_pass2_rc_command *entry;
	int ret;

	if (subcontext || i >= ARRAY_SIZE(talih_pass2_camera_commands))
		return -ECANCELED;
	entry = &talih_pass2_camera_commands[i];
	if (!talih_pass2_match_rc(entry, action, cmd, begin, end, TALIH_PASS2_CAMERA_RC))
		return -ECANCELED;
	if (!i) {
		ret = talih_pass2_verify_rc(TALIH_PASS2_CAMERA_RC, 11052, 0xbc24b3e2);
		if (ret)
			return ret;
	}
	ret = talih_pass2_check_camera(entry, false);
	if (ret)
		pr_info("TALIH_PASS2_DIAG: cameraopt prerequisite line=%u result=%d\n",
			entry->line, ret);
	*id = TALIH_PASS2_CAMERA_START + i;
	return ret;
}

static void talih_pass2_finish_camera(unsigned int i, u32 tag)
{
	const struct talih_pass2_rc_command *entry;
	int ret;

	if (i != talih_pass2_camera_next || i >= ARRAY_SIZE(talih_pass2_camera_commands))
		talih_pass2_stop_service(-EIO);
	entry = &talih_pass2_camera_commands[i];
	ret = tag ? -ECANCELED : talih_pass2_check_camera(entry, true);
	pr_info("TALIH_PASS2_DIAG: cameraopt line=%u tag=%u boundary=%d\n", entry->line, tag, ret);
	if (ret)
		talih_pass2_stop_service(ret);
	if (++talih_pass2_camera_next == ARRAY_SIZE(talih_pass2_camera_commands))
		pr_info("TALIH_PASS2_DIAG: cameraopt cgroup batch done=%u\n",
			talih_pass2_camera_next);
}

static int talih_pass2_get_cust(struct path *path)
{
	struct path root;
	struct inode *inode;
	struct super_block *sb;
	bool same_root, ro;
	umode_t mode;
	int ret = kern_path("/", LOOKUP_DIRECTORY, &root);

	if (ret)
		return ret;
	ret = kern_path("/cust", 0, path);
	if (ret)
		goto out;
	inode = d_inode(path->dentry);
	sb = inode->i_sb;
	mode = READ_ONCE(inode->i_mode);
	ro = __mnt_is_readonly(path->mnt) && sb_rdonly(sb);
	same_root = path->mnt == root.mnt && path->dentry->d_parent == root.dentry &&
		    root.dentry == root.mnt->mnt_root && root.dentry == sb->s_root;
	pr_info("TALIH_PASS2_DIAG: cust object fs=%s ro=%d same_root=%d uid=%u gid=%u mode=%#o\n",
		sb->s_type->name, ro, same_root, i_uid_read(inode), i_gid_read(inode), mode);
	if (!same_root || !ro || strcmp(sb->s_type->name, "erofs") ||
	    mode != (S_IFDIR | 0755) || i_uid_read(inode) || i_gid_read(inode)) {
		path_put(path);
		ret = -EXDEV;
	}
out:
	path_put(&root);
	return ret;
}

static const char *talih_pass2_init_end_source(unsigned int i)
{
	if (!i)
		return TALIH_PASS2_CAMERA_RC;
	if (i == TALIH_PASS2_INIT_END_CUST)
		return TALIH_PASS2_CUST_RC;
	if (i >= TALIH_PASS2_INIT_END_LOCK)
		return TALIH_PASS2_SECUREBOOT_RC;
	return TALIH_PASS2_MIUI_EXT_RC;
}

static int talih_pass2_arm_lockstate(void);

static int talih_pass2_prepare_init_end(unsigned long action, unsigned long cmd,
				       unsigned long begin, unsigned long end,
				       bool subcontext, u16 *id)
{
	unsigned int i = talih_pass2_init_end_next;
	const struct talih_pass2_rc_command *entry;
	int ret;

	if (subcontext || i >= ARRAY_SIZE(talih_pass2_init_end_commands))
		return -ECANCELED;
	entry = &talih_pass2_init_end_commands[i];
	if (!talih_pass2_match_rc(entry, action, cmd, begin, end, talih_pass2_init_end_source(i)))
		return -ECANCELED;
	*id = TALIH_PASS2_INIT_END_START + i;
	if (!i)
		return talih_pass2_prepare_meta(action, entry->line, true,
					       &talih_pass2_reserve_meta);
	if (i == TALIH_PASS2_INIT_END_CUST) {
		ret = talih_pass2_verify_rc(TALIH_PASS2_CUST_RC, 1191, 0x40f21eef);
		if (ret)
			return ret;
		talih_pass2_cust_erofs = false;
		return talih_pass2_get_cust(&talih_pass2_cust_path);
	}
	if (i == TALIH_PASS2_INIT_END_PROP) {
		ret = talih_pass2_verify_rc(TALIH_PASS2_MIUI_EXT_RC, 16968, 0x2d181da1);
		if (ret)
			return ret;
	} else if (i == TALIH_PASS2_INIT_END_LOCK) {
		ret = talih_pass2_verify_rc(TALIH_PASS2_SECUREBOOT_RC, 366, 0xffd92cac);
		if (!ret)
			ret = talih_pass2_arm_lockstate();
		if (ret)
			return ret;
	}
	if (i >= TALIH_PASS2_INIT_END_LOCK)
		WRITE_ONCE(talih_pass2_lockstate_reply, -EINPROGRESS);
	WRITE_ONCE(talih_pass2_tail_setprop_result, -EINPROGRESS);
	return 0;
}

static int talih_pass2_setprop_boundary(u32 line, u32 tag)
{
	int result = READ_ONCE(talih_pass2_tail_setprop_result);

	pr_info("TALIH_PASS2_DIAG: init SetProperty line=%u native=%d tag=%u\n",
		line, result, tag);
	return tag || result != 1 ? -EIO : 0;
}

static int talih_pass2_lockstate_boundary(unsigned int i, u32 tag)
{
	int reply = READ_ONCE(talih_pass2_lockstate_reply);
	int native = READ_ONCE(talih_pass2_tail_setprop_result);
	bool first = i == TALIH_PASS2_INIT_END_LOCK;

	pr_info("TALIH_PASS2_DIAG: lockstate line=%u reply=%d native=%d tag=%u\n",
		talih_pass2_init_end_commands[i].line, reply, native, tag);
	if (tag || native != first || reply != (first ? 0 : TALIH_PASS2_PROP_READ_ONLY))
		return -EPROTO;
	return 0;
}

static void talih_pass2_finish_init_end(unsigned int i, u32 tag)
{
	const struct talih_pass2_rc_command *entry;
	struct path path;
	int ret;

	if (i != talih_pass2_init_end_next || i >= ARRAY_SIZE(talih_pass2_init_end_commands))
		talih_pass2_stop_service(-EIO);
	entry = &talih_pass2_init_end_commands[i];
	if (!i) {
		ret = talih_pass2_finish_meta(entry->line, tag);
	} else if (i == TALIH_PASS2_INIT_END_CUST) {
		ret = tag == 1 && talih_pass2_cust_erofs ? talih_pass2_get_cust(&path) : -EIO;
		if (!ret) {
			if (!path_equal(&path, &talih_pass2_cust_path))
				ret = -EXDEV;
			path_put(&path);
		}
		path_put(&talih_pass2_cust_path);
	} else if (i >= TALIH_PASS2_INIT_END_LOCK) {
		ret = talih_pass2_lockstate_boundary(i, tag);
	} else {
		ret = talih_pass2_setprop_boundary(entry->line, tag);
	}
	pr_info("TALIH_PASS2_DIAG: init end file=%s line=%u tag=%u boundary=%d\n",
		kbasename(talih_pass2_init_end_source(i)), entry->line, tag, ret);
	if (ret)
		talih_pass2_stop_service(ret);
	talih_pass2_init_end_next++;
}

static int talih_pass2_late_node(const char *name, unsigned long magic)
{
	struct path path;
	int ret = kern_path(name, 0, &path);

	if (ret)
		return ret;
	if (!d_is_reg(path.dentry) || path.dentry->d_sb->s_magic != magic)
		ret = -EXDEV;
	path_put(&path);
	return ret;
}

static int talih_pass2_trace_root(struct path *root, bool compat)
{
	struct path alias;
	int ret;

	if (compat) {
		/* 诊断配置未启用 debugfs，不为旧别名制造或触发挂载。 */
		ret = kern_path(TALIH_PASS2_TRACE_COMPAT, 0, &alias);
		if (!ret) {
			path_put(&alias);
			return -EXDEV;
		}
		if (ret != -ENOENT)
			return ret;
	}
	ret = kern_path(TALIH_PASS2_TRACE_ROOT, 0, root);
	if (ret)
		return ret;
	if (!d_is_dir(root->dentry) || root->dentry != root->mnt->mnt_root ||
	    root->dentry != root->dentry->d_sb->s_root ||
	    root->dentry->d_sb->s_magic != TRACEFS_MAGIC) {
		path_put(root);
		return -EXDEV;
	}
	return 0;
}

static bool talih_pass2_trace_compat(const char *name)
{
	return !strncmp(name, TALIH_PASS2_TRACE_COMPAT "/", sizeof(TALIH_PASS2_TRACE_COMPAT));
}

static int talih_pass2_prepare_trace(const struct talih_pass2_rc_command *entry)
{
	const char *name = entry->args[2];
	bool compat = talih_pass2_trace_compat(name);
	struct path *root = &talih_pass2_trace_mode.root;
	struct path *node = &talih_pass2_trace_mode.node;
	int ret;

	if (READ_ONCE(talih_pass2_trace_mode.entry) ||
	    (!compat && strncmp(name, TALIH_PASS2_TRACE_ROOT "/", sizeof(TALIH_PASS2_TRACE_ROOT))))
		return -EXDEV;
	ret = talih_pass2_trace_root(root, compat);
	if (ret)
		return ret;
	ret = kern_path(name, 0, node);
	if (!ret && (compat || !d_is_reg(node->dentry) || node->mnt != root->mnt ||
		     !is_subdir(node->dentry, root->dentry))) {
		path_put(node);
		ret = -EXDEV;
	}
	if (ret && ret != -ENOENT) {
		path_put(root);
		return ret;
	}
	talih_pass2_trace_mode.present = !ret;
	talih_pass2_trace_mode.seen = false;
	/* 发布精确目标，才让原生 O_PATH 取引用。 */
	smp_store_release(&talih_pass2_trace_mode.entry, entry);
	return 0;
}

static int talih_pass2_finish_trace(const struct talih_pass2_rc_command *entry, u32 tag)
{
	const char *name = entry->args[2];
	bool present = talih_pass2_trace_mode.present;
	/* 必须有同一条命令的真实 VFS 回执。 */
	bool seen = smp_load_acquire(&talih_pass2_trace_mode.seen);
	struct path path, root;
	unsigned int mode;
	int ret = -EIO;

	if (READ_ONCE(talih_pass2_trace_mode.entry) != entry)
		return ret;
	WRITE_ONCE(talih_pass2_trace_mode.entry, NULL);
	if (tag || !seen || kstrtouint(entry->args[1], 8, &mode))
		goto out;
	ret = talih_pass2_trace_root(&root, talih_pass2_trace_compat(name));
	if (ret)
		goto out;
	if (!path_equal(&root, &talih_pass2_trace_mode.root)) {
		ret = -EXDEV;
		goto out_root;
	}
	ret = kern_path(name, 0, &path);
	if (ret == -ENOENT && !present) {
		ret = 0;
	} else if (!ret) {
		if (!present || !path_equal(&path, &talih_pass2_trace_mode.node) ||
		    (READ_ONCE(d_inode(path.dentry)->i_mode) & S_IALLUGO) != mode)
			ret = -EXDEV;
		path_put(&path);
	}
out_root:
	path_put(&root);
out:
	if (present)
		path_put(&talih_pass2_trace_mode.node);
	path_put(&talih_pass2_trace_mode.root);
	pr_info("TALIH_PASS2_DIAG: atrace line=%u lookup=%d tag=%u boundary=%d\n",
		entry->line, seen ? (present ? 0 : -ENOENT) : -EINPROGRESS, tag, ret);
	return ret;
}

static bool talih_pass2_absent_match(const char *name)
{
	/* 窗口发布后才使用固定的路径和父对象。 */
	return smp_load_acquire(&talih_pass2_absent.entry) && name && task_pid_nr(current) == 1 &&
	       current->mm == READ_ONCE(talih_pass2_second_mm) &&
	       !strcmp(name, talih_pass2_absent.name);
}

int talih_pass2_begin_absent_open(const char *name, int flags)
{
	unsigned int mask = O_ACCMODE | O_NOFOLLOW | O_PATH | __O_TMPFILE |
			    O_EXCL | O_APPEND | O_CREAT | O_TRUNC;
	int result;

	if (!talih_pass2_absent_match(name))
		return 0;
	result = READ_ONCE(talih_pass2_absent.result);
	if ((flags & mask) != (O_WRONLY | O_NOFOLLOW | O_CREAT | O_TRUNC) ||
	    talih_pass2_absent.opened || (result != -EINPROGRESS && result != -EINTR))
		return -EPERM;
	talih_pass2_absent.negative = false;
	talih_pass2_absent.no_create = false;
	talih_pass2_absent.opened = true;
	return 0;
}

int talih_pass2_check_absent_parent(const char *name, const struct path *parent)
{
	const struct inode_operations *ops;

	if (!talih_pass2_absent_match(name))
		return 0;
	if (!talih_pass2_absent.opened || talih_pass2_absent.compat ||
	    !path_equal(parent, &talih_pass2_absent.parent))
		return -EXDEV;
	ops = d_inode(parent->dentry)->i_op;
	return ops->create || ops->atomic_open ? -EXDEV : 0;
}

int talih_pass2_check_absent_leaf(const char *name, const struct path *parent,
				 struct dentry *leaf)
{
	int ret;

	if (!talih_pass2_absent_match(name))
		return 0;
	ret = talih_pass2_check_absent_parent(name, parent);
	if (ret)
		return ret;
	if (leaf->d_parent != parent->dentry || d_in_lookup(leaf) || !d_is_negative(leaf))
		return -EPERM;
	talih_pass2_absent.negative = true;
	return 0;
}

void talih_pass2_note_absent_no_create(const char *name)
{
	if (talih_pass2_absent_match(name) && talih_pass2_absent.opened &&
	    talih_pass2_absent.negative)
		talih_pass2_absent.no_create = true;
}

void talih_pass2_note_absent_result(const char *name, int result)
{
	if (!talih_pass2_absent_match(name) || !talih_pass2_absent.opened)
		return;
	talih_pass2_absent.opened = false;
	/* 交付原生 open 的结果，不修改返回值。 */
	smp_store_release(&talih_pass2_absent.result, result);
}

static bool talih_pass2_late_is_copy(const struct talih_pass2_rc_command *entry)
{
	return !strcmp(entry->args[0], "copy");
}

static int talih_pass2_absent_parent_path(const char *name, struct path *parent, bool compat)
{
	const struct inode_operations *ops;
	int ret;

	if (!strcmp(name, TALIH_PASS2_UCLAMP_MIN)) {
		ret = talih_pass2_camera_target(TALIH_PASS2_UCLAMP_DIR, S_IFDIR, false, -1, 0);
		if (ret)
			return ret;
		ret = kern_path(TALIH_PASS2_UCLAMP_DIR, 0, parent);
	} else {
		ret = talih_pass2_trace_root(parent, compat);
	}
	if (ret)
		return ret;
	ops = d_inode(parent->dentry)->i_op;
	if (!compat && (ops->create || ops->atomic_open)) {
		path_put(parent);
		return -EXDEV;
	}
	return 0;
}

static int talih_pass2_expect_absent(const char *name)
{
	struct path path;
	int ret = kern_path(name, 0, &path);

	if (!ret) {
		path_put(&path);
		return -EEXIST;
	}
	return ret == -ENOENT ? 0 : ret;
}

static int talih_pass2_prepare_absent_open(const struct talih_pass2_rc_command *entry)
{
	const char *name = entry->args[talih_pass2_late_is_copy(entry) ? 2 : 1];
	bool compat = talih_pass2_trace_compat(name);
	int ret;

	if (READ_ONCE(talih_pass2_absent.entry))
		return -EBUSY;
	ret = talih_pass2_absent_parent_path(name, &talih_pass2_absent.parent, compat);
	if (ret)
		return ret;
	ret = talih_pass2_expect_absent(name);
	if (ret) {
		path_put(&talih_pass2_absent.parent);
		return ret;
	}
	talih_pass2_absent.name = name;
	talih_pass2_absent.compat = compat;
	talih_pass2_absent.opened = false;
	talih_pass2_absent.negative = false;
	talih_pass2_absent.no_create = false;
	talih_pass2_absent.native_error = false;
	talih_pass2_absent.result = -EINPROGRESS;
	/* 先确认无创建入口和正对象，再发布原生命令窗口。 */
	smp_store_release(&talih_pass2_absent.entry, entry);
	return 0;
}

static int talih_pass2_finish_absent_open(const struct talih_pass2_rc_command *entry, u32 tag)
{
	const char *name = talih_pass2_absent.name;
	bool compat = talih_pass2_absent.compat;
	/* 原生 open 返回后才读取负 dentry 回执。 */
	int result = smp_load_acquire(&talih_pass2_absent.result);
	bool negative = talih_pass2_absent.negative;
	struct path parent;
	int ret = -EIO;

	WRITE_ONCE(talih_pass2_absent.entry, NULL);
	if (!(compat ? !negative && result == -ENOENT :
	      negative && (result == -EACCES || result == -ENOENT)))
		goto out;
	if (!(tag == 1 && talih_pass2_absent.native_error) &&
	    !(!tag && result == -ENOENT && !talih_pass2_late_is_copy(entry)))
		goto out;
	ret = talih_pass2_absent_parent_path(name, &parent, compat);
	if (ret)
		goto out;
	ret = path_equal(&parent, &talih_pass2_absent.parent) ?
	      talih_pass2_expect_absent(name) : -EXDEV;
	path_put(&parent);
out:
	path_put(&talih_pass2_absent.parent);
	pr_info("TALIH_PASS2_DIAG: late missing line=%u open=%d negative=%d no_create=%d tag=%u boundary=%d\n",
		entry->line, result, negative, talih_pass2_absent.no_create, tag, ret);
	return ret;
}

static int talih_pass2_read_cgroup_value(const char *name, const char *expected)
{
	char buf[32];
	struct file *file;
	loff_t pos = 0;
	ssize_t n;
	int ret = talih_pass2_camera_target(name, S_IFREG, false, -1, 0);

	if (ret)
		return ret;
	file = filp_open(name, O_RDONLY | O_NOFOLLOW, 0);
	if (IS_ERR(file))
		return PTR_ERR(file);
	if (file_inode(file)->i_sb->s_magic != CGROUP_SUPER_MAGIC) {
		fput(file);
		return -EXDEV;
	}
	n = kernel_read(file, buf, sizeof(buf), &pos);
	fput(file);
	if (n < 0)
		return n;
	return n == strlen(expected) && !memcmp(buf, expected, n) ? 0 : -EBUSY;
}

static void talih_pass2_report_limit_snapshot(void)
{
	int tasks, memory, memsw;

	tasks = talih_pass2_read_cgroup_value(TALIH_PASS2_MEMCG_LIMIT "/cgroup.procs", "");
	memory = talih_pass2_read_cgroup_value(
		TALIH_PASS2_MEMCG_LIMIT "/memory.usage_in_bytes", "0\n");
	memsw = talih_pass2_read_cgroup_value(
		TALIH_PASS2_MEMCG_LIMIT "/memory.memsw.usage_in_bytes", "0\n");
	pr_info("TALIH_PASS2_DIAG: late camera limit snapshot procs=%d memory=%d memsw=%d\n",
		tasks, memory, memsw);
}

static struct {
	struct path path;
	struct dentry *parent;
	struct inode *inode;
	const char *name;
	bool active;
	bool attempted;
	bool oom;
	bool open_started;
	bool open_invalid;
	bool native_error;
	unsigned int aux_seen;
	int result;
	int lsm_result;
	int open_result;
} talih_pass2_camera_limit;

static bool talih_pass2_camera_limit_scope(void)
{
	if (task_pid_nr(current) != 1 || current->mm != talih_pass2_second_mm)
		return false;
	/* 与固定目标引用时发布诊断窗口的屏障配对。 */
	return smp_load_acquire(&talih_pass2_camera_limit.active);
}

static bool talih_pass2_camera_oom_aux(const char *name, int flags)
{
	bool after = talih_pass2_camera_limit.open_started;
	unsigned int slot = BIT(after);
	int result = READ_ONCE(talih_pass2_camera_limit.result);

	if (flags != (O_RDWR | O_LARGEFILE) || strcmp(name, "/proc/thread-self/attr/fscreate") ||
	    talih_pass2_camera_limit.open_invalid || (talih_pass2_camera_limit.aux_seen & slot))
		return false;
	if (after && ((result != -EPERM && result != -EACCES) ||
		      READ_ONCE(talih_pass2_camera_limit.open_result) != result))
		return false;
	talih_pass2_camera_limit.aux_seen |= slot;
	return true;
}

int talih_pass2_begin_camera_oom_open(const char *name, int flags)
{
	const int expected = O_WRONLY | O_NOFOLLOW | O_CREAT | O_TRUNC | O_LARGEFILE;
	const int mutating = O_ACCMODE | O_CREAT | O_TRUNC | __O_TMPFILE;

	if (!talih_pass2_camera_limit_scope() || !talih_pass2_camera_limit.oom)
		return 0;
	if (strcmp(name, talih_pass2_camera_limit.name)) {
		if (!(flags & mutating))
			return 0;
		/* 原生 fscreate 仍在 VFS 查找前拒绝，不作为目标打开。 */
		if (talih_pass2_camera_oom_aux(name, flags)) {
			pr_info("TALIH_PASS2_DIAG: late camera oom auxiliary after=%d path=%s flags=%#x\n",
				talih_pass2_camera_limit.open_started, name, flags);
			return -EXDEV;
		}
		talih_pass2_camera_limit.open_invalid = true;
		pr_info("TALIH_PASS2_DIAG: late camera oom unrelated open path=%.96s flags=%#x\n",
			name, flags);
		return -EXDEV;
	}
	if (talih_pass2_camera_limit.open_started) {
		talih_pass2_camera_limit.open_invalid = true;
		return -EALREADY;
	}
	talih_pass2_camera_limit.open_started = true;
	/* 实装 WriteFile 的 open(0x88241) 经 arm64 VFS 规范化后不含 O_CLOEXEC。 */
	if (flags != expected) {
		talih_pass2_camera_limit.open_invalid = true;
		pr_info("TALIH_PASS2_DIAG: late camera oom flags=%#x expected=%#x\n",
			flags, expected);
		return -EPERM;
	}
	return talih_pass2_camera_limit.open_invalid ? -EPERM : 0;
}

int talih_pass2_guard_camera_limit_parent(const char *name, const struct path *parent)
{
	const struct inode_operations *ops;

	if (!talih_pass2_camera_limit_scope())
		return 0;
	if ((talih_pass2_camera_limit.oom && (!talih_pass2_camera_limit.open_started ||
					    talih_pass2_camera_limit.open_invalid)) ||
	    strcmp(name, talih_pass2_camera_limit.name) ||
	    parent->mnt != talih_pass2_camera_limit.path.mnt ||
	    parent->dentry != talih_pass2_camera_limit.parent)
		return -EXDEV;
	ops = d_inode(parent->dentry)->i_op;
	return ops->create || ops->atomic_open ? -EXDEV : 0;
}

static int talih_pass2_check_camera_file(const struct file *file)
{
	if (!talih_pass2_camera_limit_scope())
		return 0;
	if (!(file->f_mode & FMODE_WRITE) ||
	    !path_equal(&file->f_path, &talih_pass2_camera_limit.path) ||
	    file_inode(file) != talih_pass2_camera_limit.inode)
		return -EXDEV;
	return READ_ONCE(talih_pass2_camera_limit.result) == -EINPROGRESS ? 1 : -EALREADY;
}

int talih_pass2_check_camera_limit_file(const struct file *file)
{
	int ret = talih_pass2_check_camera_file(file);

	return ret > 0 && talih_pass2_camera_limit.oom ? -EPERM : ret;
}

int talih_pass2_guard_camera_limit_open(const struct file *file, int result)
{
	int ret;

	if (!(file->f_mode & FMODE_WRITE))
		return result;
	ret = talih_pass2_check_camera_file(file);
	if (ret > 0 && talih_pass2_camera_limit.oom) {
		if (!talih_pass2_camera_limit.open_started || talih_pass2_camera_limit.open_invalid)
			return result ?: -EPERM;
		/* 保留原生拒绝；通过安全检查也不调用目标文件的 f_op。 */
		WRITE_ONCE(talih_pass2_camera_limit.lsm_result, result);
		WRITE_ONCE(talih_pass2_camera_limit.result, result ?: -EPERM);
		return result ?: -EPERM;
	}
	return result ?: (ret < 0 ? ret : 0);
}

void talih_pass2_note_camera_oom_open(const char *name, int result)
{
	if (talih_pass2_camera_limit_scope() && talih_pass2_camera_limit.oom &&
	    talih_pass2_camera_limit.open_started && !strcmp(name, talih_pass2_camera_limit.name))
		WRITE_ONCE(talih_pass2_camera_limit.open_result, result);
}

void talih_pass2_note_camera_limit(int result, bool attempted)
{
	if (!talih_pass2_camera_limit_scope() || talih_pass2_camera_limit.oom ||
	    READ_ONCE(talih_pass2_camera_limit.result) != -EINPROGRESS)
		return;
	WRITE_ONCE(talih_pass2_camera_limit.attempted, attempted);
	WRITE_ONCE(talih_pass2_camera_limit.result, result);
}

static int talih_pass2_prepare_camera_limit(const char *name, bool oom)
{
	int ret;

	if (READ_ONCE(talih_pass2_camera_limit.active))
		return -EBUSY;
	ret = talih_pass2_camera_path(name, S_IFREG, false, -1, 0,
				     &talih_pass2_camera_limit.path);
	if (ret)
		return ret;
	talih_pass2_camera_limit.parent = dget_parent(talih_pass2_camera_limit.path.dentry);
	talih_pass2_camera_limit.inode = d_inode(talih_pass2_camera_limit.path.dentry);
	talih_pass2_camera_limit.name = name;
	talih_pass2_camera_limit.oom = oom;
	talih_pass2_camera_limit.open_started = false;
	talih_pass2_camera_limit.open_invalid = false;
	talih_pass2_camera_limit.aux_seen = 0;
	talih_pass2_camera_limit.native_error = false;
	talih_pass2_camera_limit.lsm_result = -EINPROGRESS;
	talih_pass2_camera_limit.open_result = -EINPROGRESS;
	WRITE_ONCE(talih_pass2_camera_limit.attempted, false);
	WRITE_ONCE(talih_pass2_camera_limit.result, -EINPROGRESS);
	/* 持有对象引用后发布窗口，关闭前都不释放。 */
	smp_store_release(&talih_pass2_camera_limit.active, true);
	return 0;
}

static int talih_pass2_finish_camera_limit(u32 tag)
{
	int result = READ_ONCE(talih_pass2_camera_limit.result);
	bool attempted = READ_ONCE(talih_pass2_camera_limit.attempted);
	int lsm = READ_ONCE(talih_pass2_camera_limit.lsm_result);
	int open = READ_ONCE(talih_pass2_camera_limit.open_result);
	bool veto = !lsm && result == -EPERM;
	int ret = result;
	struct path path;

	if (!talih_pass2_camera_limit.active)
		return -EIO;
	if (talih_pass2_camera_limit.oom) {
		bool denied = (result == -EACCES || result == -EPERM) && lsm == result;

		ret = -EIO;
		if (tag == 1 && !attempted && talih_pass2_camera_limit.open_started &&
		    !talih_pass2_camera_limit.open_invalid && open == result &&
		    (denied || veto) && talih_pass2_camera_limit.native_error)
			ret = veto ? 0 : result;
	} else if (result == -EINPROGRESS || (!result && (!attempted || tag))) {
		ret = -EIO;
	}
	WRITE_ONCE(talih_pass2_camera_limit.active, false);
	if (!ret) {
		ret = talih_pass2_camera_path(talih_pass2_camera_limit.name, S_IFREG,
					     false, -1, 0, &path);
		if (!ret) {
			if (!path_equal(&path, &talih_pass2_camera_limit.path) ||
			    d_inode(path.dentry) != talih_pass2_camera_limit.inode)
				ret = -EXDEV;
			path_put(&path);
		}
	}
	dput(talih_pass2_camera_limit.parent);
	path_put(&talih_pass2_camera_limit.path);
	if (talih_pass2_camera_limit.oom)
		pr_info("TALIH_PASS2_DIAG: late camera oom open=%d raw=%d veto=%d invalid=%d tag=%u boundary=%d\n",
			open, lsm, veto, talih_pass2_camera_limit.open_invalid, tag, ret);
	else
		pr_info("TALIH_PASS2_DIAG: late camera hard limit result=%d attempted=%d tag=%u boundary=%d\n",
			result, attempted, tag, ret);
	return ret;
}

static int talih_pass2_check_late_tracing_on(const char *name)
{
	struct path root, path;
	int ret = talih_pass2_trace_root(&root, false);

	if (ret)
		return ret;
	ret = kern_path(name, 0, &path);
	if (!ret) {
		if (path.mnt != root.mnt || path.dentry->d_parent != root.dentry ||
		    !d_is_reg(path.dentry))
			ret = -EXDEV;
		path_put(&path);
	}
	path_put(&root);
	return ret;
}

static struct path talih_pass2_late_miui_memcg_root;
static struct path talih_pass2_late_miui_memcg_game;
static struct kernfs_node *talih_pass2_late_miui_memcg_child;
static const char *talih_pass2_late_miui_mkdir_leaf;
static bool talih_pass2_late_miui_mkdir_active;
static int talih_pass2_late_miui_mkdir_result;

enum {
	TALIH_PASS2_MIUI_MKDIR_OWNER,
	TALIH_PASS2_MIUI_MKDIR_MODE,
	TALIH_PASS2_MIUI_MKDIR_ATTRS,
};

static struct {
	unsigned int entered;
	int result[TALIH_PASS2_MIUI_MKDIR_ATTRS];
	int error;
} talih_pass2_late_miui_mkdir_attrs;

static struct {
	struct path path;
	struct inode *inode;
	umode_t mode;
	int result;
	bool chown;
	bool entered;
	bool native;
	bool active;
} talih_pass2_late_miui_attr;

static bool talih_pass2_late_miui_actor(void)
{
	return task_pid_nr(current) == 1 && current->mm == talih_pass2_second_mm;
}

static bool talih_pass2_late_miui_mkdir_scope(void)
{
	if (!talih_pass2_late_miui_actor())
		return false;
	/* 与打开 mkdir 窗口的 release 配对，先取得已固定的父目录。 */
	return smp_load_acquire(&talih_pass2_late_miui_mkdir_active);
}

int talih_pass2_begin_late_miui_mkdir(const struct path *parent, const struct dentry *child,
					umode_t mode)
{
	int ret = 0;

	if (!talih_pass2_late_miui_mkdir_scope())
		return 0;
	if (READ_ONCE(talih_pass2_late_miui_mkdir_result) != -EINPROGRESS)
		ret = -EALREADY;
	else if (!path_equal(parent, &talih_pass2_late_miui_memcg_root) ||
		 child->d_parent != parent->dentry || !d_is_negative(child) ||
		 strcmp(child->d_name.name, talih_pass2_late_miui_mkdir_leaf) || mode != 0750)
		ret = -EXDEV;
	if (ret)
		WRITE_ONCE(talih_pass2_late_miui_mkdir_result, ret);
	return ret;
}

void talih_pass2_note_late_miui_mkdir(int result)
{
	if (talih_pass2_late_miui_mkdir_scope())
		WRITE_ONCE(talih_pass2_late_miui_mkdir_result, result);
}

void talih_pass2_note_late_miui_cgroup(const struct kernfs_node *parent,
				     struct kernfs_node *child)
{
	if (!talih_pass2_late_miui_mkdir_scope() || talih_pass2_late_miui_memcg_child ||
	    !child || child->parent != parent ||
	    strcmp(child->name, talih_pass2_late_miui_mkdir_leaf) ||
	    parent != kernfs_node_from_dentry(talih_pass2_late_miui_memcg_root.dentry))
		return;
	/* 保留 cgroup_mkdir 实际创建的节点，不在 VFS 里重新推断。 */
	kernfs_get(child);
	talih_pass2_late_miui_memcg_child = child;
}

static int talih_pass2_prepare_late_miui_mkdir(const char *name)
{
#if defined(CONFIG_CGROUPS) && defined(CONFIG_MEMCG)
	struct path *root = &talih_pass2_late_miui_memcg_root;
	struct cgroup *cgrp;
	int ret;

	if (talih_pass2_late_miui_mkdir_active || talih_pass2_late_miui_memcg_child)
		return -EBUSY;
	ret = talih_pass2_camera_target(name, S_IFDIR, true, -1, 0);
	if (!ret)
		ret = talih_pass2_expect_absent(name);
	if (ret)
		return ret;
	if (!root->dentry) {
		ret = kern_path("/dev/memcg", LOOKUP_DIRECTORY, root);
		if (ret)
			return ret;
		if (root->dentry != root->mnt->mnt_root ||
		    root->dentry != root->dentry->d_sb->s_root ||
		    root->dentry->d_sb->s_magic != CGROUP_SUPER_MAGIC ||
		    __mnt_is_readonly(root->mnt))
			goto bad_root;
		cgrp = kernfs_root_from_sb(root->dentry->d_sb)->kn->priv;
		if (!cgrp || !(READ_ONCE(cgrp->root->subsys_mask) & BIT(memory_cgrp_id)))
			goto bad_root;
	}
	talih_pass2_late_miui_mkdir_leaf = kbasename(name);
	talih_pass2_late_miui_mkdir_attrs.entered = 0;
	talih_pass2_late_miui_mkdir_attrs.result[TALIH_PASS2_MIUI_MKDIR_OWNER] = -EINPROGRESS;
	talih_pass2_late_miui_mkdir_attrs.result[TALIH_PASS2_MIUI_MKDIR_MODE] = -EINPROGRESS;
	talih_pass2_late_miui_mkdir_attrs.error = 0;
	WRITE_ONCE(talih_pass2_late_miui_mkdir_result, -EINPROGRESS);
	/* 在运行这一条原生 mkdir 以前固定它的父目录。 */
	smp_store_release(&talih_pass2_late_miui_mkdir_active, true);
	return 0;
bad_root:
	path_put(root);
	root->dentry = NULL;
	return -EXDEV;
#else
	return -EOPNOTSUPP;
#endif
}

static int talih_pass2_finish_late_miui_mkdir(const char *name, u32 tag)
{
	struct path *root = &talih_pass2_late_miui_memcg_root;
	const char *leaf = kbasename(name);
	struct path path;
	struct inode *inode;
	int ret = READ_ONCE(talih_pass2_late_miui_mkdir_result);
	unsigned int entered = talih_pass2_late_miui_mkdir_attrs.entered;
	int owner = talih_pass2_late_miui_mkdir_attrs.result[TALIH_PASS2_MIUI_MKDIR_OWNER];
	int mode_result = talih_pass2_late_miui_mkdir_attrs.result[TALIH_PASS2_MIUI_MKDIR_MODE];
	int error = talih_pass2_late_miui_mkdir_attrs.error;

	if (!root->dentry)
		return -EIO;
	WRITE_ONCE(talih_pass2_late_miui_mkdir_active, false);
	pr_info("TALIH_PASS2_DIAG: late MIUI %s mkdir=%d tag=%u\n", leaf, ret, tag);
	pr_info("TALIH_PASS2_DIAG: late MIUI %s mkdir attrs entered=%u owner=%d mode=%d error=%d\n",
		leaf, entered, owner, mode_result, error);
	if (ret == -EINPROGRESS || !ret) {
		if (error)
			ret = error;
		else if (ret || tag || !talih_pass2_late_miui_memcg_child ||
			 (entered && (entered != TALIH_PASS2_MIUI_MKDIR_ATTRS ||
				      owner || mode_result)))
			ret = -EIO;
	}
	if (!ret) {
		ret = talih_pass2_camera_path(name, S_IFDIR, false, -1, 0, &path);
		if (!ret) {
			unsigned int mode, uid, gid;
			bool same;

			inode = d_inode(path.dentry);
			mode = READ_ONCE(inode->i_mode) & S_IALLUGO;
			uid = i_uid_read(inode);
			gid = i_gid_read(inode);
			same = path.mnt == root->mnt && path.dentry->d_parent == root->dentry &&
				kernfs_node_from_dentry(path.dentry) ==
				talih_pass2_late_miui_memcg_child;
			if (!same || mode != 0750 || uid != 1000 || gid != 1000)
				ret = -EXDEV;
			pr_info("TALIH_PASS2_DIAG: late MIUI %s mode=%04o uid=%u gid=%u identity=%d result=%d\n",
				leaf, mode, uid, gid, same, ret);
			if (!ret && !strcmp(leaf, "game"))
				talih_pass2_late_miui_memcg_game = path;
			else
				path_put(&path);
		}
	}
	if (talih_pass2_late_miui_memcg_child) {
		kernfs_put(talih_pass2_late_miui_memcg_child);
		talih_pass2_late_miui_memcg_child = NULL;
	}
	return ret;
}

static void talih_pass2_put_late_miui_paths(void)
{
	struct path *root = &talih_pass2_late_miui_memcg_root;
	struct path *game = &talih_pass2_late_miui_memcg_game;

	if (game->dentry) {
		path_put(game);
		game->dentry = NULL;
	}
	if (root->dentry) {
		path_put(root);
		root->dentry = NULL;
	}
}

static bool talih_pass2_late_miui_attr_scope(void)
{
	if (!talih_pass2_late_miui_actor())
		return false;
	/* 与打开 setattr 窗口的 release 配对。 */
	return smp_load_acquire(&talih_pass2_late_miui_attr.active);
}

static bool talih_pass2_late_miui_new_dir(const struct vfsmount *mnt, struct dentry *dentry)
{
	const struct path *root = &talih_pass2_late_miui_memcg_root;

	return talih_pass2_late_miui_mkdir_result == 0 &&
		talih_pass2_late_miui_memcg_child && mnt == root->mnt &&
		dentry->d_parent == root->dentry && d_is_dir(dentry) &&
		kernfs_node_from_dentry(dentry) == talih_pass2_late_miui_memcg_child;
}

static bool talih_pass2_late_miui_same_attr(const struct vfsmount *mnt, struct dentry *dentry)
{
	return mnt == talih_pass2_late_miui_attr.path.mnt &&
		dentry == talih_pass2_late_miui_attr.path.dentry &&
		d_inode(dentry) == talih_pass2_late_miui_attr.inode;
}

static bool talih_pass2_late_miui_system_owner(const struct iattr *attr)
{
	return uid_eq(attr->ia_uid, KUIDT_INIT(1000)) && gid_eq(attr->ia_gid, KGIDT_INIT(1000));
}

static int talih_pass2_guard_late_miui_mkdir_attr(const struct vfsmount *mnt,
						 struct dentry *dentry,
						 const struct iattr *attr, int result)
{
	unsigned int step = talih_pass2_late_miui_mkdir_attrs.entered;
	unsigned int valid = attr->ia_valid;
	int ret = result ?: talih_pass2_late_miui_mkdir_attrs.error;

	/* EEXIST 不能授权给原有目录补 chown 或 chmod。 */
	if (!ret && !talih_pass2_late_miui_new_dir(mnt, dentry))
		ret = -EXDEV;
	if (!ret) {
		switch (step) {
		case TALIH_PASS2_MIUI_MKDIR_OWNER:
			if (valid != (ATTR_CTIME | ATTR_UID | ATTR_GID) ||
			    !talih_pass2_late_miui_system_owner(attr))
				ret = -EXDEV;
			break;
		case TALIH_PASS2_MIUI_MKDIR_MODE:
			if (talih_pass2_late_miui_mkdir_attrs.result[TALIH_PASS2_MIUI_MKDIR_OWNER])
				ret = -EIO;
			else if (valid != (ATTR_CTIME | ATTR_MODE) ||
				 attr->ia_mode != (S_IFDIR | 0750))
				ret = -EXDEV;
			break;
		default:
			ret = -EALREADY;
			break;
		}
	}
	if (!ret) {
		talih_pass2_late_miui_mkdir_attrs.entered++;
	} else if (!talih_pass2_late_miui_mkdir_attrs.error) {
		talih_pass2_late_miui_mkdir_attrs.error = ret;
		pr_info("TALIH_PASS2_DIAG: late MIUI mkdir attr rejected step=%u valid=%#x mode=%#o raw=%d result=%d\n",
			step, valid, valid & ATTR_MODE ? attr->ia_mode : 0, result, ret);
	}
	return ret;
}

int talih_pass2_guard_late_miui_attr(const struct vfsmount *mnt, struct dentry *dentry,
				    const struct iattr *attr, int result)
{
	const unsigned int owner_valid = ATTR_CTIME | ATTR_UID | ATTR_GID;
	unsigned int valid = attr->ia_valid;
	bool request;

	if (talih_pass2_late_miui_mkdir_scope())
		return talih_pass2_guard_late_miui_mkdir_attr(mnt, dentry, attr, result);
	if (!talih_pass2_late_miui_attr_scope())
		return result;
	if (talih_pass2_late_miui_attr.entered) {
		if (!talih_pass2_late_miui_attr.result ||
		    talih_pass2_late_miui_attr.result == -EINPROGRESS)
			talih_pass2_late_miui_attr.result = result ?: -EALREADY;
		return result ?: -EALREADY;
	}
	talih_pass2_late_miui_attr.entered = true;
	if (talih_pass2_late_miui_attr.chown)
		request = (valid & ~ATTR_KILL_PRIV) ==
			(owner_valid | ATTR_KILL_SUID | ATTR_KILL_SGID) &&
			talih_pass2_late_miui_system_owner(attr);
	else
		request = valid == (ATTR_MODE | ATTR_CTIME) &&
			attr->ia_mode == (S_IFREG | 0660);
	if (!result && (!request || !talih_pass2_late_miui_same_attr(mnt, dentry)))
		result = -EXDEV;
	if (result)
		talih_pass2_late_miui_attr.result = result;
	return result;
}

void talih_pass2_note_late_miui_attr(const struct vfsmount *mnt, struct dentry *dentry, int result)
{
	if (talih_pass2_late_miui_mkdir_scope()) {
		unsigned int entered = talih_pass2_late_miui_mkdir_attrs.entered;

		if (entered && entered <= TALIH_PASS2_MIUI_MKDIR_ATTRS &&
		    talih_pass2_late_miui_new_dir(mnt, dentry) &&
		    talih_pass2_late_miui_mkdir_attrs.result[entered - 1] == -EINPROGRESS) {
			talih_pass2_late_miui_mkdir_attrs.result[entered - 1] = result;
			if (result && !talih_pass2_late_miui_mkdir_attrs.error)
				talih_pass2_late_miui_mkdir_attrs.error = result;
		}
		return;
	}
	if (talih_pass2_late_miui_attr_scope() && talih_pass2_late_miui_attr.entered &&
	    talih_pass2_late_miui_attr.result == -EINPROGRESS &&
	    talih_pass2_late_miui_same_attr(mnt, dentry)) {
		talih_pass2_late_miui_attr.native = true;
		talih_pass2_late_miui_attr.result = result;
	}
}

static int talih_pass2_late_miui_control_path(const struct talih_pass2_rc_command *entry,
					     struct path *path, struct kernfs_node **node)
{
	const struct path *parent = entry->line <= 21 ? &talih_pass2_late_miui_memcg_root :
		&talih_pass2_late_miui_memcg_game;
	const char *name = entry->args[!strcmp(entry->args[0], "chown") ? 3 : 2];
	struct kernfs_node *kn;
	int ret;

	if (!parent->dentry)
		return -EIO;
	ret = talih_pass2_camera_path(name, S_IFREG, false, -1, 0, path);
	if (ret)
		return ret;
	kn = kernfs_node_from_dentry(path->dentry);
	if (path->mnt != parent->mnt || path->dentry->d_parent != parent->dentry ||
	    !kn || kn->parent != kernfs_node_from_dentry(parent->dentry) ||
	    strcmp(kn->name, kbasename(name))) {
		path_put(path);
		return -EXDEV;
	}
	*node = kn;
	return 0;
}

static int talih_pass2_prepare_late_miui_controls(const struct talih_pass2_rc_command *entry)
{
#if defined(CONFIG_CGROUPS) && defined(CONFIG_MEMCG)
	struct path paths[TALIH_PASS2_MIUI_CONTROLS];
	struct kernfs_node *nodes[TALIH_PASS2_MIUI_CONTROLS];
	unsigned int i;
	int ret = 0;

	for (i = 0; i < ARRAY_SIZE(paths); i++) {
		ret = talih_pass2_late_miui_control_path(entry + 2 * i, &paths[i], &nodes[i]);
		if (ret) {
			pr_info("TALIH_PASS2_DIAG: late MIUI content guard missing line=%u result=%d\n",
				entry[2 * i].line, ret);
			break;
		}
	}
	if (!ret)
		ret = talih_pass2_protect_late_miui_nodes(nodes);
	pr_info("TALIH_PASS2_DIAG: late MIUI content guard nodes=%u result=%d\n", i, ret);
	while (i)
		path_put(&paths[--i]);
	return ret;
#else
	return -EOPNOTSUPP;
#endif
}

static int talih_pass2_prepare_late_miui_attr(const struct talih_pass2_rc_command *entry)
{
#if defined(CONFIG_CGROUPS) && defined(CONFIG_MEMCG)
	bool chown = !strcmp(entry->args[0], "chown");
	struct path path;
	struct inode *inode;
	struct kernfs_node *kn;
	umode_t mode;
	int ret;

	if (talih_pass2_late_miui_attr.path.dentry)
		return -EBUSY;
	ret = talih_pass2_late_miui_control_path(entry, &path, &kn);
	if (ret)
		return ret;
	inode = d_inode(path.dentry);
	mode = READ_ONCE(inode->i_mode) & S_IALLUGO;
	if (!talih_pass2_late_miui_node_protected(kn) || mode & ~0777 ||
	    (!chown && (i_uid_read(inode) != 1000 || i_gid_read(inode) != 1000))) {
		path_put(&path);
		return -EXDEV;
	}
	talih_pass2_late_miui_attr.path = path;
	talih_pass2_late_miui_attr.inode = inode;
	talih_pass2_late_miui_attr.mode = chown ? mode : 0660;
	talih_pass2_late_miui_attr.result = -EINPROGRESS;
	talih_pass2_late_miui_attr.chown = chown;
	talih_pass2_late_miui_attr.entered = false;
	talih_pass2_late_miui_attr.native = false;
	/* 发布已持引用的路径和这一条请求的回执状态。 */
	smp_store_release(&talih_pass2_late_miui_attr.active, true);
	return 0;
#else
	return -EOPNOTSUPP;
#endif
}

static int talih_pass2_finish_late_miui_attr(const struct talih_pass2_rc_command *entry, u32 tag)
{
	bool same = false;
	unsigned int mode = 0, uid = -1, gid = -1;
	int result = talih_pass2_late_miui_attr.result;
	int ret = result;
	struct path path;
	struct inode *inode;
	struct kernfs_node *kn;

	WRITE_ONCE(talih_pass2_late_miui_attr.active, false);
	if (ret == -EINPROGRESS || (!ret && (tag || !talih_pass2_late_miui_attr.native)))
		ret = -EIO;
	if (!ret) {
		ret = talih_pass2_late_miui_control_path(entry, &path, &kn);
		if (!ret) {
			inode = d_inode(path.dentry);
			same = talih_pass2_late_miui_same_attr(path.mnt, path.dentry);
			mode = READ_ONCE(inode->i_mode) & S_IALLUGO;
			uid = i_uid_read(inode);
			gid = i_gid_read(inode);
			if (!same || mode != talih_pass2_late_miui_attr.mode ||
			    uid != 1000 || gid != 1000)
				ret = -EXDEV;
			path_put(&path);
		}
	}
	pr_info("TALIH_PASS2_DIAG: late MIUI attr line=%u setattr=%d native=%d tag=%u\n",
		entry->line, result, talih_pass2_late_miui_attr.native, tag);
	pr_info("TALIH_PASS2_DIAG: late MIUI attr state mode=%04o uid=%u gid=%u identity=%d result=%d\n",
		mode, uid, gid, same, ret);
	path_put(&talih_pass2_late_miui_attr.path);
	talih_pass2_late_miui_attr.path.dentry = NULL;
	return ret;
}

static const char *talih_pass2_late_source(unsigned int i)
{
	if (i < TALIH_PASS2_LATE_VENDOR)
		return TALIH_PASS2_MAIN_RC;
	if (i < TALIH_PASS2_LATE_ATRACE)
		return talih_pass2_rc_profiles[TALIH_PASS2_VENDOR_HW].path;
	if (i < TALIH_PASS2_LATE_CAMERA)
		return TALIH_PASS2_ATRACE_RC;
	if (i < TALIH_PASS2_LATE_MIUI_MEMCG)
		return TALIH_PASS2_CAMERA_RC;
	return TALIH_PASS2_MIUI_EXT_RC;
}

static int talih_pass2_prepare_late(unsigned long action, unsigned long cmd,
				   unsigned long begin, unsigned long end,
				   bool subcontext, u16 *id)
{
	const struct talih_pass2_rc_profile *vendor =
		&talih_pass2_rc_profiles[TALIH_PASS2_VENDOR_HW];
	unsigned int i = talih_pass2_late_next;
	const struct talih_pass2_rc_command *entry;
	const char *source;
	int ret = 0;

	if (i >= ARRAY_SIZE(talih_pass2_late_commands) ||
	    subcontext != (i >= TALIH_PASS2_LATE_VENDOR && i < TALIH_PASS2_LATE_ATRACE))
		return -ECANCELED;
	entry = &talih_pass2_late_commands[i];
	source = talih_pass2_late_source(i);
	if (!talih_pass2_match_rc(entry, action, cmd, begin, end, source))
		return -ECANCELED;
	*id = TALIH_PASS2_LATE_START + i;
	if (!i)
		ret = talih_pass2_verify_rc(source, 76289, 0x9c8091a1);
	else if (i == TALIH_PASS2_LATE_VENDOR)
		ret = talih_pass2_verify_rc(source, vendor->size, vendor->crc);
	else if (i == TALIH_PASS2_LATE_ATRACE)
		ret = talih_pass2_verify_rc(source, 30363, 0x1120a114);
	else if (i == TALIH_PASS2_LATE_CAMERA)
		ret = talih_pass2_verify_rc(source, 11052, 0xbc24b3e2);
	else if (i == TALIH_PASS2_LATE_MIUI_MEMCG)
		ret = talih_pass2_verify_rc(source, 16968, 0x2d181da1);
	if (ret)
		return ret;
	if (i >= TALIH_PASS2_LATE_MIUI_MEMCG) {
		if (!strcmp(entry->args[0], "mkdir"))
			return talih_pass2_prepare_late_miui_mkdir(entry->args[1]);
		if (entry->line == 20)
			ret = talih_pass2_prepare_late_miui_controls(entry);
		return ret ? ret : talih_pass2_prepare_late_miui_attr(entry);
	}
	if (i >= TALIH_PASS2_LATE_ATRACE && i < TALIH_PASS2_LATE_CAMERA) {
		if (!strcmp(entry->args[0], "chmod"))
			return talih_pass2_prepare_trace(entry);
		if (talih_pass2_late_is_copy(entry)) {
			ret = talih_pass2_verify_rc(TALIH_PASS2_SYNTH_CONFIG, 114, 0xa95bb6b4);
			return ret ? ret : talih_pass2_prepare_absent_open(entry);
		}
		if (entry->line == 337)
			return talih_pass2_prepare_absent_open(entry);
		if (entry->line == 338)
			return talih_pass2_check_late_tracing_on(entry->args[1]);
	}
	if (i >= TALIH_PASS2_LATE_CAMERA) {
		if (entry->line == 144)
			return talih_pass2_prepare_absent_open(entry);
		if (entry->line == 146) {
			talih_pass2_report_limit_snapshot();
			return talih_pass2_prepare_camera_limit(entry->args[1], false);
		}
		if (entry->line == 147)
			return talih_pass2_prepare_camera_limit(entry->args[1], true);
		return talih_pass2_check_camera(entry, false);
	}
	if (!strcmp(entry->args[0], "write"))
		return talih_pass2_late_node(entry->args[1], i == TALIH_PASS2_LATE_VENDOR + 1 ?
					    SYSFS_MAGIC : PROC_SUPER_MAGIC);
	return 0;
}

static void talih_pass2_finish_late(unsigned int i, u32 tag)
{
	const struct talih_pass2_rc_command *entry;
	bool bootprof_denied, trace;
	int ret;

	if (i != talih_pass2_late_next || i >= ARRAY_SIZE(talih_pass2_late_commands))
		talih_pass2_stop_service(-EIO);
	entry = &talih_pass2_late_commands[i];
	trace = i >= TALIH_PASS2_LATE_ATRACE && i < TALIH_PASS2_LATE_CAMERA &&
		!strcmp(entry->args[0], "chmod");
	/* 仅接受已匹配的非必要 bootprof 打点拒绝。 */
	bootprof_denied = tag == 1 && !i && talih_pass2_late_bootprof_eacces;
	ret = tag && !bootprof_denied ? -EIO : 0;
	if (bootprof_denied)
		pr_info("TALIH_PASS2_DIAG: late-init bootprof open denial preserved line=%u\n",
			entry->line);
	if (READ_ONCE(talih_pass2_absent.entry) == entry)
		ret = talih_pass2_finish_absent_open(entry, tag);
	else if (trace)
		ret = talih_pass2_finish_trace(entry, tag);
	else if (i >= TALIH_PASS2_LATE_MIUI_MEMCG) {
		if (!strcmp(entry->args[0], "mkdir"))
			ret = talih_pass2_finish_late_miui_mkdir(entry->args[1], tag);
		else
			ret = talih_pass2_finish_late_miui_attr(entry, tag);
		if (ret || i + 1 == ARRAY_SIZE(talih_pass2_late_commands))
			talih_pass2_put_late_miui_paths();
	} else if (i >= TALIH_PASS2_LATE_CAMERA && (entry->line == 146 || entry->line == 147))
		ret = talih_pass2_finish_camera_limit(tag);
	else if (!ret && i >= TALIH_PASS2_LATE_CAMERA)
		ret = talih_pass2_check_camera(entry, true);
	if (!trace)
		pr_info("TALIH_PASS2_DIAG: late-init file=%s line=%u tag=%u boundary=%d\n",
			kbasename(talih_pass2_late_source(i)), entry->line, tag, ret);
	if (ret)
		talih_pass2_stop_service(ret);
	if (++talih_pass2_late_next == ARRAY_SIZE(talih_pass2_late_commands))
		pr_info("TALIH_PASS2_DIAG: late-init batch done=%u\n", talih_pass2_late_next);
}

static bool talih_pass2_early_fs_bootprof_scope(void)
{
	return task_pid_nr(current) == 1 && current->mm == READ_ONCE(talih_pass2_second_mm) &&
		READ_ONCE(talih_pass2_followup_line) == TALIH_PASS2_EARLY_FS_BOOTPROF &&
		READ_ONCE(talih_pass2_action_active) &&
		READ_ONCE(talih_pass2_early_fs_bootprof.active);
}

int talih_pass2_begin_bootprof_open(const char *name, int flags)
{
	const int expected = O_WRONLY | O_NOFOLLOW | O_CREAT | O_TRUNC | O_LARGEFILE;
	bool after = talih_pass2_early_fs_bootprof.started;

	if (!talih_pass2_early_fs_bootprof_scope())
		return 0;
	if (!strcmp(name, TALIH_PASS2_BOOTPROF_NODE)) {
		if (after || flags != expected || talih_pass2_early_fs_bootprof.invalid) {
			talih_pass2_early_fs_bootprof.invalid = true;
			pr_info("TALIH_PASS2_DIAG: early-fs bootprof unexpected open flags=%#x after=%d\n",
				flags, after);
			return after ? -EALREADY : -EXDEV;
		}
		talih_pass2_early_fs_bootprof.started = true;
		return 0;
	}
	if (!(flags & (O_ACCMODE | O_CREAT | O_TRUNC | __O_TMPFILE)))
		return 0;
	/* 与 WriteFile 的已证附带打开一致，不进入 VFS 或改 proc attr。 */
	if (flags == (O_RDWR | O_LARGEFILE) &&
	    !strcmp(name, "/proc/thread-self/attr/fscreate") &&
	    !(talih_pass2_early_fs_bootprof.aux_seen & BIT(after)) &&
	    (!after || talih_pass2_early_fs_bootprof.open_result != -EINPROGRESS)) {
		talih_pass2_early_fs_bootprof.aux_seen |= BIT(after);
		pr_info("TALIH_PASS2_DIAG: early-fs bootprof fscreate denied after=%d\n", after);
	} else {
		talih_pass2_early_fs_bootprof.invalid = true;
		pr_info("TALIH_PASS2_DIAG: early-fs bootprof unrelated open path=%s flags=%#x\n",
			name, flags);
	}
	return -EXDEV;
}

int talih_pass2_check_bootprof_parent(const char *name, const struct path *parent)
{
	const struct path *path = &talih_pass2_early_fs_bootprof.path;
	const struct inode_operations *ops;

	if (!talih_pass2_early_fs_bootprof_scope() || strcmp(name, TALIH_PASS2_BOOTPROF_NODE))
		return 0;
	ops = d_inode(parent->dentry)->i_op;
	if (!talih_pass2_early_fs_bootprof.started || parent->mnt != path->mnt ||
	    parent->dentry != path->dentry->d_parent || ops->create || ops->atomic_open) {
		talih_pass2_early_fs_bootprof.invalid = true;
		return -EXDEV;
	}
	talih_pass2_early_fs_bootprof.parent_seen = true;
	return 0;
}

int talih_pass2_check_bootprof_leaf(const char *name, const struct dentry *leaf)
{
	if (!talih_pass2_early_fs_bootprof_scope() || strcmp(name, TALIH_PASS2_BOOTPROF_NODE))
		return 0;
	if (!talih_pass2_early_fs_bootprof.parent_seen ||
	    leaf != talih_pass2_early_fs_bootprof.path.dentry || !d_is_reg(leaf)) {
		talih_pass2_early_fs_bootprof.invalid = true;
		return -EXDEV;
	}
	talih_pass2_early_fs_bootprof.leaf_seen = true;
	return 0;
}

int talih_pass2_note_bootprof_may_open(const char *name, const struct path *path, int result)
{
	if (!talih_pass2_early_fs_bootprof_scope() || strcmp(name, TALIH_PASS2_BOOTPROF_NODE))
		return result;
	/* follow_managed 之后，以实际接受 may_open 的挂载和节点为准。 */
	if (!talih_pass2_early_fs_bootprof.leaf_seen || talih_pass2_early_fs_bootprof.may_seen ||
	    !path_equal(path, &talih_pass2_early_fs_bootprof.path)) {
		talih_pass2_early_fs_bootprof.invalid = true;
		return result ?: -EXDEV;
	}
	talih_pass2_early_fs_bootprof.may_seen = true;
	talih_pass2_early_fs_bootprof.may_result = result;
	return result;
}

int talih_pass2_guard_bootprof_open(const struct file *file, int result)
{
	if (!talih_pass2_early_fs_bootprof_scope() || !(file->f_mode & FMODE_WRITE))
		return result;
	if (!talih_pass2_early_fs_bootprof.may_seen || talih_pass2_early_fs_bootprof.may_result ||
	    !path_equal(&file->f_path, &talih_pass2_early_fs_bootprof.path) ||
	    talih_pass2_early_fs_bootprof.lsm_seen) {
		talih_pass2_early_fs_bootprof.invalid = true;
		return result ?: -EXDEV;
	}
	talih_pass2_early_fs_bootprof.lsm_seen = true;
	talih_pass2_early_fs_bootprof.lsm_result = result;
	if (result)
		return result;
	/* 放行不是本门的验收结果，不调用 fops 或打开可写 FD。 */
	talih_pass2_early_fs_bootprof.veto = true;
	return -EPERM;
}

void talih_pass2_note_bootprof_open(const char *name, int result)
{
	if (talih_pass2_early_fs_bootprof_scope() && talih_pass2_early_fs_bootprof.started &&
	    !strcmp(name, TALIH_PASS2_BOOTPROF_NODE))
		talih_pass2_early_fs_bootprof.open_result = result;
}

static int talih_pass2_prepare_early_fs_bootprof(void)
{
	struct path *path = &talih_pass2_early_fs_bootprof.path;
	int ret;

	ret = talih_pass2_verify_rc(TALIH_PASS2_MAIN_RC, 76289, 0x9c8091a1);
	if (ret)
		return ret;
	memset(&talih_pass2_early_fs_bootprof, 0, sizeof(talih_pass2_early_fs_bootprof));
	ret = kern_path(TALIH_PASS2_BOOTPROF_NODE, 0, path);
	if (ret)
		return ret;
	if (!d_is_reg(path->dentry) || path->dentry->d_sb->s_magic != PROC_SUPER_MAGIC ||
	    path->dentry->d_parent != path->mnt->mnt_root ||
	    path->mnt->mnt_root != path->dentry->d_sb->s_root) {
		path_put(path);
		return -EXDEV;
	}
	talih_pass2_early_fs_bootprof.open_result = -EINPROGRESS;
	talih_pass2_early_fs_bootprof.may_result = -EINPROGRESS;
	talih_pass2_early_fs_bootprof.lsm_result = -EINPROGRESS;
	talih_pass2_early_fs_bootprof_eacces = false;
	WRITE_ONCE(talih_pass2_early_fs_bootprof.active, true);
	return 0;
}

static int talih_pass2_finish_early_fs_bootprof(u32 tag)
{
	struct path path, *pin = &talih_pass2_early_fs_bootprof.path;
	int open = talih_pass2_early_fs_bootprof.open_result;
	int may = talih_pass2_early_fs_bootprof.may_result;
	int lsm = talih_pass2_early_fs_bootprof.lsm_result;
	bool seen = talih_pass2_early_fs_bootprof.lsm_seen;
	bool resolved = talih_pass2_early_fs_bootprof.may_seen;
	bool veto = talih_pass2_early_fs_bootprof.veto;
	int ret = -EIO;

	/* 失败停车不会返回调用方，先收掉本条窗口再释放路径。 */
	WRITE_ONCE(talih_pass2_early_fs_bootprof.active, false);
	if (!talih_pass2_early_fs_bootprof.invalid && resolved && !veto && open == -EACCES &&
	    ((may == -EACCES && !seen) || (!may && seen && lsm == -EACCES)) &&
	    tag == 1 && talih_pass2_early_fs_bootprof_eacces) {
		ret = kern_path(TALIH_PASS2_BOOTPROF_NODE, 0, &path);
		if (!ret) {
			if (!path_equal(&path, pin))
				ret = -EXDEV;
			path_put(&path);
		}
	}
	pr_info("TALIH_PASS2_DIAG: early-fs L681 open=%d resolved=%d may=%d lsm_seen=%d raw=%d veto=%d invalid=%d tag=%u boundary=%d\n",
		open, resolved, may, seen, lsm, veto,
		talih_pass2_early_fs_bootprof.invalid, tag, ret);
	path_put(pin);
	pin->dentry = NULL;
	return ret;
}

static bool talih_pass2_read_property_enabled(u8 *enabled)
{
	return talih_pass2_read_user(talih_pass2_init_bias + TALIH_PASS2_PROPERTY_TRIGGERS_ENABLED,
				    enabled, sizeof(*enabled));
}

static bool talih_pass2_init_functor(unsigned long addr, unsigned long target)
{
	unsigned long bias = talih_pass2_init_bias;
	unsigned long functor[2], invoke;

	return talih_pass2_read_user(addr, functor, sizeof(functor)) &&
		functor[0] == bias + TALIH_PASS2_CGROUP_VTABLE &&
		functor[1] == bias + target &&
		talih_pass2_read_user(functor[0] + 0x30, &invoke, sizeof(invoke)) &&
		invoke == bias + TALIH_PASS2_CGROUP_THUNK;
}

static int talih_pass2_prepare_vold_lookup(void)
{
	static const char * const names[] = { "/data", "/storage", "/metadata" };
	unsigned int i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(names); i++) {
		struct path path;
		struct super_block *sb;
		bool ro;

		ret = kern_path(names[i], LOOKUP_DIRECTORY, &path);
		if (ret)
			return ret;
		sb = path.dentry->d_sb;
		if (i < 2)
			ro = talih_pass2_ro_erofs(&path);
		else
			ro = path.dentry == path.mnt->mnt_root && sb->s_magic == EXT4_SUPER_MAGIC &&
				sb_rdonly(sb) && __mnt_is_readonly(path.mnt);
		path_put(&path);
		if (!ro)
			return -EXDEV;
	}
	return talih_pass2_verify_rc(TALIH_PASS2_VOLD_RC, 377, 0xa93b95ee);
}

#define TALIH_PASS2_D0_EXEC 0x8603U
/*
 * R70：客户端改为主 rc L692 的原生 exec，命令与域都由 init 原生给出，
 * 不再依赖 system_ext 的 zz rc，也不经 shell 中转。
 */
#define TALIH_PASS2_D0_CLIENT "/system/bin/vdc"
#define TALIH_PASS2_D0_ARGV "/system/bin/vdc\0checkpoint\0markBootAttempt"
#define TALIH_PASS2_D0_DOMAIN "u:r:vdc:s0"
#define TALIH_PASS2_D0_UID 1000
#define TALIH_PASS2_D0_NAME "vold"
#define TALIH_PASS2_D0_ELF_SIZE 119976
#define TALIH_PASS2_D0_ELF_CRC 0x31fb5054U

enum talih_pass2_d0_step {
	TALIH_D0_WAIT_PING,
	TALIH_D0_PING_REQUEST,
	TALIH_D0_PING_DISPATCHED,
	TALIH_D0_PING_REPLY,
	TALIH_D0_WAIT_CHECK,
	TALIH_D0_CHECK_REQUEST,
	TALIH_D0_CHECK_DISPATCHED,
	TALIH_D0_CHECK_REPLY,
	TALIH_D0_CHECK_COPIED,
};

static struct {
	struct path binder;
	struct task_struct *parent, *client;
	struct mm_struct *shell_mm, *client_mm;
	unsigned long manager_bias;
	enum talih_pass2_d0_step step;
	u32 request, reply;
	int result;
	bool enabled, manager_parked, manager_released, client_ready;
	bool find_seen, find_allowed;
} talih_pass2_d0;
static DEFINE_SPINLOCK(talih_pass2_d0_lock);
static DECLARE_COMPLETION(talih_pass2_d0_release_manager);
static DECLARE_COMPLETION(talih_pass2_d0_done);
static DECLARE_COMPLETION(talih_pass2_d0_park);

static void talih_pass2_d0_park_actor(struct callback_head *work)
{
	if (!(current->flags & PF_EXITING))
		wait_for_completion(&talih_pass2_d0_park);
}

static struct callback_head talih_pass2_d0_park_manager = {
	.func = talih_pass2_d0_park_actor,
};

static bool talih_pass2_d0_active(void)
{
	/* Inspect the binder and parent pins only after publication by PID 1. */
	return smp_load_acquire(&talih_pass2_d0.enabled);
}

static bool talih_pass2_d0_client_task(void)
{
	return current == READ_ONCE(talih_pass2_d0.client);
}

static bool talih_pass2_d0_released(void)
{
	/* Paired with publication after native request enqueue. */
	return smp_load_acquire(&talih_pass2_d0.manager_released);
}

static bool talih_pass2_d0_client_committed(void)
{
	if (!talih_pass2_d0_active() || !talih_pass2_d0_client_task())
		return false;
	/* The new mm and result probe precede client_ready. */
	return smp_load_acquire(&talih_pass2_d0.client_ready) &&
	       current->mm == READ_ONCE(talih_pass2_d0.client_mm);
}

static bool talih_pass2_d0_same_binder(const struct path *path, const struct path *expected)
{
	return path->dentry == expected->dentry && path->mnt->mnt_root == expected->mnt->mnt_root &&
	       path->mnt->mnt_sb == expected->mnt->mnt_sb;
}

static void talih_pass2_d0_terminal(int result)
{
	bool notify = false, park = false;

	spin_lock(&talih_pass2_d0_lock);
	if (talih_pass2_d0.enabled && talih_pass2_d0.result == -EINPROGRESS) {
		talih_pass2_d0.result = result;
		park = talih_pass2_d0.manager_released;
		/* Close the window before handing the terminal result to PID 1. */
		smp_store_release(&talih_pass2_d0.enabled, false);
		/* Drop the manager role as well, otherwise later transactions stay degraded. */
		talih_pass2_d0.manager_released = false;
		notify = true;
	}
	spin_unlock(&talih_pass2_d0_lock);
	/* The one terminal owner can repark the manager on its next return to EL0. */
	if (park)
		task_work_add(READ_ONCE(talih_pass2_manager->task),
			      &talih_pass2_d0_park_manager, true);
	if (notify)
		complete(&talih_pass2_d0_done);
}

static int talih_pass2_prepare_d0(void)
{
	struct path binder;
	int ret;

	/* Pairs with the manager's park after both probe sets were armed. */
	if (!smp_load_acquire(&talih_pass2_d0.manager_parked) ||
	    !READ_ONCE(talih_pass2_d0.manager_bias) ||
	    !READ_ONCE(talih_pass2_manager_loop_entered) ||
	    !talih_pass2_manager->binder.dentry)
		return -EPROTO;
	/* 主 rc 身份已由 L618 入口的 verify_rc 固定，这里只复核 vold 前置。 */
	ret = talih_pass2_prepare_vold_lookup();
	if (ret)
		return ret;
	ret = kern_path("/dev/binder", LOOKUP_FOLLOW, &binder);
	if (ret)
		return ret;
	if (!talih_pass2_d0_same_binder(&binder, &talih_pass2_manager->binder)) {
		path_put(&binder);
		return -EXDEV;
	}
	/* Hold the native path and process identities until the diagnostic reboot. */
	spin_lock(&talih_pass2_d0_lock);
	talih_pass2_d0.binder = binder;
	talih_pass2_d0.parent = current;
	talih_pass2_d0.result = -EINPROGRESS;
	/* Publish the complete gate to the admitted child and Binder. */
	smp_store_release(&talih_pass2_d0.enabled, true);
	spin_unlock(&talih_pass2_d0_lock);
	pr_info("TALIH_PASS2_DIAG: D0 native exec admitted after late-init; manager parked\n");
	return 0;
}

static void __noreturn talih_pass2_finish_d0(u32 tag)
{
	struct task_struct *client;
	int ret, exit_state;
	unsigned int step;

	if (!tag)
		wait_for_completion_timeout(&talih_pass2_d0_done, 12 * HZ);
	talih_pass2_d0_terminal(tag ? -EIO : -ETIMEDOUT);
	spin_lock(&talih_pass2_d0_lock);
	step = talih_pass2_d0.step;
	ret = tag ? -EIO : talih_pass2_d0.result;
	spin_unlock(&talih_pass2_d0_lock);
	client = READ_ONCE(talih_pass2_d0.client);
	exit_state = client ? READ_ONCE(client->exit_state) : 0;
	if (exit_state)
		pr_info("TALIH_PASS2_DIAG: D0 native client exited state=%d code=%d\n",
			exit_state, READ_ONCE(client->exit_code));
	pr_info("TALIH_PASS2_DIAG: D0 exec tag=%u step=%u result=%d; vold not admitted\n",
		tag, step, ret);
	talih_pass2_stop_service(ret ?: -ECANCELED);
}

enum talih_pass2_d0_role talih_pass2_d0_binder_role(const struct task_struct *owner)
{
	if (owner && owner == READ_ONCE(talih_pass2_d0.client))
		return TALIH_D0_CLIENT;
	if (owner && owner == READ_ONCE(talih_pass2_manager->task) &&
	    (talih_pass2_d0_active() || talih_pass2_d0_released()))
		return TALIH_D0_MANAGER;
	return TALIH_D0_NONE;
}

/* 在发送方用户缓冲里找服务名；接受 UTF-16LE 与 ASCII 两种编码。 */
static bool talih_pass2_d0_payload_has_name(const struct binder_transaction_data *tr,
					    const char *name)
{
	char buf[256];
	size_t len = strlen(name), i, size;
	u16 wide[64];

	if (!tr->data.ptr.buffer || tr->data_size < len || tr->data_size > sizeof(buf))
		return false;
	if (copy_from_user(buf, (const void __user *)(uintptr_t)tr->data.ptr.buffer,
			   tr->data_size))
		return false;
	size = tr->data_size;
	for (i = 0; i + len <= size; i++)
		if (!memcmp(buf + i, name, len))
			return true;
	if (len * 2 > ARRAY_SIZE(wide) * sizeof(u16) || size < len * 2)
		return false;
	for (i = 0; i < len; i++)
		wide[i] = (u16)name[i];
	for (i = 0; i + len * 2 <= size; i++)
		if (!memcmp(buf + i, wide, len * 2))
			return true;
	return false;
}

int talih_pass2_d0_route(const struct task_struct *from, const struct task_struct *to,
			const char *context, u32 id, u32 reply_to,
			const struct binder_transaction_data *tr)
{
	enum talih_pass2_d0_role sender = talih_pass2_d0_binder_role(from);
	enum talih_pass2_d0_role target = talih_pass2_d0_binder_role(to);
	enum talih_pass2_d0_step step;
	int ret = -EPERM;

	bool has_name = false;

	if (!sender && !target)
		return 0;
	if (!id || !current->mm || current->mm != from->mm || !context ||
	    strcmp(context, "binder"))
		return ret;
	/* The payload read may fault and sleep, so it must happen outside the lock. */
	if (sender == TALIH_D0_CLIENT && target == TALIH_D0_MANAGER && !reply_to)
		has_name = talih_pass2_d0_payload_has_name(tr, TALIH_PASS2_D0_NAME);

	spin_lock(&talih_pass2_d0_lock);
	step = talih_pass2_d0.step;
	if (!talih_pass2_d0.enabled)
		goto out;
	if (sender == TALIH_D0_CLIENT && target == TALIH_D0_MANAGER && !reply_to) {
		if (current->mm != talih_pass2_d0.client_mm || !current->mm ||
		    READ_ONCE(to->mm) != READ_ONCE(talih_pass2_manager->mm) ||
		    tr->target.handle || tr->flags != TF_ACCEPT_FDS || tr->offsets_size)
			goto out;
		/* R70：只放行一笔服务查找，载荷须含 vold，事务号只记录不预设。 */
		if (step == TALIH_D0_WAIT_PING && tr->data_size >= 12 && tr->data_size <= 256 &&
		    has_name)
			step = TALIH_D0_PING_REQUEST;
		else
			goto out;
		talih_pass2_d0.request = id;
		talih_pass2_d0.reply = 0;
	} else if (sender == TALIH_D0_MANAGER && target == TALIH_D0_CLIENT && reply_to) {
		if (current->mm != READ_ONCE(talih_pass2_manager->mm) ||
		    READ_ONCE(to->mm) != talih_pass2_d0.client_mm ||
		    reply_to != talih_pass2_d0.request || tr->flags & ~TF_STATUS_CODE)
			goto out;
		if ((tr->flags & TF_STATUS_CODE) &&
		    (tr->offsets_size || tr->data_size != sizeof(s32)))
			goto out;
		if (step == TALIH_D0_PING_DISPATCHED && !tr->offsets_size &&
		    (!tr->data_size || tr->flags & TF_STATUS_CODE))
			step = TALIH_D0_PING_REPLY;
		else
			goto out;
		talih_pass2_d0.reply = id;
	} else {
		goto out;
	}
	talih_pass2_d0.step = step;
	ret = 1;
out:
	spin_unlock(&talih_pass2_d0_lock);
	if (ret > 0)
		pr_info("TALIH_PASS2_DIAG: D0 native route step=%u id=%u reply_to=%u code=%#x flags=%#x bytes=%llu offsets=%llu\n",
			step, id, reply_to, tr->code, tr->flags,
			(unsigned long long)tr->data_size, (unsigned long long)tr->offsets_size);
	else if (current == from)
		pr_info_ratelimited("TALIH_PASS2_DIAG: D0 diagnostic route rejected step=%u id=%u code=%#x\n",
				    step, id, tr->code);
	return ret;
}

void talih_pass2_d0_request_queued(u32 id)
{
	bool release = false, queued = false;

	spin_lock(&talih_pass2_d0_lock);
	if (talih_pass2_d0.enabled && id == talih_pass2_d0.request) {
		queued = true;
		if (talih_pass2_d0.step == TALIH_D0_PING_REQUEST &&
		    !talih_pass2_d0.manager_released) {
			/* Publish the manager role before waking the parked task. */
			smp_store_release(&talih_pass2_d0.manager_released, true);
			release = true;
		}
	}
	spin_unlock(&talih_pass2_d0_lock);
	if (queued)
		pr_info("TALIH_PASS2_DIAG: D0 request queued id=%u release_manager=%d\n",
			id, release);
	if (release)
		complete(&talih_pass2_d0_release_manager);
}

void talih_pass2_d0_copyback(enum talih_pass2_d0_role role,
			   const struct talih_pass2_d0_copy *copy, int result)
{
	enum talih_pass2_d0_step step;
	bool match = false;

	if (!copy->id)
		return;
	spin_lock(&talih_pass2_d0_lock);
	step = talih_pass2_d0.step;
	if (!talih_pass2_d0.enabled)
		goto out;
	if (role == TALIH_D0_MANAGER && current->mm &&
	    current->mm == READ_ONCE(talih_pass2_manager->mm) &&
	    copy->id == talih_pass2_d0.request &&
	    (copy->cmd == BR_TRANSACTION || copy->cmd == BR_TRANSACTION_SEC_CTX)) {
		if (step == TALIH_D0_PING_REQUEST)
			step = TALIH_D0_PING_DISPATCHED;
		else if (step == TALIH_D0_CHECK_REQUEST)
			step = TALIH_D0_CHECK_DISPATCHED;
		else
			goto out;
	} else if (role == TALIH_D0_CLIENT && current->mm &&
		   current->mm == READ_ONCE(talih_pass2_d0.client_mm) &&
		   copy->id == talih_pass2_d0.reply && copy->cmd == BR_REPLY) {
		if (step == TALIH_D0_PING_REPLY)
			step = TALIH_D0_CHECK_COPIED;
		else
			goto out;
	} else {
		goto out;
	}
	match = true;
	if (!result)
		talih_pass2_d0.step = step;
out:
	spin_unlock(&talih_pass2_d0_lock);
	if (match) {
		pr_info("TALIH_PASS2_DIAG: D0 native BWR copyback role=%u id=%u br=%#x step=%u result=%d\n",
			role, copy->id, copy->cmd, step, result);
		if (result)
			talih_pass2_d0_terminal(result);
	}
}

enum talih_pass2_fs_deny {
	TALIH_PASS2_FS_ALLOW = 0,
	/* start/exec 命令本身返回成功，副作用由子进程 exec 门禁拒绝。 */
	TALIH_PASS2_FS_DENY_EXEC,
	/* mount/mount_all 命令本身返回失败，副作用由挂载门禁拒绝。 */
	TALIH_PASS2_FS_DENY_MOUNT,
};

struct talih_pass2_fs_entry {
	struct talih_pass2_rc_command cmd;
	/* NULL 表示 vendor hw rc，mt6771/mt8788 两个同构文件二选一。 */
	const char *source;
	enum talih_pass2_fs_deny deny;
};

/*
 * early-fs 之后的可达命令序列：vendor hw 的两个 on fs 段、logd.rc、wifi.rc、
 * microtrust.rc 的 on fs 段，再进入主 rc 的 on post-fs 前四条。
 * 有副作用的六条按方案 A 由门禁拒绝，不执行、不改写 init 的 Result。
 */
static const struct talih_pass2_fs_entry talih_pass2_fs_commands[] = {
	{ { 109, { "write", "/proc/bootprof", "INIT:fs" } }, NULL, TALIH_PASS2_FS_ALLOW },
	{ { 110, { "start", "vendor.boot-hal-1-1" } }, NULL, TALIH_PASS2_FS_DENY_EXEC },
	{ { 111, { "write", "/proc/bootprof", "INIT:Mount_START" } }, NULL, TALIH_PASS2_FS_ALLOW },
	{ { 112, { "write", "/sys/kernel/tracing/trace_marker", "B|1|Mount" } }, NULL,
	  TALIH_PASS2_FS_ALLOW },
	{ { 113, { "mount_all", "/vendor/etc/fstab.mt6771", "--early" } }, NULL,
	  TALIH_PASS2_FS_DENY_MOUNT },
	{ { 114, { "exec", "/system/bin/tune2fs", "-O", "has_journal", "-u", "10010", "-r", "4096",
		    "/dev/block/by-name/userdata" } }, NULL, TALIH_PASS2_FS_DENY_EXEC },
	{ { 115, { "write", "/sys/kernel/tracing/trace_marker", "E" } }, NULL, TALIH_PASS2_FS_ALLOW },
	{ { 116, { "write", "/proc/bootprof", "INIT:Mount_END" } }, NULL, TALIH_PASS2_FS_ALLOW },
	{ { 117, { "write", "/proc/sys/vm/swappiness", "100" } }, NULL, TALIH_PASS2_FS_ALLOW },
	{ { 118, { "write", "/sys/kernel/mm/swap/vma_ra_enabled", "false" } }, NULL,
	  TALIH_PASS2_FS_ALLOW },
	{ { 122, { "mount", "iso9660", "loop@/vendor/etc/iAmCdRom.iso", "/mnt/cd-rom", "ro" } },
	  NULL, TALIH_PASS2_FS_DENY_MOUNT },
	{ { 33, { "write", "/dev/event-log-tags", "# content owned by logd\n" } },
	  TALIH_PASS2_LOGD_RC, TALIH_PASS2_FS_ALLOW },
	{ { 35, { "chown", "logd", "logd", "/dev/event-log-tags" } }, TALIH_PASS2_LOGD_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 36, { "chmod", "0644", "/dev/event-log-tags" } }, TALIH_PASS2_LOGD_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 38, { "chown", "system", "logd", "/dev/ylog_buffer" } }, TALIH_PASS2_LOGD_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 39, { "chmod", "0660", "/dev/ylog_buffer" } }, TALIH_PASS2_LOGD_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 26, { "setprop", "sys.wifitracing.started", "0" } }, TALIH_PASS2_WIFI_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 210, { "chmod", "0660", "/dev/teei_client" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 211, { "chown", "system", "system", "/dev/teei_client" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 212, { "chmod", "0660", "/dev/teei_config" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 213, { "chown", "system", "system", "/dev/teei_config" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 215, { "chmod", "0666", "/dev/isee_tee0" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 216, { "chown", "system", "drmrpc", "/dev/isee_tee0" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 217, { "chmod", "0660", "/dev/tz_vfs" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 218, { "chown", "system", "system", "/dev/tz_vfs" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 219, { "chmod", "0660", "/dev/teei_fp" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 220, { "chown", "system", "/dev/teei_fp" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 221, { "chown", "system", "drmrpc", "/dev/ut_keymaster" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 222, { "chmod", "0660", "/dev/ut_keymaster" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 224, { "chmod", "0660", "/dev/rpmb0" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 225, { "chown", "system", "system", "/dev/rpmb0" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 227, { "chmod", "0660", "/dev/emmcrpmb0" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 228, { "chown", "system", "system", "/dev/emmcrpmb0" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 229, { "chown", "system", "system", "/dev/utr_tui" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 230, { "chmod", "0660", "/dev/utr_tui" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 231, { "write", "/proc/bootprof", "start teei_daemon (on fs)" } },
	  TALIH_PASS2_MICROTRUST_RC, TALIH_PASS2_FS_ALLOW },
	{ { 232, { "start", "teei_daemon" } }, TALIH_PASS2_MICROTRUST_RC,
	  TALIH_PASS2_FS_DENY_EXEC },
	{ { 233, { "write", "/proc/bootprof", "start teei_daemon end (on fs)" } },
	  TALIH_PASS2_MICROTRUST_RC, TALIH_PASS2_FS_ALLOW },
	{ { 688, { "write", "/proc/bootprof", "INIT:post-fs" } }, TALIH_PASS2_MAIN_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 689, { "chown", "system", "system", "/proc/bootprof" } }, TALIH_PASS2_MAIN_RC,
	  TALIH_PASS2_FS_ALLOW },
	{ { 690, { "chmod", "0664", "/proc/bootprof" } }, TALIH_PASS2_MAIN_RC,
	  TALIH_PASS2_FS_ALLOW },
	/* 末条即 D0 入口：主 rc L692 的原生 exec，单独走 prepare_d0。 */
	{ { 692, { "exec", "-", "system", "system", "--", TALIH_PASS2_D0_CLIENT, "checkpoint",
		    "markBootAttempt" } }, TALIH_PASS2_MAIN_RC, TALIH_PASS2_FS_ALLOW },
};

static unsigned int talih_pass2_fs_next;
static atomic_t talih_pass2_fs_denied_execs = ATOMIC_INIT(0);
static atomic_t talih_pass2_fs_denied_mounts = ATOMIC_INIT(0);
static int talih_pass2_fs_exec_expect, talih_pass2_fs_mount_expect;

/* 拒绝发生在子进程或 fs_mgr 内，轮询计数增量而不依赖一次性完成量。 */
static bool talih_pass2_fs_wait_deny(atomic_t *counter, int expect, unsigned long timeout)
{
	unsigned long deadline = jiffies + timeout;

	while (time_before(jiffies, deadline)) {
		if (atomic_read(counter) > expect)
			return true;
		schedule_timeout_interruptible(msecs_to_jiffies(20));
	}
	return atomic_read(counter) > expect;
}

static bool talih_pass2_fs_match(const struct talih_pass2_fs_entry *entry, unsigned long action,
				 unsigned long cmd, unsigned long begin, unsigned long end)
{
	if (entry->source)
		return talih_pass2_match_rc(&entry->cmd, action, cmd, begin, end, entry->source);
	return talih_pass2_match_rc(&entry->cmd, action, cmd, begin, end,
				    TALIH_PASS2_VENDOR_HW_RC_6771) ||
	       talih_pass2_match_rc(&entry->cmd, action, cmd, begin, end,
				    TALIH_PASS2_VENDOR_HW_RC_8788);
}

static int talih_pass2_prepare_fs(unsigned long action, unsigned long cmd, unsigned long begin,
				  unsigned long end, bool subcontext, u16 *id)
{
	const struct talih_pass2_fs_entry *entry;
	unsigned int i = talih_pass2_fs_next;
	int ret;

	if (i >= ARRAY_SIZE(talih_pass2_fs_commands))
		return -ECANCELED;
	entry = &talih_pass2_fs_commands[i];
	/* rc under /vendor (including hw/) is parsed by the vendor parser: subcontext is true. */
	if (subcontext != (!entry->source || entry->source == TALIH_PASS2_MICROTRUST_RC))
		return -ECANCELED;
	if (!talih_pass2_fs_match(entry, action, cmd, begin, end)) {
		pr_emerg("TALIH_PASS2_DIAG: fs stage line=%u index=%u subcontext=%d identity mismatch\n",
			 entry->cmd.line, i, subcontext);
		return -ECANCELED;
	}
	if (i == ARRAY_SIZE(talih_pass2_fs_commands) - 1) {
		*id = TALIH_PASS2_D0_EXEC;
		return talih_pass2_prepare_d0();
	}
	*id = TALIH_PASS2_FS_START + i;
	/* 拒绝回执按命令准入时的计数取基线，完成时再核增量。 */
	talih_pass2_fs_exec_expect = atomic_read(&talih_pass2_fs_denied_execs);
	talih_pass2_fs_mount_expect = atomic_read(&talih_pass2_fs_denied_mounts);
	ret = 0;
	pr_info("TALIH_PASS2_DIAG: fs stage admitted index=%u line=%u deny=%u\n",
		i, entry->cmd.line, entry->deny);
	return ret;
}

static void talih_pass2_finish_fs(unsigned int i, u32 tag)
{
	const struct talih_pass2_fs_entry *entry = &talih_pass2_fs_commands[i];
	int ret = 0;
	bool seen = false;
	unsigned long timeout = 5 * HZ;

	if (entry->deny == TALIH_PASS2_FS_DENY_EXEC) {
		if (tag)
			ret = -EIO;
		else
			seen = talih_pass2_fs_wait_deny(&talih_pass2_fs_denied_execs,
							talih_pass2_fs_exec_expect, timeout);
		if (!ret && !seen)
			ret = -ETIMEDOUT;
	} else if (entry->deny == TALIH_PASS2_FS_DENY_MOUNT) {
		if (!tag)
			ret = -EIO;
		else
			seen = talih_pass2_fs_wait_deny(&talih_pass2_fs_denied_mounts,
							talih_pass2_fs_mount_expect, timeout);
		if (!ret && !seen)
			ret = -ETIMEDOUT;
	} else if (tag) {
		ret = -EIO;
	}
	pr_info("TALIH_PASS2_DIAG: fs stage index=%u line=%u deny=%u tag=%u denied_execs=%d denied_mounts=%d boundary=%d\n",
		i, entry->cmd.line, entry->deny, tag, atomic_read(&talih_pass2_fs_denied_execs),
		atomic_read(&talih_pass2_fs_denied_mounts), ret);
	if (ret)
		talih_pass2_stop_service(ret);
	talih_pass2_fs_next++;
}

static int talih_pass2_prepare_post_late(unsigned long action, unsigned long cmd,
					const unsigned long *command, unsigned long begin,
					unsigned long end, bool subcontext, u32 line, u16 *id)
{
	static const struct talih_pass2_rc_command bootprof = {
		681, { "write", TALIH_PASS2_BOOTPROF_NODE, "INIT:early-fs" },
	};
	static const struct talih_pass2_rc_command vold = { 684, { "start", "vold" } };
	const struct talih_pass2_rc_command *entry;
	unsigned int slot = talih_pass2_post_late_next == 2;
	unsigned long bias = talih_pass2_init_bias;
	unsigned long vec[2], first, limit, source, original[5], original_begin, original_end;
	const char *reason = "subcontext";
	u32 original_line;
	u8 enabled = 0xff;
	int ret = -ECANCELED;

	if (subcontext)
		goto reject;
	if (talih_pass2_post_late_next > 2)
		return -ECANCELED;
	reason = "native queue head";
	if (talih_pass2_queue_step + slot != talih_pass2_next_action ||
	    untagged_addr(talih_pass2_queue_first) != action ||
	    untagged_addr(talih_pass2_queue_manager) != bias + TALIH_PASS2_ACTION_MANAGER)
		goto reject;
	reason = "original Command vector";
	if (!talih_pass2_read_user(action + 0x30, vec, sizeof(vec)))
		goto reject;
	first = untagged_addr(vec[0]);
	limit = untagged_addr(vec[1]);
	source = first + slot * 0x60;
	if (!first || first > TASK_SIZE - (slot + 1) * 0x60 || limit > TASK_SIZE ||
	    limit < source + 0x60 || source != untagged_addr(talih_pass2_original_command))
		goto reject;
	/* 0xe8670 从 vector 选出 x23，0xe87a4 传给执行器的是栈上副本。 */
	reason = "stack Command copy";
	if (cmd == source || cmd != untagged_addr(talih_pass2_action_sp))
		goto reject;
	reason = "original Command arguments";
	if (!talih_pass2_read_user(source + 0x20, original, sizeof(original)) || !original[0] ||
	    !talih_pass2_read_user(source + 0x50, &original_line, sizeof(original_line)) ||
	    original_line != line)
		goto reject;
	original_begin = untagged_addr(original[3]);
	original_end = untagged_addr(original[4]);
	if (!original_begin || original_end > TASK_SIZE || original_end < original_begin)
		goto reject;
	if (!talih_pass2_read_property_enabled(&enabled) || enabled) {
		reason = "property triggers flag";
		ret = -EXDEV;
		goto reject;
	}
	if (talih_pass2_post_late_next) {
		entry = slot ? &vold : &bootprof;
		reason = slot ? "main early-fs L684 or its copy" : "main early-fs L681 or its copy";
		if (!talih_pass2_match_rc(entry, action, source, original_begin, original_end,
					 TALIH_PASS2_MAIN_RC) ||
		    !talih_pass2_match_rc(entry, action, cmd, begin, end, TALIH_PASS2_MAIN_RC))
			goto reject;
		if (!slot) {
			*id = TALIH_PASS2_EARLY_FS_BOOTPROF;
			return talih_pass2_prepare_early_fs_bootprof();
		}
		reason = "vold do_start closure";
		if (!talih_pass2_init_functor(original[0], TALIH_PASS2_DO_START_FN) ||
		    !talih_pass2_init_functor(command[0], TALIH_PASS2_DO_START_FN))
			goto reject;
		reason = "vold lookup prerequisites";
		ret = talih_pass2_prepare_vold_lookup();
		if (ret)
			goto reject;
		*id = TALIH_PASS2_VOLD_LOOKUP;
		/* R70：放行 Start，由 exec 门禁拒绝 vold；完成时核拒绝回执增量。 */
		talih_pass2_fs_exec_expect = atomic_read(&talih_pass2_fs_denied_execs);
		pr_info("TALIH_PASS2_DIAG: early-fs L684 start vold admitted; exec must be denied\n");
		return 0;
	}
	reason = "builtin source, line or vector shape";
	if (line || limit - first != 0x60 ||
	    !talih_pass2_match_string(action + 0x58, "<Builtin Action>"))
		goto reject;
	reason = "builtin argv or its copy";
	if (end - begin != 24 || original_end - original_begin != 24 ||
	    !talih_pass2_match_string(original_begin, "queue_property_triggers") ||
	    !talih_pass2_match_string(begin, "queue_property_triggers"))
		goto reject;
	reason = "original builtin closure";
	if (!talih_pass2_init_functor(original[0], TALIH_PASS2_PROPERTY_TRIGGERS_FN))
		goto reject;
	reason = "copied builtin closure";
	if (!talih_pass2_init_functor(command[0], TALIH_PASS2_PROPERTY_TRIGGERS_FN))
		goto reject;
	talih_pass2_property_queue_reply = 0;
	*id = TALIH_PASS2_PROPERTY_TRIGGERS;
	pr_info("TALIH_PASS2_DIAG: queue_property_triggers identity admitted enabled=%u original=1 copy=1\n",
		enabled);
	return 0;
reject:
	pr_info("TALIH_PASS2_DIAG: post-late reject stage=%u gate=%s line=%u enabled=%u result=%d\n",
		talih_pass2_post_late_next, reason, line, enabled, ret);
	return ret;
}

static atomic_t talih_pass2_vold_hit_claimed = ATOMIC_INIT(0);
static atomic_t talih_pass2_vold_unbound = ATOMIC_INIT(0);
static atomic_t talih_pass2_vold_stop_claimed = ATOMIC_INIT(0);

static void talih_pass2_claim_vold_stop(void)
{
	if (!atomic_xchg(&talih_pass2_vold_stop_claimed, 1))
		return;
	/* 另一命中正在停车，本任务不得返回用户态。 */
	for (;;) {
		set_current_state(TASK_UNINTERRUPTIBLE);
		schedule();
	}
}

static void talih_pass2_finish_post_late(unsigned int line, u32 tag)
{
	int ret = -EIO;

	if (line == TALIH_PASS2_PROPERTY_TRIGGERS && !talih_pass2_post_late_next) {
		u8 enabled = 0xff;
		int queued = READ_ONCE(talih_pass2_property_queue_reply);

		if (talih_pass2_read_property_enabled(&enabled) && !enabled && queued == 2 && !tag)
			ret = 0;
		pr_info("TALIH_PASS2_DIAG: queue_property_triggers returned=%d enabled=%u tag=%u boundary=%d\n",
			queued, enabled, tag, ret);
	} else if (line == TALIH_PASS2_EARLY_FS_BOOTPROF && talih_pass2_post_late_next == 1) {
		ret = talih_pass2_finish_early_fs_bootprof(tag);
	}
	if (ret)
		talih_pass2_stop_service(ret);
	talih_pass2_post_late_next++;
}

static int talih_pass2_prepare_init_tail(unsigned long action, unsigned long cmd,
					  unsigned long begin, unsigned long end,
					  bool subcontext, u16 *id)
{
	const struct talih_pass2_rc_profile *vendor =
		&talih_pass2_rc_profiles[TALIH_PASS2_VENDOR_HW];
	unsigned int i = talih_pass2_tail_next;
	const char *target;
	u32 line;
	int ret;

	if (i >= ARRAY_SIZE(talih_pass2_tail_commands) ||
	    subcontext != (i && i != TALIH_PASS2_TAIL_SYSTEM_AEE &&
			   i < TALIH_PASS2_TAIL_SYSTEM_BSSL) ||
	    !talih_pass2_match_rc(&talih_pass2_tail_commands[i], action, cmd, begin, end,
				 talih_pass2_tail_source(i)))
		return -ECANCELED;
	*id = TALIH_PASS2_TAIL_START + i;
	line = talih_pass2_tail_commands[i].line;
	target = talih_pass2_tail_commands[i].args[1];
	if (i == TALIH_PASS2_TAIL_VENDOR_AEE) {
		ret = talih_pass2_verify_rc(TALIH_PASS2_VENDOR_AEE_RC, 47, 0xa0125db8);
		return ret ? ret : talih_pass2_prepare_vendor_aee(action);
	}
	if (i >= TALIH_PASS2_TAIL_PERFETTO) {
		ret = 0;
		if (i == TALIH_PASS2_TAIL_PERFETTO)
			ret = talih_pass2_verify_rc(TALIH_PASS2_PERFETTO_RC, 8896, 0x67077b8f);
		else if (i == TALIH_PASS2_TAIL_HYPSYS)
			ret = talih_pass2_verify_rc(TALIH_PASS2_HYPSYS_RC, 2288, 0xab586e21);
		if (!ret)
			WRITE_ONCE(talih_pass2_tail_setprop_result, -EINPROGRESS);
		return ret;
	}
	if (i == TALIH_PASS2_TAIL_AUDIO) {
		ret = talih_pass2_verify_rc(TALIH_PASS2_AUDIO_RC, 3719, 0xe43e3aa4);
		return ret ? ret : talih_pass2_audio_dir(false);
	}
	if (i >= TALIH_PASS2_TAIL_SYSTEM_BSSL) {
		ret = talih_pass2_verify_rc(TALIH_PASS2_SYSTEM_BSSL_RC, 392, 0xaf44d910);
		return ret ? ret : talih_pass2_prepare_bssl(TALIH_PASS2_BSSL_SYSTEM_FIRST +
							  i - TALIH_PASS2_TAIL_SYSTEM_BSSL);
	}
	if (i >= TALIH_PASS2_TAIL_ITEMS_FIRST) {
		if (line == 2) {
			ret = talih_pass2_verify_rc(TALIH_PASS2_ITEMS_RC, 89, 0x04079b55);
			if (ret)
				return ret;
		}
		if (i == TALIH_PASS2_TAIL_CMDLINE)
			return talih_pass2_prepare_meta(action, line, true,
						      &talih_pass2_cmdline_meta);
		return talih_pass2_prepare_meta(action, line, line != 3, &talih_pass2_items_meta);
	}
	if (line >= 33 && line <= 36) {
		ret = talih_pass2_check_stune_root();
		if (ret)
			return ret;
	}
	switch (line) {
	case 29:
		return talih_pass2_verify_rc(TALIH_PASS2_INIT_USB_RC, 5932, 0x69cc9c11);
	case 31:
		ret = talih_pass2_verify_rc(vendor->path, vendor->size, vendor->crc);
		return ret ? ret : talih_pass2_pseudo_target(begin + 24, PROC_SUPER_MAGIC);
	case 33:
		return talih_pass2_check_init_child("/dev/stune/io", "/dev/stune",
						    CGROUP_SUPER_MAGIC, 0);
	case 34:
		return talih_pass2_check_init_child("/dev/stune/io", "/dev/stune",
						    CGROUP_SUPER_MAGIC, S_IFDIR);
	case 35:
	case 36:
		return talih_pass2_check_init_child("/dev/stune/io/tasks", "/dev/stune/io",
						    CGROUP_SUPER_MAGIC, S_IFREG);
	case 39:
		ret = talih_pass2_verify_sdcard();
		pr_info("TALIH_PASS2_DIAG: sdcard link prerequisite result=%d\n", ret);
		return ret;
	case 44:
		return talih_pass2_check_init_child("/mnt/cd-rom", "/mnt", TMPFS_MAGIC, 0);
	case 47:
	case 48:
		return talih_pass2_prepare_meta(action, line, line == 48, &talih_pass2_lk_meta);
	case 51:
	case 52:
		return talih_pass2_check_init_child(target, "/proc/sys/net/core",
						    PROC_SUPER_MAGIC, S_IFREG);
	case 55:
	case 56:
	case 57:
	case 58:
	case 59:
		return talih_pass2_check_cpuset_tail(target);
	case 4:
		ret = talih_pass2_verify_rc(TALIH_PASS2_PROJECT_RC, 2138, 0xfb1b46f3);
		return ret ? ret : talih_pass2_check_media_usbotg(0);
	case 5:
		return talih_pass2_prepare_usbotg(action);
	case 69:
		ret = talih_pass2_verify_rc(TALIH_PASS2_SYSTEM_AEE_RC, 4299, 0x3946755f);
		return ret ? ret : talih_pass2_check_coredump_filter();
	default:
		return -ECANCELED;
	}
}

static int talih_pass2_check_followup(unsigned long action, unsigned long cmd,
				      const unsigned long *command, unsigned long begin,
				      unsigned long end, bool subcontext)
{
	enum talih_pass2_followup_phase phase = talih_pass2_followup_phase;
	bool init_tail = phase == TALIH_PASS2_MANAGER_INIT && talih_pass2_phase_last == 572;
	u32 line = 0;
	u16 id = 0;
	int ret = -ECANCELED;

	if (!command[0] || !talih_pass2_read_user(cmd + 0x50, &line, sizeof(line)))
		goto out;
	/* 尾部由各自的表和完成游标约束，不受旧前缀的总数限制。 */
	if (!init_tail && talih_pass2_next_action >= TALIH_PASS2_FOLLOWUP_START + 448) {
		ret = -E2BIG;
		goto out;
	}
	if (phase == TALIH_PASS2_IMPORTS) {
		if (!subcontext && talih_pass2_match_string(action + 0x58, "<Builtin Action>")) {
			id = TALIH_PASS2_CONNECT_SNAPUSERD + talih_pass2_builtin_index;
			ret = talih_pass2_check_followup_builtin(id, action, command, begin, end);
		} else if (!talih_pass2_builtin_index) {
			id = line;
			ret = talih_pass2_check_import(action, line, begin, end, subcontext, &id);
		}
	} else if (init_tail) {
		if (talih_pass2_tail_next < ARRAY_SIZE(talih_pass2_tail_commands))
			ret = talih_pass2_prepare_init_tail(action, cmd, begin, end,
						   subcontext, &id);
		else if (talih_pass2_camera_next < ARRAY_SIZE(talih_pass2_camera_commands))
			ret = talih_pass2_prepare_camera(action, cmd, begin, end, subcontext, &id);
		else if (talih_pass2_init_end_next < ARRAY_SIZE(talih_pass2_init_end_commands))
			ret = talih_pass2_prepare_init_end(action, cmd, begin, end,
							  subcontext, &id);
		else if (talih_pass2_late_next < ARRAY_SIZE(talih_pass2_late_commands))
			ret = talih_pass2_prepare_late(action, cmd, begin, end, subcontext, &id);
		else if (talih_pass2_post_late_next <= 2)
			ret = talih_pass2_prepare_post_late(action, cmd, command, begin, end,
							      subcontext, line, &id);
		else
			ret = talih_pass2_prepare_fs(action, cmd, begin, end, subcontext, &id);
	} else if (!subcontext && phase == TALIH_PASS2_MANAGER_INIT && line >= 567 &&
		   line <= 572 && talih_pass2_phase_last == (line == 567 ? 564 : line - 1) &&
		   talih_pass2_match_rc(&talih_pass2_vm_commands[line - 567], action, cmd,
				       begin, end, TALIH_PASS2_MAIN_RC)) {
		id = line;
		ret = talih_pass2_prepare_vm(line);
		if (!ret)
			talih_pass2_phase_last = line;
	} else if (!subcontext && line > talih_pass2_phase_last &&
		   ((phase == TALIH_PASS2_MAIN_EARLY && line >= 107 && line <= 128) ||
		    (phase == TALIH_PASS2_INIT && line >= 145 && line <= 308) ||
		    (phase == TALIH_PASS2_MANAGER_INIT && line >= 310 && line <= 564)) &&
		   talih_pass2_match_string(action + 0x58, TALIH_PASS2_MAIN_RC)) {
		id = line;
		if (line == 349)
			ret = talih_pass2_match_rc(&talih_pass2_sdcard_system, action, cmd,
						   begin, end, TALIH_PASS2_MAIN_RC) ?
			      talih_pass2_get_tail_mnt(&talih_pass2_sdcard_parent) : -ECANCELED;
		else if (phase == TALIH_PASS2_MANAGER_INIT)
			ret = talih_pass2_prepare_core(id, begin, end);
		else
			ret = talih_pass2_prepare_followup(id);
		if (!ret)
			talih_pass2_phase_last = line;
	}
out:
	if (ret) {
		talih_pass2_report_followup_source(action, line, phase + 1);
		if (phase == TALIH_PASS2_MANAGER_INIT && talih_pass2_phase_last >= 564)
			pr_emerg("TALIH_PASS2_DIAG: init tail blocked line=%u vendor=%d next=%u result=%d\n",
				line, subcontext, talih_pass2_tail_next, ret);
		pr_emerg("TALIH_PASS2_DIAG: binder phase prerequisite=%d\n", ret);
		return ret;
	}
	talih_pass2_branch_seen = false;
	talih_pass2_followup_line = id;
	return 0;
}

static int talih_pass2_finish_bssl(unsigned int i);

static void talih_pass2_check_action(struct callback_head *work)
{
	unsigned long subcontext, command[5], functor[2], invoke, begin, end;
	unsigned long action = untagged_addr(talih_pass2_action);
	unsigned long cmd = untagged_addr(talih_pass2_command);
	unsigned long bias = talih_pass2_init_bias;
	unsigned int step = talih_pass2_next_action;
	const char *reason;

	if (talih_pass2_bssl_pending) {
		unsigned int i = talih_pass2_bssl_pending - 1;
		int ret = talih_pass2_finish_bssl(i);

		/* 原生事件循环须先回收 exec 服务，才能执行下一条命令。 */
		pr_info("TALIH_PASS2_DIAG: boringssl self-test %s boundary=%d after exec service\n",
			talih_pass2_bssl_images[i].path, ret);
		if (ret)
			talih_pass2_stop_service(ret);
		talih_pass2_bssl_pending = 0;
	}

	/* 供体堆指针带 TBI 标签；GUP 和范围检查使用去标签地址。 */
	reason = "object read";
	if (!action || action > TASK_SIZE - 0x70 ||
	    !cmd || cmd > TASK_SIZE - 0x54 ||
	    !talih_pass2_read_user(action + 0x50, &subcontext, sizeof(subcontext)) ||
	    !talih_pass2_read_user(cmd + 0x20, command, sizeof(command)))
		goto reject;

	reason = "subcontext or argument range";
	begin = untagged_addr(command[3]);
	end = untagged_addr(command[4]);
	if (!begin || end > TASK_SIZE || end < begin)
		goto reject;

	if (step >= TALIH_PASS2_FOLLOWUP_START) {
		int ret = talih_pass2_check_followup(action, cmd, command, begin, end,
						    !!subcontext);

		if (ret)
			talih_pass2_stop_service(ret);
	} else if (subcontext) {
		goto reject;
	} else if (step >= ARRAY_SIZE(talih_pass2_builtins)) {
		const struct talih_pass2_rc_command *entry;

		entry = &talih_pass2_early_init[step - ARRAY_SIZE(talih_pass2_builtins)];
		reason = "early-init source or arguments";
		if (!command[0] ||
		    !talih_pass2_match_rc(entry, action, cmd, begin, end, TALIH_PASS2_MAIN_RC))
			goto reject;
		if (entry->line == 95) {
			if (!schedule_delayed_work(&talih_pass2_ueventd_watchdog, 35 * HZ))
				talih_pass2_stop(-EBUSY);
			/* 向子任务发布 watchdog 和 init 身份。 */
			smp_store_release(&talih_pass2_ueventd_enabled, true);
		} else if (entry->line == 98) {
			struct path *target = &talih_pass2_tracefs_target;
			int ret;

			ret = kern_path(talih_pass2_tracefs_path, LOOKUP_DIRECTORY, target);
			if (ret || target->dentry->d_sb->s_magic != SYSFS_MAGIC) {
				pr_emerg("TALIH_PASS2_DIAG: tracefs target not on sysfs; lookup=%d\n",
					 ret);
				goto reject;
			}
		} else if (entry->line == 103) {
			int ret = talih_pass2_prepare_apex_root();

			if (ret) {
				pr_emerg("TALIH_PASS2_DIAG: cannot isolate bootstrap /apex: %d\n",
					 ret);
				talih_pass2_stop(ret);
			}
			/* 只在 L98 实际挂载验收后，才向下一服务发布准入。 */
			smp_store_release(&talih_pass2_apexd_enabled, true);
		} else if (entry->line == 104) {
			int ret = READ_ONCE(talih_pass2_apex_reaped) ?
				  talih_pass2_prepare_linker() : -EIO;

			pr_info("TALIH_PASS2_DIAG: L104 linkerconfig prerequisites=%d\n", ret);
			if (ret)
				talih_pass2_stop_service(ret);
			/* 与 fork 后子进程的 exec 准入读取配对。 */
			smp_store_release(&talih_pass2_linker_enabled, true);
		}
		pr_info("TALIH_PASS2_DIAG: early-init line %u %s admitted\n",
			entry->line, entry->args[0]);
	} else {
		reason = "builtin identity";
		if (end - begin != 24 ||
		    !talih_pass2_read_user(command[0], functor, sizeof(functor)) ||
		    functor[0] != bias + TALIH_PASS2_CGROUP_VTABLE ||
		    functor[1] != bias + talih_pass2_builtins[step].offset ||
		    !talih_pass2_read_user(functor[0] + 0x30, &invoke, sizeof(invoke)) ||
		    invoke != bias + TALIH_PASS2_CGROUP_THUNK)
			goto reject;
		pr_info("TALIH_PASS2_DIAG: builtin %s admitted; tags action=%d args=%d\n",
			talih_pass2_builtins[step].name,
			action != talih_pass2_action, begin != command[3]);
	}
	talih_pass2_action_active = true;
	return;

reject:
	pr_emerg("TALIH_PASS2_DIAG: init action %u rejected: %s\n", step, reason);
	talih_pass2_stop(-ECANCELED);
}

static void talih_pass2_report_mounts(void)
{
	static const char * const paths[] = {
		"/dev/blkio", "/dev/cpuctl", "/dev/cpuset", "/dev/memcg",
		"/sys/fs/cgroup", "/sys/fs/cgroup/apps", "/sys/fs/cgroup/system",
		"/dev/memcg/freeze-app", "/linkerconfig", "/linkerconfig/ld.config.txt",
		"/storage", "/data", "/metadata",
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(paths); i++) {
		struct path path;
		struct super_block *sb;
		int err = kern_path(paths[i], LOOKUP_FOLLOW, &path);

		if (err) {
			pr_info("TALIH_PASS2_DIAG: path %s lookup=%d\n",
				paths[i], err);
			continue;
		}
		sb = path.dentry->d_sb;
		pr_info("TALIH_PASS2_DIAG: path %s fstype=%s ro=%d sb=%s\n",
			paths[i], sb->s_type->name, __mnt_is_readonly(path.mnt),
			sb->s_id);
		path_put(&path);
	}
}

static void __noreturn talih_pass2_stop_service(int status)
{
	talih_pass2_report_mounts();
	cancel_delayed_work_sync(&talih_pass2_ueventd_watchdog);
	talih_pass2_stop(status);
}

static int talih_pass2_verify_linker_config(void)
{
	const size_t limit = SZ_256K;
	struct file *file;
	loff_t pos = 0;
	ssize_t n;
	char *buf;
	int ret = -EBADMSG;

	if (!READ_ONCE(talih_pass2_linker_committed) || !READ_ONCE(talih_pass2_linker_reaped) ||
	    READ_ONCE(talih_pass2_linker_exit))
		return -ECHILD;
	file = filp_open("/linkerconfig/ld.config.txt", O_RDONLY | O_NOFOLLOW, 0);
	if (IS_ERR(file))
		return PTR_ERR(file);
	if (file->f_path.mnt != talih_pass2_linker_root.mnt ||
	    file->f_path.dentry->d_parent != talih_pass2_linker_root.dentry ||
	    !S_ISREG(file_inode(file)->i_mode))
		goto out;
	buf = kvmalloc(limit + 1, GFP_KERNEL);
	if (!buf) {
		ret = -ENOMEM;
		goto out;
	}
	n = kernel_read(file, buf, limit, &pos);
	if (n > 1 && n < limit && n == i_size_read(file_inode(file))) {
		buf[n] = '\0';
		if (strstr(buf, "[system]") && strstr(buf, "namespace.default.")) {
			pr_info("TALIH_PASS2_DIAG: bootstrap linkerconfig verified bytes=%zd\n", n);
			ret = 0;
		}
	}
	kvfree(buf);
out:
	fput(file);
	return ret;
}

static void talih_pass2_finish_linker(void)
{
	struct task_struct *task;

	/* PID 1 已回收子进程；清理不复位单次认领位。 */
	WRITE_ONCE(talih_pass2_linker_enabled, false);
	task = xchg(&talih_pass2_linker_task, NULL);
	if (task) {
		synchronize_rcu();
		put_task_struct(task);
	}
	path_put(&talih_pass2_linker_exe);
}

static int talih_pass2_verify_binderfs(void)
{
	static const char * const names[] = { "binder", "hwbinder", "vndbinder" };
	struct path root;
	unsigned int i;
	int ret;

	ret = kern_path("/dev/binderfs", LOOKUP_DIRECTORY, &root);
	if (ret)
		return ret;
	if (root.dentry != root.mnt->mnt_root ||
	    root.dentry->d_sb->s_magic != BINDERFS_SUPER_MAGIC) {
		ret = -EXDEV;
		goto out;
	}
	for (i = 0; i < ARRAY_SIZE(names); i++) {
		struct path node, alias;
		struct inode *inode;
		char name[32];

		snprintf(name, sizeof(name), "/dev/binderfs/%s", names[i]);
		ret = kern_path(name, LOOKUP_FOLLOW, &node);
		if (ret)
			break;
		inode = d_inode(node.dentry);
		snprintf(name, sizeof(name), "/dev/%s", names[i]);
		ret = kern_path(name, LOOKUP_FOLLOW, &alias);
		if (!ret) {
			if (node.mnt != root.mnt || node.dentry->d_parent != root.dentry ||
			    !S_ISCHR(inode->i_mode) || (inode->i_mode & 07777) != 0666 ||
			    !path_equal(&node, &alias))
				ret = -EXDEV;
			path_put(&alias);
		}
		if (!ret) {
			pr_info("TALIH_PASS2_DIAG: binderfs %s alias verified dev=%u:%u\n",
				names[i], MAJOR(inode->i_rdev), MINOR(inode->i_rdev));
			talih_pass2_binder_nodes[TALIH_PASS2_MANAGER + i] = node;
			path_get(&talih_pass2_binder_nodes[TALIH_PASS2_MANAGER + i]);
		}
		path_put(&node);
		if (ret)
			break;
	}
out:
	path_put(&root);
	return ret;
}

static int talih_pass2_finish_bssl(unsigned int i)
{
	struct talih_pass2_bssl_state *state = &talih_pass2_bssl_state[i];
	struct task_struct *task;

	if (!READ_ONCE(state->committed) || !READ_ONCE(state->reaped) || READ_ONCE(state->status) ||
	    (i >= TALIH_PASS2_BSSL_SYSTEM_FIRST && !state->reap_allowed))
		return -ECHILD;
	WRITE_ONCE(state->enabled, false);
	task = xchg(&state->task, NULL);
	if (!task)
		return -ECHILD;
	put_task_struct(task);
	return 0;
}

static int talih_pass2_manager_prefix_ready(void)
{
	static const struct {
		const char *name;
		unsigned long magic;
	} roots[] = {
		{ "/mnt", TMPFS_MAGIC }, { "/dev/cpuset", CGROUP_SUPER_MAGIC },
		{ "/sys", SYSFS_MAGIC },
	};
	struct path path, create;
	struct inode *inode;
	unsigned int i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(roots); i++) {
		ret = kern_path(roots[i].name, LOOKUP_DIRECTORY, &path);
		if (ret)
			return ret;
		if (path.dentry != path.mnt->mnt_root ||
		    path.dentry->d_sb->s_magic != roots[i].magic)
			ret = -EXDEV;
		path_put(&path);
		if (ret)
			return ret;
	}
	ret = kern_path("/sys/fs/cgroup", LOOKUP_DIRECTORY, &talih_pass2_service_cgroup);
	if (ret)
		return ret;
	if (talih_pass2_service_cgroup.dentry != talih_pass2_service_cgroup.mnt->mnt_root ||
	    talih_pass2_service_cgroup.dentry->d_sb->s_magic != CGROUP2_SUPER_MAGIC) {
		path_put(&talih_pass2_service_cgroup);
		return -EXDEV;
	}

	ret = kern_path("/sys/fs/pstore", LOOKUP_DIRECTORY, &path);
	if (!ret) {
		ret = path.dentry->d_sb->s_magic == SYSFS_MAGIC ? 0 : -EXDEV;
		path_put(&path);
	}
	if (ret && ret != -ENOENT)
		return ret;

	ret = kern_path("/dev/kmsg", 0, &path);
	if (ret)
		return ret;
	inode = d_inode(path.dentry);
	if (!S_ISCHR(inode->i_mode) || inode->i_rdev != MKDEV(MEM_MAJOR, 11) ||
	    inode->i_sb->s_magic != TMPFS_MAGIC) {
		path_put(&path);
		return -EXDEV;
	}
	ret = kern_path("/sys/fs/selinux/create", 0, &create);
	if (ret) {
		path_put(&path);
		return ret;
	}
	if (!S_ISREG(d_inode(create.dentry)->i_mode) ||
	    create.dentry->d_sb->s_magic != SELINUX_MAGIC ||
	    create.dentry->d_parent != create.mnt->mnt_root ||
	    create.mnt->mnt_root != create.dentry->d_sb->s_root) {
		path_put(&create);
		path_put(&path);
		return -EXDEV;
	}
	talih_pass2_service_create = create;
	talih_pass2_service_kmsg = path;
	return 0;
}

static void talih_pass2_report_manager_task(struct task_struct *task)
{
	struct vm_area_struct *vma;
	struct mm_struct *mm;
	unsigned long pc = 0;

	if (!task)
		return;
	pr_info("TALIH_PASS2_DIAG: framework task pid=%d state=%ld exit_state=%x exit_code=%x wchan=%ps\n",
		task_pid_nr(task), READ_ONCE(task->state), READ_ONCE(task->exit_state),
		READ_ONCE(task->exit_code), (void *)get_wchan(task));
	if (try_get_task_stack(task)) {
		pc = READ_ONCE(task_pt_regs(task)->pc);
		put_task_stack(task);
	}
	if (!pc)
		return;
	mm = get_task_mm(task);
	if (!mm)
		return;
	if (down_read_trylock(&mm->mmap_sem)) {
		vma = find_vma(mm, pc);
		if (vma && pc >= vma->vm_start && (vma->vm_flags & VM_EXEC) &&
		    vma->vm_file && __mnt_is_readonly(vma->vm_file->f_path.mnt))
			pr_info("TALIH_PASS2_DIAG: framework task pc_file=%pd offset=%lx\n",
				vma->vm_file->f_path.dentry,
				pc - vma->vm_start + (vma->vm_pgoff << PAGE_SHIFT));
		up_read(&mm->mmap_sem);
	}
	mmput(mm);
}

static void talih_pass2_finish_core(unsigned int line, u32 tag)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(talih_pass2_core_images); i++) {
		struct talih_pass2_core_state *state = &talih_pass2_core_states[i];
		unsigned long timeout = i == TALIH_PASS2_MANAGER ? 12 * HZ : 5 * HZ;
		int ret = tag ? -EIO : -ETIMEDOUT;

		if (line != talih_pass2_core_images[i].line)
			continue;
		if (!tag && wait_for_completion_timeout(&state->done, timeout))
			ret = READ_ONCE(state->result);
		if (talih_pass2_core_images[i].binder_name) {
			talih_pass2_finish_manager_trace(ret != 0);
			if (ret)
				talih_pass2_report_manager_task(READ_ONCE(state->task));
		}
		pr_info("TALIH_PASS2_DIAG: core service %s boundary=%d\n",
			talih_pass2_core_images[i].name, ret);
		if (ret)
			talih_pass2_stop_service(ret);
		return;
	}
}

static void talih_pass2_followup_return(u32 tag)
{
	const struct talih_pass2_ram_mount *entry = talih_pass2_followup_mount;
	unsigned int line = talih_pass2_followup_line;
	int bssl = talih_pass2_bssl_index(line);
	bool accepted_error = false;

	if (line == TALIH_PASS2_D0_EXEC)
		talih_pass2_finish_d0(tag);
	if (line == TALIH_PASS2_VOLD_LOOKUP) {
		/*
		 * R70：不再在 Service::Start 前停车。命令本身返回后等待 vold
		 * 子进程的 exec 被门禁拒绝，拿到回执才放行队列继续走 fs 阶段。
		 */
		bool denied = !tag &&
			talih_pass2_fs_wait_deny(&talih_pass2_fs_denied_execs,
						 talih_pass2_fs_exec_expect, 5 * HZ);

		pr_info("TALIH_PASS2_DIAG: early-fs L684 start vold returned tag=%u exec_denied=%d denied_execs=%d\n",
			tag, denied, atomic_read(&talih_pass2_fs_denied_execs));
		if (!denied)
			talih_pass2_stop_service(tag ? -EIO : -ETIMEDOUT);
		talih_pass2_post_late_next++;
		talih_pass2_followup_line = 0;
		return;
	}
	if (line >= TALIH_PASS2_FS_START &&
	    line < TALIH_PASS2_FS_START + ARRAY_SIZE(talih_pass2_fs_commands)) {
		talih_pass2_finish_fs(line - TALIH_PASS2_FS_START, tag);
		talih_pass2_followup_line = 0;
		return;
	}
	if (line == TALIH_PASS2_PROPERTY_TRIGGERS || line == TALIH_PASS2_EARLY_FS_BOOTPROF) {
		talih_pass2_finish_post_late(line, tag);
		talih_pass2_followup_line = 0;
		return;
	}
	if (line >= TALIH_PASS2_LATE_START) {
		talih_pass2_finish_late(line - TALIH_PASS2_LATE_START, tag);
		talih_pass2_followup_line = 0;
		return;
	}
	if (line >= TALIH_PASS2_INIT_END_START) {
		talih_pass2_finish_init_end(line - TALIH_PASS2_INIT_END_START, tag);
		talih_pass2_followup_line = 0;
		return;
	}
	if (line >= TALIH_PASS2_CAMERA_START) {
		talih_pass2_finish_camera(line - TALIH_PASS2_CAMERA_START, tag);
		talih_pass2_followup_line = 0;
		return;
	}
	pr_info("TALIH_PASS2_DIAG: binder prefix line %u result=%u\n", line, tag);
	if (line == 349) {
		int ret = tag ? -EIO : talih_pass2_verify_sdcard();

		pr_info("TALIH_PASS2_DIAG: sdcard L349 created=%d boundary=%d\n",
			talih_pass2_sdcard_inode != NULL, ret);
		if (ret)
			talih_pass2_stop_service(ret);
	}
	if ((line == TALIH_PASS2_CONNECT_SNAPUSERD || line == TALIH_PASS2_TRADEIN) &&
	    !talih_pass2_branch_seen)
		talih_pass2_stop_service(-EIO);
	if (entry) {
		struct path path;
		bool mounted = false;
		int ret;

		ret = kern_path(entry->target, LOOKUP_DIRECTORY, &path);
		if (!ret) {
			mounted = path.mnt != talih_pass2_mount_target.mnt &&
				  path.dentry == path.mnt->mnt_root &&
				  !strcmp(path.dentry->d_sb->s_type->name, entry->type);
			if (line == 568) {
				unsigned int mask = MNT_NOSUID | MNT_NODEV | MNT_NOEXEC;

				mounted = mounted && (path.mnt->mnt_flags & mask) == mask &&
					  !__mnt_is_readonly(path.mnt);
				if (mounted) {
					talih_pass2_vm_root = path;
					path_get(&talih_pass2_vm_root);
				}
			}
			path_put(&path);
		}
		path_put(&talih_pass2_mount_target);
		talih_pass2_followup_mount = NULL;
		pr_info("TALIH_PASS2_DIAG: binder prefix mount %s gate=%d mounted=%d lookup=%d\n",
			entry->type, talih_pass2_mount_used, mounted, ret);
		if (line != 300 && line != 509 && (tag || !talih_pass2_mount_used || !mounted))
			talih_pass2_stop_service(-EIO);
		if (line == 125)
			talih_pass2_tmp_mounted = true;
		else if (line == 290)
			talih_pass2_config_mounted = true;
		else if (line == 296)
			talih_pass2_binder_mounted = true;
	}
	if (line == 288)
		path_put(&talih_pass2_restorecon_root);
	if (bssl >= 0) {
		if (tag || talih_pass2_bssl_pending)
			talih_pass2_stop_service(-EIO);
		talih_pass2_bssl_pending = bssl + 1;
	}
	if (line == TALIH_PASS2_PRNG && !tag &&
	    !wait_for_completion_timeout(&talih_pass2_prng_exec, 3 * HZ))
		talih_pass2_stop_service(-ETIMEDOUT);
	if (line >= TALIH_PASS2_TAIL_START) {
		unsigned int i = line - TALIH_PASS2_TAIL_START;
		u32 rc_line;

		if (i != talih_pass2_tail_next || i >= ARRAY_SIZE(talih_pass2_tail_commands))
			talih_pass2_stop_service(-EIO);
		rc_line = talih_pass2_tail_commands[i].line;
		pr_info("TALIH_PASS2_DIAG: init tail returned file=%s line=%u result=%u\n",
			kbasename(talih_pass2_tail_source(i)), rc_line, tag);
		if (i >= TALIH_PASS2_TAIL_PERFETTO) {
			int ret = talih_pass2_setprop_boundary(rc_line, tag);

			if (ret)
				talih_pass2_stop_service(ret);
		}
		if (rc_line == 47 || rc_line == 48 ||
		    (i >= TALIH_PASS2_TAIL_ITEMS_FIRST && i < TALIH_PASS2_TAIL_SYSTEM_BSSL)) {
			int ret = talih_pass2_finish_meta(rc_line, tag);

			if (ret)
				talih_pass2_stop_service(ret);
			accepted_error = i == TALIH_PASS2_TAIL_CMDLINE;
		}
		if (!tag && i == TALIH_PASS2_TAIL_PROJECT_FIRST) {
			int ret = talih_pass2_check_media_usbotg(S_IFDIR);

			pr_info("TALIH_PASS2_DIAG: project directory line=%u boundary=%d\n",
				rc_line, ret);
			if (ret)
				talih_pass2_stop_service(ret);
		}
		if (i == TALIH_PASS2_TAIL_PROJECT_FIRST + 1) {
			int ret = talih_pass2_finish_usbotg(tag);

			if (ret)
				talih_pass2_stop_service(ret);
			accepted_error = true;
		}
		if (!tag && i == TALIH_PASS2_TAIL_SYSTEM_AEE) {
			unsigned long filter = READ_ONCE(current->mm->flags) & MMF_DUMP_FILTER_MASK;
			int ret;

			filter >>= MMF_DUMP_FILTER_SHIFT;
			ret = filter == 39 ? talih_pass2_check_coredump_filter() : -EIO;

			pr_info("TALIH_PASS2_DIAG: system AEE coredump_filter=%#lx boundary=%d\n",
				filter, ret);
			if (ret)
				talih_pass2_stop_service(ret);
		}
		if (i == TALIH_PASS2_TAIL_VENDOR_AEE) {
			int ret = talih_pass2_finish_vendor_aee(tag);

			if (ret)
				talih_pass2_stop_service(ret);
			accepted_error = true;
		}
		if (!tag && i == TALIH_PASS2_TAIL_AUDIO) {
			int ret = talih_pass2_audio_dir(true);

			pr_info("TALIH_PASS2_DIAG: audioserver directory boundary=%d\n", ret);
			if (ret)
				talih_pass2_stop_service(ret);
		}
		if (!tag && rc_line == 36) {
			int ret = talih_pass2_verify_stune_io();

			pr_info("TALIH_PASS2_DIAG: stune io boundary=%d\n", ret);
			if (ret)
				talih_pass2_stop_service(ret);
		}
		if (rc_line == 39) {
			bool collision = tag && talih_pass2_sdcard_eexist &&
					 talih_pass2_sdcard_inode;
			int ret = talih_pass2_finish_sdcard(!tag || collision);

			if (ret)
				talih_pass2_stop_service(ret);
			if (collision) {
				accepted_error = true;
				pr_info("TALIH_PASS2_DIAG: sdcard expected EEXIST; original link preserved\n");
			}
		}
		if (!tag && rc_line == 44) {
			int ret = talih_pass2_verify_cd_rom();

			pr_info("TALIH_PASS2_DIAG: cd-rom directory boundary=%d\n", ret);
			if (ret)
				talih_pass2_stop_service(ret);
		}
		if (!tag || accepted_error)
			talih_pass2_tail_next++;
	}
	/* 逐项验证预期的无副作用分支；其他原生错误仍按阶段停车。 */
	if (tag && !accepted_error && ((line >= 295 && line <= 308 && line != 300) ||
				       (line >= 567 && line <= 572) ||
				       line >= TALIH_PASS2_CONNECT_SNAPUSERD))
		talih_pass2_stop_service(-EIO);
	if (line == 572) {
		int ret = talih_pass2_check_init_child("/mnt/vm/early", "/mnt/vm",
						       TMPFS_MAGIC, S_IFDIR);

		pr_info("TALIH_PASS2_DIAG: init VM boundary=%d\n", ret);
		if (ret)
			talih_pass2_stop_service(ret);
	}
	if (line == 308) {
		int ret = talih_pass2_verify_binderfs();

		pr_info("TALIH_PASS2_DIAG: binderfs boundary=%d before services\n", ret);
		if (!ret)
			ret = talih_pass2_manager_prefix_ready();
		pr_info("TALIH_PASS2_DIAG: framework init prerequisites=%d\n", ret);
		if (ret)
			talih_pass2_stop_service(ret);
		talih_pass2_followup_phase = TALIH_PASS2_MANAGER_INIT;
	} else if (talih_pass2_followup_phase == TALIH_PASS2_MANAGER_INIT) {
		talih_pass2_finish_core(line, tag);
	}
	if (talih_pass2_followup_phase == TALIH_PASS2_MAIN_EARLY && line == 128) {
		talih_pass2_followup_phase = TALIH_PASS2_IMPORTS;
		talih_pass2_phase_last = 0;
	} else if (line >= TALIH_PASS2_CONNECT_SNAPUSERD && line <= TALIH_PASS2_KEYCHORD) {
		talih_pass2_builtin_index++;
		if (line == TALIH_PASS2_KEYCHORD)
			talih_pass2_followup_phase = TALIH_PASS2_INIT;
	}
	talih_pass2_followup_line = 0;
}

static u32 talih_pass2_action_tag(void)
{
	unsigned long result = untagged_addr(talih_pass2_result);
	u32 tag;

	if (!result || result > TASK_SIZE - 0x24 ||
	    !talih_pass2_read_user(result + 0x20, &tag, sizeof(tag)) || tag > 1) {
		pr_emerg("TALIH_PASS2_DIAG: init action %u result invalid\n",
			 talih_pass2_next_action);
		talih_pass2_stop(-EFAULT);
	}
	return tag;
}

static bool talih_pass2_note_native_error(const char *scope, unsigned int line,
					   int code, const char *prefix)
{
	unsigned long result = untagged_addr(talih_pass2_result);
	struct {
		unsigned long text[3];
		int code;
	} error;
	const u8 *bytes = (const u8 *)error.text;
	char message[192];
	unsigned int i, len;

	if (!talih_pass2_read_user(result, &error, sizeof(error)))
		return false;
	/* 实装 ResultError：24 字节 libc++ string，随后是原生错误码。 */
	if (bytes[0] & 1) {
		len = min_t(unsigned long, error.text[1], sizeof(message) - 1);
		if (len && !talih_pass2_read_user(error.text[2], message, len))
			return false;
	} else {
		len = bytes[0] >> 1;
		if (len > 22)
			return false;
		memcpy(message, bytes + 1, len);
	}
	for (i = 0; i < len; i++)
		if (message[i] < ' ' || message[i] > '~')
			message[i] = '?';
	message[len] = '\0';
	pr_info("TALIH_PASS2_DIAG: native %s line=%u code=%d message=%s\n",
		scope, line, error.code, message);
	return prefix && error.code == code && !strncmp(message, prefix, strlen(prefix));
}

static bool talih_pass2_match_aee_error(u32 line)
{
	/* 比对同一次原生 open 已发布的 errno，而不是 wrapper 构造初值。 */
	int result = smp_load_acquire(&talih_pass2_vendor_aee.open_result);
	const char *message = "Unable to write to file '" TALIH_PASS2_AEE_NODE "': open() failed";

	if (result != -EACCES && result != -EPERM)
		message = NULL;
	return talih_pass2_note_native_error("init tail", line, -result, message);
}

static bool talih_pass2_match_cmdline_error(u32 line)
{
	/* 比对绑定任务在原生 setattr 检查处交付的拒绝。 */
	int result = smp_load_acquire(&talih_pass2_meta.cmdline_result);
	const char *message = "fchmodat() failed";

	if (result != -EACCES && result != -EPERM)
		message = NULL;
	return talih_pass2_note_native_error("init tail", line, -result, message);
}

static bool talih_pass2_match_late_bootprof_error(u32 line)
{
	const char *message = "Unable to write to file '/proc/bootprof': open() failed";

	return talih_pass2_note_native_error("late-init", line, EACCES, message);
}

static bool talih_pass2_match_camera_oom_error(u32 line)
{
	int result = READ_ONCE(talih_pass2_camera_limit.result);
	const char *message = "Unable to write to file '" TALIH_PASS2_CAMERA_OOM "': open() failed";

	if ((result != -EACCES && result != -EPERM) ||
	    READ_ONCE(talih_pass2_camera_limit.open_result) != result)
		message = NULL;
	return talih_pass2_note_native_error("late-init", line, -result, message);
}

static bool talih_pass2_match_absent_error(const struct talih_pass2_rc_command *entry)
{
	/* 先核真实 open，再读对应的 RC 错误对象。 */
	int result = smp_load_acquire(&talih_pass2_absent.result);
	const char *name = talih_pass2_absent.name;
	unsigned long object = untagged_addr(talih_pass2_result);
	int code = -result, native_code;
	char text[192];

	if (result != -EACCES && result != -ENOENT)
		return talih_pass2_note_native_error("late-init", entry->line, 0, NULL);
	if (talih_pass2_late_is_copy(entry)) {
		/* copy 外层可能没有 errno；原始值由 open 回执独立约束。 */
		if (talih_pass2_read_user(object + 0x18, &native_code, sizeof(native_code)) &&
		    !native_code)
			code = 0;
		scnprintf(text, sizeof(text),
			  "Could not write to output file '%s': open() failed", name);
	} else {
		scnprintf(text, sizeof(text), "Unable to write to file '%s': open() failed", name);
	}
	return talih_pass2_note_native_error("late-init", entry->line, code, text);
}

static void talih_pass2_capture_followup_result(struct callback_head *work)
{
	unsigned int line = talih_pass2_followup_line;

	/* 在 ExecuteCommand 析构 Result 前取值，等原生返回后才关门。 */
	talih_pass2_followup_tag = talih_pass2_action_tag();
	talih_pass2_sdcard_eexist = false;
	talih_pass2_usbotg.native_erofs = false;
	talih_pass2_vendor_aee.native_error = false;
	talih_pass2_late_bootprof_eacces = false;
	if (talih_pass2_followup_tag) {
		if (line == 552 || line == 559 || (line >= 562 && line <= 564)) {
			talih_pass2_note_native_error("start", line, 0, NULL);
		} else if (line == TALIH_PASS2_EARLY_FS_BOOTPROF) {
			talih_pass2_early_fs_bootprof_eacces =
				talih_pass2_match_late_bootprof_error(681);
		} else if (line == TALIH_PASS2_PROPERTY_TRIGGERS) {
			talih_pass2_note_native_error("queue_property_triggers", 0, 0, NULL);
		} else if (line == TALIH_PASS2_D0_EXEC) {
			talih_pass2_note_native_error("D0 exec", 2, 0, NULL);
		} else if (line == TALIH_PASS2_VOLD_LOOKUP) {
			talih_pass2_note_native_error("vold lookup", 684, 0, NULL);
		} else if (line >= TALIH_PASS2_LATE_START) {
			unsigned int i = line - TALIH_PASS2_LATE_START;
			const struct talih_pass2_rc_command *entry;

			entry = i < ARRAY_SIZE(talih_pass2_late_commands) ?
				&talih_pass2_late_commands[i] : NULL;
			if (!i)
				talih_pass2_late_bootprof_eacces =
					talih_pass2_match_late_bootprof_error(618);
			else if (entry && READ_ONCE(talih_pass2_absent.entry) == entry)
				talih_pass2_absent.native_error =
					talih_pass2_match_absent_error(entry);
			else if (entry && i >= TALIH_PASS2_LATE_CAMERA && entry->line == 147 &&
				 READ_ONCE(talih_pass2_camera_limit.active) &&
				 talih_pass2_camera_limit.oom)
				talih_pass2_camera_limit.native_error =
					talih_pass2_match_camera_oom_error(entry->line);
			else if (entry)
				talih_pass2_note_native_error("late-init", entry->line, 0, NULL);
		} else if (line >= TALIH_PASS2_INIT_END_START) {
			unsigned int i = line - TALIH_PASS2_INIT_END_START;

			if (i == TALIH_PASS2_INIT_END_CUST)
				talih_pass2_cust_erofs =
					talih_pass2_note_native_error("init end", 5, EROFS,
								     "lchown failed on ");
			else if (i < ARRAY_SIZE(talih_pass2_init_end_commands))
				talih_pass2_note_native_error("init end",
							     talih_pass2_init_end_commands[i].line,
							     0, NULL);
		} else if (line >= TALIH_PASS2_CAMERA_START) {
			unsigned int i = line - TALIH_PASS2_CAMERA_START;

			if (i < ARRAY_SIZE(talih_pass2_camera_commands))
				talih_pass2_note_native_error("cameraopt",
						     talih_pass2_camera_commands[i].line,
						     0, NULL);
		} else if (line >= TALIH_PASS2_TAIL_START &&
			   line - TALIH_PASS2_TAIL_START < ARRAY_SIZE(talih_pass2_tail_commands)) {
			unsigned int i = line - TALIH_PASS2_TAIL_START;
			u32 rc_line = talih_pass2_tail_commands[i].line;

			if (rc_line == 39)
				talih_pass2_sdcard_eexist =
					talih_pass2_note_native_error("init tail", rc_line, EEXIST,
								      "symlink() failed");
			else if (i == TALIH_PASS2_TAIL_PROJECT_FIRST + 1)
				talih_pass2_usbotg.native_erofs =
					talih_pass2_note_native_error("init tail", rc_line, EROFS,
								      "mkdir() failed on "
								      TALIH_PASS2_USBOTG_PATH);
			else if (i == TALIH_PASS2_TAIL_VENDOR_AEE)
				talih_pass2_vendor_aee.native_error =
					talih_pass2_match_aee_error(rc_line);
			else if (i == TALIH_PASS2_TAIL_CMDLINE)
				talih_pass2_meta.cmdline_error_matched =
					talih_pass2_match_cmdline_error(rc_line);
			else
				talih_pass2_note_native_error("init tail", rc_line, 0, NULL);
		}
	}
	talih_pass2_followup_result_seen = true;
}

static void talih_pass2_action_return(struct callback_head *work)
{
	unsigned int step = talih_pass2_next_action;
	u32 tag;

	if (step >= TALIH_PASS2_FOLLOWUP_START) {
		talih_pass2_followup_return(talih_pass2_followup_tag);
		talih_pass2_followup_result_seen = false;
	} else if (step < ARRAY_SIZE(talih_pass2_builtins)) {
		tag = talih_pass2_action_tag();
		pr_info("TALIH_PASS2_DIAG: builtin %s returned, result=%u\n",
			talih_pass2_builtins[step].name, tag);
		if (tag) {
			talih_pass2_report_mounts();
			talih_pass2_stop(-ECANCELED);
		}
		if (!step) {
			int ret = talih_pass2_setup_stune();

			pr_info("TALIH_PASS2_DIAG: stune hierarchy boundary=%d\n", ret);
			if (ret) {
				talih_pass2_report_mounts();
				talih_pass2_stop(ret);
			}
		}
	} else {
		const struct talih_pass2_rc_command *entry;

		entry = &talih_pass2_early_init[step - ARRAY_SIZE(talih_pass2_builtins)];
		tag = talih_pass2_action_tag();
		pr_info("TALIH_PASS2_DIAG: early-init line %u %s returned, result=%u\n",
			entry->line, entry->args[0], tag);
		if (entry->line == 104) {
			int ret = tag ? -EIO : talih_pass2_verify_linker_config();

			pr_info("TALIH_PASS2_DIAG: L104 linkerconfig boundary=%d\n", ret);
			if (ret)
				talih_pass2_stop_service(ret);
			talih_pass2_finish_linker();
			ret = talih_pass2_followup_ready();
			pr_info("TALIH_PASS2_DIAG: binder prefix prerequisites=%d\n", ret);
			if (ret)
				talih_pass2_stop_service(ret);
			mod_delayed_work(system_wq, &talih_pass2_ueventd_watchdog, 20 * HZ);
		}
		talih_pass2_rc_errors += tag;
		if (tag && entry->line != 17 && entry->line != 39 && entry->line != 98)
			talih_pass2_stop_service(-ECANCELED);
		if (entry->line == 95) {
			int status = -ETIMEDOUT;

			pr_info("TALIH_PASS2_DIAG: init start ueventd returned; waiting for child\n");
			if (wait_for_completion_timeout(&talih_pass2_ueventd_done, 30 * HZ))
				status = talih_pass2_ueventd_result;
			pr_info("TALIH_PASS2_DIAG: ueventd boundary before tracefs; status=%d phase=%u forks=%u reaps=%u rc_errors=%u\n",
				status, READ_ONCE(talih_pass2_ueventd_phase),
				READ_ONCE(talih_pass2_worker_forks),
				READ_ONCE(talih_pass2_worker_reaps), talih_pass2_rc_errors);
			if (status)
				talih_pass2_stop_service(status);
		}
		if (entry->line == 98) {
			struct path path;
			bool mounted = false;
			gid_t gid = (gid_t)-1;
			int ret;

			ret = kern_path(talih_pass2_tracefs_path, LOOKUP_DIRECTORY, &path);
			if (!ret) {
				mounted = path.mnt != talih_pass2_tracefs_target.mnt &&
					  path.dentry == path.mnt->mnt_root &&
					  path.dentry->d_sb->s_magic == TRACEFS_MAGIC;
				gid = i_gid_read(d_inode(path.dentry));
				path_put(&path);
			}
			path_put(&talih_pass2_tracefs_target);
			pr_info("TALIH_PASS2_DIAG: tracefs boundary before APEX; result=%u gate=%d mounted=%d gid=%u lookup=%d\n",
				tag, talih_pass2_tracefs_used, mounted, gid, ret);
			if (tag || !talih_pass2_tracefs_used || !mounted || gid != 3012)
				talih_pass2_stop_service(-EIO);
		}
		if (entry->line == 103) {
			int status = -ETIMEDOUT;

			if (wait_for_completion_timeout(&talih_pass2_apexd_done, 20 * HZ))
				status = talih_pass2_apexd_result;
			pr_emerg("TALIH_PASS2_DIAG: apexd bootstrap XML boundary; status=%d phase=%u\n",
				 status, READ_ONCE(talih_pass2_apexd_phase));
			if (status)
				talih_pass2_stop_service(status);
		}
	}

	talih_pass2_action_active = false;
	talih_pass2_next_action++;
}

static int talih_pass2_action_hit(struct uprobe_consumer *self,
				  struct pt_regs *regs)
{
	struct talih_pass2_probe *probe;
	struct callback_head *work;

	if (current->mm != READ_ONCE(talih_pass2_second_mm))
		return 0;
	probe = container_of(self, struct talih_pass2_probe, consumer);
	if (task_pid_nr(current) != 1 || instruction_pointer(regs) != probe->pc)
		panic("TALIH_PASS2_DIAG: unexpected init action probe hit");

	if (probe->offset == 0xe8870UL) {
		if (talih_pass2_action_active)
			panic("TALIH_PASS2_DIAG: nested init action blocked");
		if (regs->regs[30] != talih_pass2_init_bias + TALIH_PASS2_ACTION_CALL_RET)
			panic("TALIH_PASS2_DIAG: unexpected init action caller");
		talih_pass2_action = regs->regs[0];
		talih_pass2_command = regs->regs[1];
		talih_pass2_original_command = regs->regs[23];
		talih_pass2_action_sp = user_stack_pointer(regs);
		work = &talih_pass2_check_work;
	} else if (probe->offset == TALIH_PASS2_ACTION_LOCAL_RET) {
		if (!talih_pass2_action_active || regs->regs[30] != probe->pc)
			panic("TALIH_PASS2_DIAG: unverified builtin return blocked");
		if (talih_pass2_next_action >= TALIH_PASS2_FOLLOWUP_START)
			return 0;
		/* 保留 L104 及其前缀已验证的本地返回路径。 */
		talih_pass2_result = regs->regs[19];
		work = &talih_pass2_return_work;
	} else {
		unsigned long sp = user_stack_pointer(regs);

		if (!talih_pass2_followup_line)
			return 0;
		if (!talih_pass2_action_active)
			panic("TALIH_PASS2_DIAG: unverified command completion blocked");
		if (probe->offset == TALIH_PASS2_ACTION_RESULT) {
			if (talih_pass2_followup_result_seen ||
			    sp + TALIH_PASS2_ACTION_FRAME_SIZE != talih_pass2_action_sp ||
			    regs->regs[19] != talih_pass2_command ||
			    regs->regs[20] != talih_pass2_action)
				panic("TALIH_PASS2_DIAG: unexpected command result frame");
			talih_pass2_result = sp + TALIH_PASS2_ACTION_RESULT_SLOT;
			work = &talih_pass2_result_work;
		} else {
			if (!talih_pass2_followup_result_seen || sp != talih_pass2_action_sp ||
			    regs->regs[19] != talih_pass2_command || regs->regs[30] != probe->pc)
				panic("TALIH_PASS2_DIAG: unexpected command return frame");
			work = &talih_pass2_return_work;
		}
	}

	/* 在持锁回调之外、返回用户态之前检查命令或重启。 */
	if (task_work_add(current, work, true))
		panic("TALIH_PASS2_DIAG: failed to queue builtin probe work");
	return 0;
}

static void talih_pass2_check_native_branch(struct callback_head *work)
{
	pr_info("TALIH_PASS2_DIAG: builtin branch %u no-action=%d\n",
		talih_pass2_followup_line, talih_pass2_branch_safe);
	if (!talih_pass2_branch_safe)
		talih_pass2_stop_service(-EPERM);
	talih_pass2_branch_seen = true;
}

static int talih_pass2_native_branch_hit(struct uprobe_consumer *self,
					struct pt_regs *regs)
{
	struct talih_pass2_probe *probe;
	bool snapuserd;
	unsigned int id;

	if (current->mm != READ_ONCE(talih_pass2_second_mm))
		return 0;
	probe = container_of(self, struct talih_pass2_probe, consumer);
	snapuserd = probe->offset == TALIH_PASS2_SNAPUSERD_BRANCH;
	id = snapuserd ? TALIH_PASS2_CONNECT_SNAPUSERD : TALIH_PASS2_TRADEIN;
	if (task_pid_nr(current) != 1 || instruction_pointer(regs) != probe->pc ||
	    regs->regs[30] != probe->pc || !talih_pass2_action_active ||
	    talih_pass2_followup_line != id || talih_pass2_branch_seen)
		panic("TALIH_PASS2_DIAG: unexpected native branch probe hit");

	/* 不改寄存器或分支；只让实装指令走其原生无动作路径。 */
	talih_pass2_branch_safe = snapuserd ? !(regs->regs[0] & BIT_ULL(32)) :
					     (u32)regs->regs[0] == U32_MAX;
	if (task_work_add(current, &talih_pass2_branch_work, true))
		panic("TALIH_PASS2_DIAG: failed to queue native branch check");
	return 0;
}

static void talih_pass2_report_action_queue(struct callback_head *work)
{
	unsigned long manager = untagged_addr(talih_pass2_queue_manager);
	unsigned long header[5], map, first, count, i;

	/* 实装 ExecuteOneCommand 的已匹配 Action* deque，每块 512 个指针。 */
	if (!manager || manager > TASK_SIZE - 0xa0 ||
	    !talih_pass2_read_user(manager + 0x78, header, sizeof(header)))
		return;
	map = untagged_addr(header[0]);
	first = header[3];
	count = min(header[4], 32UL);
	if (!map || map > TASK_SIZE - SZ_32K || first >= SZ_1M)
		return;
	pr_info("TALIH_PASS2_DIAG: action queue step=%u count=%lu\n",
		talih_pass2_next_action, header[4]);
	for (i = 0; i < count; i++) {
		unsigned long index = first + i, block, action, commands;
		u32 line;

		if (!talih_pass2_read_user(map + (index / 512) * sizeof(block),
					  &block, sizeof(block)))
			break;
		block = untagged_addr(block);
		if (!block || block > TASK_SIZE - SZ_4K ||
		    !talih_pass2_read_user(block + (index % 512) * sizeof(action),
					  &action, sizeof(action)))
			break;
		action = untagged_addr(action);
		if (!action || action > TASK_SIZE - 0x70 ||
		    (!i && action != untagged_addr(talih_pass2_queue_first)) ||
		    !talih_pass2_read_user(action + 0x30, &commands, sizeof(commands)))
			break;
		commands = untagged_addr(commands);
		if (!commands || commands > TASK_SIZE - 0x54 ||
		    !talih_pass2_read_user(commands + 0x50, &line, sizeof(line)))
			break;
		talih_pass2_report_followup_source(action, line, 0);
	}
}

static int talih_pass2_action_queue_hit(struct uprobe_consumer *self,
					struct pt_regs *regs)
{
	struct talih_pass2_probe *probe;
	unsigned int step = talih_pass2_next_action;
	bool init_done = talih_pass2_followup_phase == TALIH_PASS2_MANAGER_INIT &&
			 talih_pass2_phase_last == 572 &&
			 talih_pass2_init_end_next == ARRAY_SIZE(talih_pass2_init_end_commands);

	if (current->mm != READ_ONCE(talih_pass2_second_mm) || task_pid_nr(current) != 1 ||
	    regs->regs[1])
		return 0;
	if (!init_done && step != ARRAY_SIZE(talih_pass2_builtins) &&
	    (talih_pass2_followup_phase != TALIH_PASS2_INIT || talih_pass2_phase_last) &&
	    (talih_pass2_followup_phase != TALIH_PASS2_MANAGER_INIT ||
	     talih_pass2_phase_last != 572 || talih_pass2_tail_next))
		return 0;
	probe = container_of(self, struct talih_pass2_probe, consumer);
	if (instruction_pointer(regs) != probe->pc)
		return 0;
	talih_pass2_queue_manager = regs->regs[19];
	talih_pass2_queue_first = regs->regs[20];
	talih_pass2_queue_step = step;
	if (task_work_add(current, &talih_pass2_queue_work, true))
		pr_warn_once("TALIH_PASS2_DIAG: action queue snapshot unavailable\n");
	return 0;
}

static void talih_pass2_block_native_shutdown(struct callback_head *work)
{
	pr_emerg("TALIH_PASS2_DIAG: native powerctl blocked in BinderFS diagnostic\n");
	talih_pass2_stop_service(-EPERM);
}

static int talih_pass2_shutdown_hit(struct uprobe_consumer *self, struct pt_regs *regs)
{
	struct talih_pass2_probe *probe;

	if (current->mm != READ_ONCE(talih_pass2_second_mm) ||
	    !READ_ONCE(talih_pass2_ueventd_enabled))
		return 0;
	probe = container_of(self, struct talih_pass2_probe, consumer);
	if (task_tgid_nr(current) != 1 || instruction_pointer(regs) != probe->pc ||
	    atomic_xchg(&talih_pass2_shutdown_requested, 1) ||
	    task_work_add(current, &talih_pass2_shutdown_work, true))
		panic("TALIH_PASS2_DIAG: unexpected native powerctl probe hit");
	return 0;
}

static bool talih_pass2_allow_system_bssl_reap(void)
{
	unsigned int pending = talih_pass2_bssl_pending;
	unsigned long service = talih_pass2_reap_service;
	const struct talih_pass2_bssl_image *image;
	struct talih_pass2_bssl_state *state;
	struct task_struct *task;
	siginfo_t info;
	u32 flags;
	pid_t pid;
	bool child;

	if (!talih_pass2_reap_from_wait || pending <= TALIH_PASS2_BSSL_SYSTEM_FIRST ||
	    pending > ARRAY_SIZE(talih_pass2_bssl_images))
		return false;
	image = &talih_pass2_bssl_images[pending - 1];
	state = &talih_pass2_bssl_state[pending - 1];
	task = READ_ONCE(state->task);
	if (!task || !READ_ONCE(state->committed) || READ_ONCE(state->reaped) ||
	    state->reap_allowed || READ_ONCE(task->exit_state) != EXIT_ZOMBIE)
		return false;
	rcu_read_lock();
	child = rcu_dereference(task->real_parent) == current;
	rcu_read_unlock();
	if (!child || !service || service > TASK_SIZE - 0x38 ||
	    !talih_pass2_read_user(talih_pass2_reap_info, &info, sizeof(info)) ||
	    !talih_pass2_read_user(service + 0x30, &flags, sizeof(flags)) ||
	    !talih_pass2_read_user(service + 0x34, &pid, sizeof(pid)))
		return false;
	if (pid <= 1 || pid != task_pid_vnr(task) || pid != info.si_pid ||
	    !talih_pass2_match_string(service, kbasename(image->path)))
		return false;
	/* 实装 flags：ONESHOT|RUNNING|EXEC，不能处于重启或临时服务态。 */
	if ((flags & 0x150e) != 0x406 || info.si_signo != SIGCHLD ||
	    info.si_code != CLD_EXITED || info.si_status) {
		pr_info("TALIH_PASS2_DIAG: system boringssl Reap refused pid=%d flags=%#x code=%d status=%d\n",
			pid, flags, info.si_code, info.si_status);
		return false;
	}
	state->reap_allowed = true;
	pr_info("TALIH_PASS2_DIAG: system boringssl native Reap path=%s pid=%d status=0\n",
		image->path, pid);
	return true;
}

static void talih_pass2_block_core_reap(struct callback_head *work)
{
	if (talih_pass2_allow_system_bssl_reap())
		return;
	pr_emerg("TALIH_PASS2_DIAG: native service reap blocked before onrestart\n");
	talih_pass2_stop_service(-ECHILD);
}

static int talih_pass2_core_reap_hit(struct uprobe_consumer *self, struct pt_regs *regs)
{
	struct talih_pass2_probe *probe;

	if (current->mm != READ_ONCE(talih_pass2_second_mm) ||
	    talih_pass2_followup_phase != TALIH_PASS2_MANAGER_INIT)
		return 0;
	probe = container_of(self, struct talih_pass2_probe, consumer);
	if (task_pid_nr(current) != 1 || instruction_pointer(regs) != probe->pc)
		panic("TALIH_PASS2_DIAG: unexpected native service reap probe hit");
	/* ReapAnyOutstandingChildren 的真实 BL，siginfo 位于调用者 SP+0x60。 */
	talih_pass2_reap_service = untagged_addr(regs->regs[0]);
	talih_pass2_reap_info = untagged_addr(regs->regs[1]);
	talih_pass2_reap_from_wait = regs->regs[30] == talih_pass2_init_bias + 0x1961c8 &&
				     talih_pass2_reap_info == untagged_addr(regs->sp) + 0x60;
	if (task_work_add(current, &talih_pass2_core_reap_work, true))
		panic("TALIH_PASS2_DIAG: unexpected native service reap probe hit");
	return 0;
}

static struct callback_head talih_pass2_vold_lookup_work;
static unsigned long talih_pass2_vold_lookup_service;
static bool talih_pass2_vold_precall;

static void talih_pass2_report_vold_lookup(struct callback_head *work)
{
	static const char * const argv[] = {
		"/system/bin/vold",
		"--blkid_context=u:r:blkid:s0",
		"--blkid_untrusted_context=u:r:blkid_untrusted:s0",
		"--fsck_context=u:r:fsck:s0",
		"--fsck_untrusted_context=u:r:fsck_untrusted:s0",
	};
	unsigned long service = talih_pass2_vold_lookup_service;
	unsigned long span[2], begin, end;
	bool found = false, fields = false;
	unsigned int i = 0;
	u32 flags = 0;
	pid_t pid = -1;
	int ret = -EPROTO;

	if (!talih_pass2_vold_precall || !service || service > TASK_SIZE - 0x2f0 ||
	    atomic_read(&talih_pass2_vold_unbound))
		goto stop;
	found = talih_pass2_match_string(service, "vold");
	if (!found || !talih_pass2_read_user(service + 0x30, &flags, sizeof(flags)) ||
	    !talih_pass2_read_user(service + 0x34, &pid, sizeof(pid)) ||
	    !talih_pass2_read_user(service + 0x2e0, span, sizeof(span)))
		goto stop;
	fields = true;
	begin = untagged_addr(span[0]);
	end = untagged_addr(span[1]);
	if (!begin || end > TASK_SIZE || end < begin || end - begin != ARRAY_SIZE(argv) * 24)
		goto stop;
	for (; i < ARRAY_SIZE(argv); i++) {
		if (!talih_pass2_match_string(begin + i * 24, argv[i]))
			goto stop;
	}
	if (!pid && !atomic_read(&talih_pass2_vold_unbound))
		ret = -ECANCELED;
stop:
	pr_info("TALIH_PASS2_DIAG: early-fs L684 vold lookup precall=%d name=%d argv=%u fields=%d pid=%d flags=%#x\n",
		talih_pass2_vold_precall, found, i, fields, pid, flags);
	/*
	 * R70：身份核过（ret == -ECANCELED）后不再停车，交给 exec 门禁拒绝
	 * vold；身份不符仍按硬门停车。
	 */
	pr_info("TALIH_PASS2_DIAG: early-fs L684 start vold identity boundary=%d\n", ret);
	if (ret != -ECANCELED)
		talih_pass2_stop_service(ret);
}

static void talih_pass2_stop_unbound_vold(struct callback_head *work)
{
	kfree(work);
	talih_pass2_claim_vold_stop();
	pr_emerg("TALIH_PASS2_DIAG: early-fs L684 unbound vold probe; stopping before Start\n");
	talih_pass2_stop_service(-EPROTO);
}

static void talih_pass2_defer_unbound_vold(void)
{
	struct callback_head *work;

	atomic_set(&talih_pass2_vold_unbound, 1);
	/* 异常命中不得复用或覆盖 PID1 的回执回调。 */
	work = kmalloc(sizeof(*work), GFP_ATOMIC);
	if (work) {
		init_task_work(work, talih_pass2_stop_unbound_vold);
		if (!task_work_add(current, work, true))
			return;
		kfree(work);
	}
	panic("TALIH_PASS2_DIAG: cannot park an unbound vold probe");
}

static int talih_pass2_vold_lookup_hit(struct uprobe_consumer *self, struct pt_regs *regs)
{
	struct talih_pass2_probe *probe = container_of(self, struct talih_pass2_probe, consumer);

	if (current->mm != READ_ONCE(talih_pass2_second_mm) ||
	    READ_ONCE(talih_pass2_followup_line) != TALIH_PASS2_VOLD_LOOKUP)
		return 0;
	/* R70：Start 入口保底探针不再参与，放行 Start 后由 exec 门禁拒绝。 */
	if (probe->offset == TALIH_PASS2_SERVICE_START)
		return 0;
	if (task_pid_nr(current) != 1 || instruction_pointer(regs) != probe->pc ||
	    !READ_ONCE(talih_pass2_action_active) ||
	    atomic_xchg(&talih_pass2_vold_hit_claimed, 1)) {
		talih_pass2_defer_unbound_vold();
		return 0;
	}
	/* 查找后、调用前取证；Start 入口仅作保底。 */
	talih_pass2_vold_precall = probe->offset == TALIH_PASS2_VOLD_PRECALL &&
		regs->regs[0] == regs->regs[22] &&
		untagged_addr(regs->regs[8]) == untagged_addr(regs->regs[29]) - 0x40;
	talih_pass2_vold_lookup_service = untagged_addr(regs->regs[0]);
	if (task_work_add(current, &talih_pass2_vold_lookup_work, true))
		panic("TALIH_PASS2_DIAG: cannot park before vold Service::Start");
	return 0;
}

static bool talih_pass2_second_filter(struct uprobe_consumer *self,
				       enum uprobe_filter_ctx ctx,
				       struct mm_struct *mm)
{
	return mm == READ_ONCE(talih_pass2_second_mm);
}

struct talih_pass2_property_work {
	struct callback_head work;
	unsigned long name;
	unsigned long value;
};

static void talih_pass2_report_property_add(struct callback_head *work)
{
	struct talih_pass2_property_work *prop;

	prop = container_of(work, struct talih_pass2_property_work, work);
	if (talih_pass2_match_string(prop->name, "ro.cold_boot_done") &&
	    talih_pass2_match_string(prop->value, "true")) {
		pr_info("TALIH_PASS2_DIAG: property service added ro.cold_boot_done=true\n");
		complete(&talih_pass2_cold_boot_written);
	}
	kfree(prop);
}

static int talih_pass2_property_add_hit(struct uprobe_consumer *self,
					struct pt_regs *regs)
{
	struct talih_pass2_property_work *prop;
	struct talih_pass2_probe *probe;

	if (current->mm != READ_ONCE(talih_pass2_second_mm) ||
	    task_tgid_nr(current) != 1 || task_pid_nr(current) == 1 ||
	    READ_ONCE(talih_pass2_ueventd_phase) != 4 ||
	    (u32)regs->regs[0] != 0 || (u32)regs->regs[24] != 4)
		return 0;
	probe = container_of(self, struct talih_pass2_probe, consumer);
	if (instruction_pointer(regs) != probe->pc || regs->regs[30] != probe->pc)
		return 0;

	/* x19/x20 仍持有字符串对象，离开探针锁后再读内容。 */
	prop = kmalloc(sizeof(*prop), GFP_ATOMIC);
	if (!prop)
		return 0;
	prop->name = regs->regs[19];
	prop->value = regs->regs[20];
	init_task_work(&prop->work, talih_pass2_report_property_add);
	if (task_work_add(current, &prop->work, true))
		kfree(prop);
	return 0;
}

static int talih_pass2_property_queue_hit(struct uprobe_consumer *self, struct pt_regs *regs)
{
	struct talih_pass2_probe *probe = container_of(self, struct talih_pass2_probe, consumer);
	bool all = probe->offset == TALIH_PASS2_ALL_PROPERTIES_QUEUED;
	unsigned long sp = user_stack_pointer(regs);
	int reply = READ_ONCE(talih_pass2_property_queue_reply);

	if (READ_ONCE(talih_pass2_followup_line) != TALIH_PASS2_PROPERTY_TRIGGERS ||
	    task_pid_nr(current) != 1 || current->mm != READ_ONCE(talih_pass2_second_mm) ||
	    !READ_ONCE(talih_pass2_action_active) || reply < 0)
		return 0;
	/* 第二点在原生返回后的 MOVI 之后、Result 存储之前。 */
	if (instruction_pointer(regs) != probe->pc ||
	    regs->regs[30] != probe->pc - (all ? 4 : 0) ||
	    untagged_addr(regs->regs[20]) != untagged_addr(talih_pass2_queue_manager) ||
	    reply != (all ? 1 : 0) ||
	    (all && (sp != talih_pass2_property_queue_sp ||
		     regs->regs[19] != talih_pass2_property_queue_sret))) {
		WRITE_ONCE(talih_pass2_property_queue_reply, -EPROTO);
		return 0;
	}
	if (!all) {
		talih_pass2_property_queue_sp = sp;
		talih_pass2_property_queue_sret = regs->regs[19];
	}
	WRITE_ONCE(talih_pass2_property_queue_reply, reply + 1);
	return 0;
}

static int talih_pass2_tail_setprop_hit(struct uprobe_consumer *self, struct pt_regs *regs)
{
	struct talih_pass2_probe *probe = container_of(self, struct talih_pass2_probe, consumer);
	unsigned int line = READ_ONCE(talih_pass2_followup_line);
	bool tail = line >= TALIH_PASS2_TAIL_START + TALIH_PASS2_TAIL_PERFETTO &&
		    line < TALIH_PASS2_TAIL_START + ARRAY_SIZE(talih_pass2_tail_commands);
	bool end = line >= TALIH_PASS2_INIT_END_START + TALIH_PASS2_INIT_END_PROP &&
		   line < TALIH_PASS2_INIT_END_START + ARRAY_SIZE(talih_pass2_init_end_commands);
	u32 result = regs->regs[0];

	if ((!tail && !end) ||
	    task_pid_nr(current) != 1 || current->mm != READ_ONCE(talih_pass2_second_mm) ||
	    instruction_pointer(regs) != probe->pc || regs->regs[30] != probe->pc)
		return 0;
	/* 实装 do_setprop 丢弃 libbase 返回值；在原指令前保留其布尔回执。 */
	if (READ_ONCE(talih_pass2_tail_setprop_result) != -EINPROGRESS)
		WRITE_ONCE(talih_pass2_tail_setprop_result, -EALREADY);
	else
		WRITE_ONCE(talih_pass2_tail_setprop_result, result <= 1 ? (int)result : -EPROTO);
	return 0;
}

static struct talih_pass2_probe talih_pass2_action_probes[] = {
	{
		.offset = 0xe8870UL,
		.insn = 0xd10383ffU,
		.consumer = {
			.handler = talih_pass2_action_hit,
			.filter = talih_pass2_second_filter,
		},
	}, {
		.offset = TALIH_PASS2_ACTION_LOCAL_RET,
		.insn = 0xf94003f3U,
		.consumer = {
			.handler = talih_pass2_action_hit,
			.filter = talih_pass2_second_filter,
		},
	}, {
		.offset = TALIH_PASS2_ACTION_RESULT,
		.insn = 0x9409b2d9U,
		.consumer = {
			.handler = talih_pass2_action_hit,
			.filter = talih_pass2_second_filter,
		},
	}, {
		.offset = TALIH_PASS2_ACTION_CALL_RET,
		.insn = 0xf9401ff4U,
		.consumer = {
			.handler = talih_pass2_action_hit,
			.filter = talih_pass2_second_filter,
		},
	}, {
		.offset = TALIH_PASS2_VOLD_PRECALL,
		.insn = 0xf81e03bfU,
		.consumer = {
			.handler = talih_pass2_vold_lookup_hit,
			.filter = talih_pass2_second_filter,
		},
	}, {
		.offset = TALIH_PASS2_SERVICE_START,
		.insn = 0xa9ba7bfdU,
		.consumer = {
			.handler = talih_pass2_vold_lookup_hit,
			.filter = talih_pass2_second_filter,
		},
	}, {
		.offset = TALIH_PASS2_ENABLE_TRIGGER_QUEUED,
		.insn = 0x394003e8U,
		.consumer = {
			.handler = talih_pass2_property_queue_hit,
			.filter = talih_pass2_second_filter,
		},
	}, {
		.offset = TALIH_PASS2_ALL_PROPERTIES_QUEUED,
		.insn = 0xf900127fU,
		.consumer = {
			.handler = talih_pass2_property_queue_hit,
			.filter = talih_pass2_second_filter,
		},
	}, {
		.offset = TALIH_PASS2_TAIL_SETPROP_RET,
		.insn = 0xf94016c8U,
		.consumer = {
			.handler = talih_pass2_tail_setprop_hit,
			.filter = talih_pass2_second_filter,
		},
	}, {
		.offset = 0x16bb80UL,
		.insn = 0x37f80780U,
		.consumer = {
			.handler = talih_pass2_property_add_hit,
			.filter = talih_pass2_second_filter,
		},
	}, {
		.offset = TALIH_PASS2_SNAPUSERD_BRANCH,
		.insn = 0xb7000120U,
		.consumer = {
			.handler = talih_pass2_native_branch_hit,
			.filter = talih_pass2_second_filter,
		},
	}, {
		.offset = 0x123088UL,
		.insn = 0xaa1403e0U,
		.consumer = {
			.handler = talih_pass2_action_queue_hit,
			.filter = talih_pass2_second_filter,
		},
	}, {
		.offset = 0x17daf0UL,
		.insn = 0xa9bb7bfdU,
		.consumer = {
			.handler = talih_pass2_shutdown_hit,
			.filter = talih_pass2_second_filter,
		},
	}, {
		.offset = 0x1848b0UL,
		.insn = 0xd10183ffU,
		.consumer = {
			.handler = talih_pass2_shutdown_hit,
			.filter = talih_pass2_second_filter,
		},
	}, {
		.offset = 0x1131d0UL,
		.insn = 0xd103c3ffU,
		.consumer = {
			.handler = talih_pass2_core_reap_hit,
			.filter = talih_pass2_second_filter,
		},
	}, {
		.offset = TALIH_PASS2_TRADEIN_BRANCH,
		.insn = 0x3100041fU,
		.consumer = {
			.handler = talih_pass2_native_branch_hit,
			.filter = talih_pass2_second_filter,
		},
	},
};

static void talih_pass2_report_ueventd_config(struct callback_head *work)
{
	static const char * const paths[] = {
		"/system/etc/ueventd.rc", "/vendor/etc/ueventd.rc",
		"/odm/etc/ueventd.rc", "/vendor/ueventd.rc", "/odm/ueventd.rc",
	};
	const char *name = "other";
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(paths); i++) {
		if (talih_pass2_match_string(talih_pass2_config_path, paths[i])) {
			name = paths[i];
			break;
		}
	}
	pr_info("TALIH_PASS2_DIAG: ueventd config %s parsed=%d\n",
		name, talih_pass2_config_ok);
}

static void talih_pass2_park_ueventd(int status)
{
	talih_pass2_ueventd_result = status;
	complete(&talih_pass2_ueventd_done);

	/* 不进入后续 netlink 循环；PID 1 或超时工作结束诊断。 */
	wait_for_completion(&talih_pass2_ueventd_parked);
}

static void talih_pass2_finish_publish(struct callback_head *work)
{
	int status = -EIO;

	pr_info("TALIH_PASS2_DIAG: ueventd ro.cold_boot_done SetProperty returned %u\n",
		talih_pass2_publish_result);
	if (talih_pass2_publish_result == 1) {
		if (wait_for_completion_timeout(&talih_pass2_cold_boot_written, 2 * HZ))
			status = 0;
		else
			status = -ENODATA;
	}
	WRITE_ONCE(talih_pass2_ueventd_phase, 5);
	talih_pass2_park_ueventd(status);
}

static bool talih_pass2_ueventd_filter(struct uprobe_consumer *self,
				       enum uprobe_filter_ctx ctx,
				       struct mm_struct *mm)
{
	return mm == READ_ONCE(talih_pass2_ueventd_mm);
}

#define TALIH_UEVENTD_MAIN	0x19c1c0UL
#define TALIH_UEVENTD_CFG_ITEM	0x1a5d50UL
#define TALIH_UEVENTD_CFG_DONE	0x19c750UL
#define TALIH_UEVENTD_FORK_RET	0x19d4d0UL
#define TALIH_UEVENTD_REAP_OK	0x19d778UL
#define TALIH_UEVENTD_PUBLISH	0x19d860UL
#define TALIH_UEVENTD_PUBLISH_RET	0x19d868UL

static int talih_pass2_ueventd_hit(struct uprobe_consumer *self,
				   struct pt_regs *regs)
{
	struct talih_pass2_probe *probe;
	struct callback_head *work = NULL;

	if (current->mm != READ_ONCE(talih_pass2_ueventd_mm))
		return 0;
	probe = container_of(self, struct talih_pass2_probe, consumer);
	if (current != READ_ONCE(talih_pass2_ueventd_task) ||
	    instruction_pointer(regs) != probe->pc)
		panic("TALIH_PASS2_DIAG: unexpected ueventd probe hit");

	switch (probe->offset) {
	case TALIH_UEVENTD_MAIN:
		if (talih_pass2_ueventd_phase != 1)
			goto reject;
		WRITE_ONCE(talih_pass2_ueventd_phase, 2);
		pr_info("TALIH_PASS2_DIAG: ueventd_main reached\n");
		break;
	case TALIH_UEVENTD_CFG_ITEM:
		if (talih_pass2_ueventd_phase != 2 || regs->regs[30] != probe->pc)
			goto reject;
		talih_pass2_config_ok = (u32)regs->regs[0] != 0;
		talih_pass2_config_path = regs->regs[20];
		work = &talih_pass2_config_work;
		break;
	case TALIH_UEVENTD_CFG_DONE:
		if (talih_pass2_ueventd_phase != 2 || regs->regs[30] != probe->pc)
			goto reject;
		WRITE_ONCE(talih_pass2_ueventd_phase, 3);
		pr_info("TALIH_PASS2_DIAG: ueventd config stage returned\n");
		break;
	case TALIH_UEVENTD_FORK_RET:
		if (talih_pass2_ueventd_phase != 3 || regs->regs[30] != probe->pc)
			goto reject;
		if ((s32)regs->regs[0] > 0)
			WRITE_ONCE(talih_pass2_worker_forks, talih_pass2_worker_forks + 1);
		break;
	case TALIH_UEVENTD_REAP_OK:
		if (talih_pass2_ueventd_phase != 3 ||
		    talih_pass2_worker_reaps >= talih_pass2_worker_forks)
			goto reject;
		WRITE_ONCE(talih_pass2_worker_reaps, talih_pass2_worker_reaps + 1);
		break;
	case TALIH_UEVENTD_PUBLISH:
		if (talih_pass2_ueventd_phase != 3)
			goto reject;
		WRITE_ONCE(talih_pass2_ueventd_phase, 4);
		pr_info("TALIH_PASS2_DIAG: ueventd at coldboot pre-publish; forks=%u reaps=%u\n",
			talih_pass2_worker_forks, talih_pass2_worker_reaps);
		if (!talih_pass2_worker_forks ||
		    talih_pass2_worker_forks != talih_pass2_worker_reaps)
			goto reject;
		break;
	case TALIH_UEVENTD_PUBLISH_RET:
		if (talih_pass2_ueventd_phase != 4 || regs->regs[30] != probe->pc)
			goto reject;
		talih_pass2_publish_result = (u32)regs->regs[0];
		work = &talih_pass2_publish_work;
		break;
	default:
		goto reject;
	}
	if (work && task_work_add(current, work, true))
		goto reject;
	return 0;

reject:
	panic("TALIH_PASS2_DIAG: unexpected ueventd probe sequence");
}

#define TALIH_UEVENTD_PROBE(addr, word) { \
	.offset = (addr), .insn = (word), \
	.consumer = { .handler = talih_pass2_ueventd_hit, \
		      .filter = talih_pass2_ueventd_filter }, \
}

static struct talih_pass2_probe talih_pass2_ueventd_probes[] = {
	TALIH_UEVENTD_PROBE(TALIH_UEVENTD_MAIN, 0xa9ba7bfdU),
	TALIH_UEVENTD_PROBE(TALIH_UEVENTD_CFG_ITEM, 0x91006294U),
	TALIH_UEVENTD_PROBE(TALIH_UEVENTD_CFG_DONE, 0xf94033f7U),
	TALIH_UEVENTD_PROBE(TALIH_UEVENTD_FORK_RET, 0x2a0003f7U),
	TALIH_UEVENTD_PROBE(TALIH_UEVENTD_REAP_OK, 0xf940070aU),
	TALIH_UEVENTD_PROBE(TALIH_UEVENTD_PUBLISH, 0x390497ffU),
	TALIH_UEVENTD_PROBE(TALIH_UEVENTD_PUBLISH_RET, 0x394483e8U),
};

#define TALIH_APEXD_BOOTSTRAP	0x6a9b0UL
#define TALIH_APEXD_SCAN_RET	0x6aa10UL
#define TALIH_APEXD_ALT_BRANCH	0x6aa4cUL
#define TALIH_APEXD_PRE_LOOP	0x6ae68UL
#define TALIH_APEXD_LOOP_RET	0x6ae6cUL
#define TALIH_APEXD_DM_CALL	0x6aee4UL
#define TALIH_APEXD_DM_RET	0x6aee8UL
#define TALIH_APEXD_ACTIVATE	0x6afdcUL
#define TALIH_APEXD_XML_RET	0x6b008UL
#define TALIH_APEXD_ACT_RET	0x6afe0UL
#define TALIH_APEXD_MOUNT_IMPL	0x5b320UL
#define TALIH_APEXD_AVB_RET	0x5c5dcUL
#define TALIH_APEXD_DM_BRANCH	0x5c9e4UL
#define TALIH_APEXD_FLUSH_RET	0x9fbd8UL
#define TALIH_APEXD_BLKSZ_RET	0x9fbf0UL
#define TALIH_APEXD_FSOFFSET	0x5cde4UL
#define TALIH_APEXD_MOUNT_CALL	0x5ce64UL
#define TALIH_APEXD_MOUNT_RET	0x5ce68UL
#define TALIH_APEXD_MANIFEST_RET	0x5cf38UL

static void talih_pass2_finish_apexd(int status)
{
	if (atomic_cmpxchg(&talih_pass2_apexd_reported, 0, 1))
		return;
	talih_pass2_apexd_result = status;
	complete(&talih_pass2_apexd_done);
}

static void __noreturn talih_pass2_park_apexd(int status)
{
	talih_pass2_finish_apexd(status);
	/* 保持子进程存活，不触发服务的 reboot_on_failure。 */
	for (;;)
		wait_for_completion(&talih_pass2_apexd_parked);
}

static bool talih_pass2_report_apex_selection(unsigned long sp)
{
	unsigned long vec[3], pos, end, file;
	char path[128];
	union {
		u64 words[3];
		u8 bytes[24];
	} str;

	if (!talih_pass2_read_user(sp + 0x40, vec, sizeof(vec)))
		return false;
	pos = untagged_addr(vec[0]);
	end = untagged_addr(vec[1]);
	if (end < pos || untagged_addr(vec[2]) < end ||
	    ((pos | end) & 7) || end - pos > 16 * sizeof(file))
		return false;

	pr_info("TALIH_PASS2_DIAG: apexd selected %lu packages; loop request=%lu\n",
		(end - pos) / sizeof(file), talih_pass2_apexd_loops);
	for (; pos < end; pos += sizeof(file)) {
		size_t len;

		if (!talih_pass2_read_user(pos, &file, sizeof(file)) ||
		    !talih_pass2_read_user(file, &str, sizeof(str)))
			return false;
		if (str.bytes[0] & 1) {
			len = str.words[1];
			if (len >= sizeof(path) ||
			    !talih_pass2_read_user(str.words[2], path, len + 1))
				return false;
		} else {
			len = str.bytes[0] >> 1;
			if (len > 22)
				return false;
			memcpy(path, str.bytes + 1, len + 1);
		}
		if (!len || path[0] != '/' || path[len] || strnlen(path, len) != len)
			return false;
		pr_info("TALIH_PASS2_DIAG: apexd factory selection %s\n", path);
	}
	return true;
}

static void talih_pass2_find_control(const char *name, unsigned int minor,
				    struct path *path)
{
	struct inode *inode;
	char *ctx;
	u32 sid, len;
	int ret;

	ret = kern_path(name, LOOKUP_FOLLOW, path);
	if (!ret) {
		inode = d_inode(path->dentry);
		if (!S_ISCHR(inode->i_mode) || inode->i_sb->s_magic != TMPFS_MAGIC ||
		    inode->i_rdev != MKDEV(MISC_MAJOR, minor)) {
			path_put(path);
			path->dentry = NULL;
			ret = -ENODEV;
		} else {
			security_inode_getsecid(inode, &sid);
			if (!security_secid_to_secctx(sid, &ctx, &len)) {
				pr_info("TALIH_PASS2_DIAG: apexd control %s dev=%u:%u label=%.*s\n",
					name, MISC_MAJOR, minor, (int)len, ctx);
				security_release_secctx(ctx, len);
				return;
			}
		}
	}
	pr_info("TALIH_PASS2_DIAG: apexd control %s lookup=%d\n", name, ret);
}

static bool talih_pass2_dm_names(unsigned long sp)
{
	unsigned long vec[3], pos, end;

	if (!talih_pass2_read_user(sp + 0x10, vec, sizeof(vec)))
		return false;
	pos = untagged_addr(vec[0]);
	end = untagged_addr(vec[1]);
	if (!pos || end <= pos || untagged_addr(vec[2]) < end ||
	    ((pos | end) & 7) || (end - pos) % 24 || end - pos > 64 * 24)
		return false;
	talih_pass2_dm_pos = pos;
	talih_pass2_dm_end = end;
	pr_info("TALIH_PASS2_DIAG: apexd DM placeholder requests=%lu\n", (end - pos) / 24);
	return true;
}

static bool talih_pass2_read_dm_name(unsigned long addr)
{
	union {
		u64 words[3];
		u8 bytes[24];
	} str;
	size_t len;
	const char *chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-";

	if (untagged_addr(addr) != talih_pass2_dm_pos ||
	    talih_pass2_dm_pos >= talih_pass2_dm_end ||
	    !talih_pass2_read_user(addr, &str, sizeof(str)))
		return false;
	if (str.bytes[0] & 1) {
		len = str.words[1];
		if (len >= sizeof(talih_pass2_dm_name) ||
		    !talih_pass2_read_user(str.words[2], talih_pass2_dm_name, len + 1))
			return false;
	} else {
		len = str.bytes[0] >> 1;
		if (len > 22)
			return false;
		memcpy(talih_pass2_dm_name, str.bytes + 1, len + 1);
	}
	return len && !talih_pass2_dm_name[len] &&
	       strspn(talih_pass2_dm_name, chars) == len;
}

static int talih_pass2_prepare_apex_worker(void)
{
	char name[96];
	struct path path;
	unsigned int i, nodes = 0;
	int ret;

	ret = kern_path("/apex", LOOKUP_DIRECTORY, &path);
	if (ret)
		return ret;
	ret = path_equal(&path, &talih_pass2_apex_root) ? 0 : -EXDEV;
	path_put(&path);
	if (ret)
		return ret;
	for (i = 0; i < ARRAY_SIZE(talih_pass2_apex_files); i++) {
		struct inode *inode;

		snprintf(name, sizeof(name), "/system/apex/%s", talih_pass2_apex_files[i].file);
		ret = kern_path(name, LOOKUP_FOLLOW, &talih_pass2_apex_paths[i]);
		if (ret)
			return ret;
		inode = d_inode(talih_pass2_apex_paths[i].dentry);
		if (!S_ISREG(inode->i_mode) || inode->i_sb->s_magic != 0xe0f5e1e2 ||
		    !__mnt_is_readonly(talih_pass2_apex_paths[i].mnt) ||
		    i_size_read(inode) != talih_pass2_apex_files[i].size)
			return -EXDEV;
	}
	for (i = 0; i < ARRAY_SIZE(talih_pass2_cold_loops); i++) {
		struct inode *inode;

		if (!talih_pass2_cold_loops[i])
			continue;
		snprintf(name, sizeof(name), "/dev/block/loop%u", i);
		ret = kern_path(name, LOOKUP_FOLLOW, &path);
		if (ret == -ENOENT) {
			snprintf(name, sizeof(name), "/dev/loop%u", i);
			ret = kern_path(name, LOOKUP_FOLLOW, &path);
		}
		if (ret)
			continue;
		inode = d_inode(path.dentry);
		if (S_ISBLK(inode->i_mode) && inode->i_sb->s_magic == TMPFS_MAGIC &&
		    inode->i_rdev == talih_pass2_cold_loops[i]) {
			talih_pass2_loop_nodes[i] = inode->i_rdev;
			nodes++;
		}
		path_put(&path);
	}
	pr_info("TALIH_PASS2_DIAG: apexd coldboot loop nodes=%u\n", nodes);
	return nodes ? 0 : -ENODEV;
}

static void talih_pass2_pin_apex_ra(struct talih_pass2_apex_worker *worker)
{
	struct path actual, by_dev;
	char name[64];
	int ret;

	snprintf(name, sizeof(name), "/sys/block/loop%d/queue/read_ahead_kb", worker->index);
	ret = kern_path(name, LOOKUP_FOLLOW, &actual);
	if (ret)
		goto report;
	snprintf(name, sizeof(name), "/sys/dev/block/%u:%u/queue/read_ahead_kb",
		 MAJOR(worker->dev), MINOR(worker->dev));
	ret = kern_path(name, LOOKUP_FOLLOW, &by_dev);
	if (!ret) {
		if (!path_equal(&actual, &by_dev) ||
		    actual.dentry->d_sb->s_magic != SYSFS_MAGIC ||
		    !S_ISREG(d_inode(actual.dentry)->i_mode))
			ret = -EXDEV;
		path_put(&by_dev);
	}
	if (!ret)
		worker->ra_path = actual;
	else
		path_put(&actual);
report:
	pr_info("TALIH_PASS2_DIAG: apexd loop%d read_ahead_kb lookup=%d\n", worker->index, ret);
}

static bool talih_pass2_read_apex_mount(struct talih_pass2_apex_worker *worker)
{
	struct super_block *sb;
	struct path path;
	char name[80];
	bool match;

	snprintf(name, sizeof(name), "/apex/%s", talih_pass2_apex_files[worker->package].target);
	if (kern_path(name, LOOKUP_DIRECTORY, &path))
		return false;
	sb = path.dentry->d_sb;
	match = path.mnt != talih_pass2_apex_root.mnt && path.dentry == path.mnt->mnt_root &&
		sb->s_magic == EXT4_SUPER_MAGIC && sb->s_dev == worker->dev &&
		(sb->s_flags & SB_RDONLY) && __mnt_is_readonly(path.mnt);
	if (match)
		worker->version_mount = path;
	else
		path_put(&path);
	return match;
}

static int talih_pass2_verify_apex_xml(void)
{
	const size_t limit = 16 * 1024;
	struct file *file;
	unsigned int i;
	loff_t pos = 0;
	ssize_t len;
	char *xml;
	int ret = -EBADMSG;

	if (!talih_pass2_apex_xml_output.dentry)
		return -ENOENT;
	file = filp_open(talih_pass2_apex_xml_path, O_RDONLY | O_NOFOLLOW, 0);
	if (IS_ERR(file))
		return PTR_ERR(file);
	if (!path_equal(&file->f_path, &talih_pass2_apex_xml_output))
		goto out;
	xml = kvmalloc(limit + 1, GFP_KERNEL);
	if (!xml) {
		ret = -ENOMEM;
		goto out;
	}
	len = kernel_read(file, xml, limit, &pos);
	if (len <= 0 || len >= limit || len != i_size_read(file_inode(file)))
		goto free;
	xml[len] = '\0';
	if (!strstr(xml, "<apex-info-list") || !strstr(xml, "</apex-info-list>"))
		goto free;
	for (i = 0; i < ARRAY_SIZE(talih_pass2_apex_files); i++) {
		char attr[104], *entry, *start, *end, *active;

		snprintf(attr, sizeof(attr), "modulePath=\"/system/apex/%s\"",
			 talih_pass2_apex_files[i].file);
		entry = strstr(xml, attr);
		end = entry ? strchr(entry, '>') : NULL;
		if (!end)
			goto free;
		for (start = entry; start > xml && *start != '<'; start--)
			;
		active = strstr(start, "isActive=\"true\"");
		if (strncmp(start, "<apex-info ", 11) || !active || active >= end)
			goto free;
	}
	pr_info("TALIH_PASS2_DIAG: bootstrap apex-info-list.xml verified bytes=%zd packages=%u\n",
		len, i);
	ret = 0;
free:
	kvfree(xml);
out:
	fput(file);
	return ret;
}

static void talih_pass2_apexd_boundary(struct callback_head *work)
{
	unsigned long sp = talih_pass2_apexd_sp;
	u32 tag;

	if ((current->flags & PF_EXITING) || !current->mm) {
		pr_emerg("TALIH_PASS2_DIAG: apexd task exited before boundary work\n");
		talih_pass2_finish_apexd(-ECANCELED);
		return;
	}

	switch (talih_pass2_apexd_probe) {
	case TALIH_APEXD_SCAN_RET:
		if (!talih_pass2_read_user(sp + 0x80, &tag, sizeof(tag)))
			talih_pass2_park_apexd(-EFAULT);
		pr_info("TALIH_PASS2_DIAG: apexd factory scan returned, result=%u\n", tag);
		if (tag)
			talih_pass2_park_apexd(-EIO);
		WRITE_ONCE(talih_pass2_apexd_phase, 3);
		return;
	case TALIH_APEXD_ALT_BRANCH:
		pr_info("TALIH_PASS2_DIAG: apexd alternate bootstrap branch blocked\n");
		talih_pass2_park_apexd(-EOPNOTSUPP);
		return;
	case TALIH_APEXD_PRE_LOOP:
		if (!talih_pass2_report_apex_selection(sp) ||
		    !talih_pass2_dm_names(sp))
			talih_pass2_park_apexd(-EFAULT);
		if (!talih_pass2_apexd_loops || talih_pass2_apexd_loops > 64)
			talih_pass2_park_apexd(-ERANGE);
		talih_pass2_find_control("/dev/loop-control", LOOP_CTRL_MINOR,
					&talih_pass2_loop_control);
		talih_pass2_find_control("/dev/device-mapper", MAPPER_CTRL_MINOR,
					&talih_pass2_dm_control);
		if (!talih_pass2_loop_control.dentry)
			talih_pass2_park_apexd(-ENODEV);
		WRITE_ONCE(talih_pass2_apexd_phase, 4);
		return;
	case TALIH_APEXD_LOOP_RET:
		if (!talih_pass2_read_user(sp + 0xb0, &tag, sizeof(tag)))
			talih_pass2_park_apexd(-EFAULT);
		pr_info("TALIH_PASS2_DIAG: apexd loop preallocation result=%u new=%u unbound=%u requested=%lu\n",
			tag, talih_pass2_loop_new, talih_pass2_loop_old, talih_pass2_apexd_loops);
		if (tag || talih_pass2_loop_new + talih_pass2_loop_old != talih_pass2_apexd_loops)
			talih_pass2_park_apexd(-EIO);
		if (!talih_pass2_dm_control.dentry)
			talih_pass2_park_apexd(-ENODEV);
		WRITE_ONCE(talih_pass2_apexd_phase, 5);
		return;
	case TALIH_APEXD_DM_CALL:
		if (!talih_pass2_read_dm_name(talih_pass2_apexd_arg))
			talih_pass2_park_apexd(-EBADMSG);
		talih_pass2_dm_created = false;
		WRITE_ONCE(talih_pass2_apexd_phase, 6);
		return;
	case TALIH_APEXD_DM_RET:
		if (talih_pass2_apexd_arg != 1 || !talih_pass2_dm_created) {
			pr_info("TALIH_PASS2_DIAG: apexd DM placeholder failed name=%s bool=%lu created=%d\n",
				talih_pass2_dm_name, talih_pass2_apexd_arg, talih_pass2_dm_created);
			talih_pass2_park_apexd(-EIO);
		}
		talih_pass2_dm_pos += 24;
		WRITE_ONCE(talih_pass2_apexd_phase, 5);
		return;
	case TALIH_APEXD_ACTIVATE: {
		int ret;

		if (talih_pass2_dm_pos != talih_pass2_dm_end || !talih_pass2_dm_count)
			talih_pass2_park_apexd(-ENODATA);
		ret = talih_pass2_prepare_apex_worker();
		if (ret) {
			pr_info("TALIH_PASS2_DIAG: apexd activation prerequisites failed: %d\n",
				ret);
			talih_pass2_park_apexd(ret);
		}
		WRITE_ONCE(talih_pass2_apexd_phase, 8);
		pr_info("TALIH_PASS2_DIAG: apexd entering bootstrap package activation; empty DM devices=%u\n",
			talih_pass2_dm_count);
		return;
	}
	case TALIH_APEXD_ACT_RET:
		if (!talih_pass2_read_user(sp + 0xb0, &tag, sizeof(tag)))
			talih_pass2_park_apexd(-EFAULT);
		pr_info("TALIH_PASS2_DIAG: apexd activation result=%u verified=%lx aliased=%lx\n",
			tag, READ_ONCE(talih_pass2_apex_verified),
			READ_ONCE(talih_pass2_apex_aliased));
		if (tag || READ_ONCE(talih_pass2_apex_aliased) !=
		    GENMASK(ARRAY_SIZE(talih_pass2_apex_files) - 1, 0))
			talih_pass2_park_apexd(-EIO);
		WRITE_ONCE(talih_pass2_apex_xml_window, true);
		return;
	case TALIH_APEXD_XML_RET: {
		int ret;

		if (!READ_ONCE(talih_pass2_apex_xml_window))
			talih_pass2_park_apexd(-EPERM);
		WRITE_ONCE(talih_pass2_apex_xml_window, false);
		ret = talih_pass2_verify_apex_xml();
		if (ret) {
			pr_info("TALIH_PASS2_DIAG: bootstrap apex-info-list.xml invalid: %d\n",
				ret);
			talih_pass2_park_apexd(ret);
		}
		/* 与 PID 1 的回收观察配对，先公布已核验的 XML。 */
		smp_store_release(&talih_pass2_apex_xml_ok, true);
		talih_pass2_finish_apexd(0);
		return;
	}
	}
	panic("TALIH_PASS2_DIAG: unexpected apexd boundary");
}

static void talih_pass2_apex_worker_boundary(struct callback_head *work)
{
	struct talih_pass2_apex_worker *worker;
	unsigned long sp;
	u32 tag;

	if ((current->flags & PF_EXITING) || !current->mm) {
		talih_pass2_finish_apexd(-ECANCELED);
		return;
	}
	worker = container_of(work, struct talih_pass2_apex_worker, work);
	if (worker != talih_pass2_current_apex_worker())
		talih_pass2_park_apexd(-ECANCELED);
	sp = worker->sp;
	switch (worker->probe) {
	case TALIH_APEXD_FLUSH_RET:
		pr_info("TALIH_PASS2_DIAG: apexd BLKFLSBUF returned %d\n",
			(s32)worker->arg);
		if (worker->arg || !worker->geometry)
			talih_pass2_park_apexd(-EIO);
		worker->flushed = true;
		return;
	case TALIH_APEXD_BLKSZ_RET:
		pr_info("TALIH_PASS2_DIAG: apexd LOOP_SET_BLOCK_SIZE returned %d\n",
			(s32)worker->arg);
		if (worker->arg || !worker->block_size)
			talih_pass2_park_apexd(-EIO);
		talih_pass2_pin_apex_ra(worker);
		return;
	case TALIH_APEXD_AVB_RET:
		if (!talih_pass2_read_user(sp + 0x250, &tag, sizeof(tag)))
			talih_pass2_park_apexd(-EFAULT);
		pr_info("TALIH_PASS2_DIAG: apexd %s AVB returned result=%u bound=%d geometry=%d blocksize=%d\n",
			talih_pass2_apex_files[worker->package].file, tag, worker->bound,
			worker->geometry, worker->block_size);
		if (tag || !worker->bound || !worker->geometry ||
		    !worker->block_size)
			talih_pass2_park_apexd(-EIO);
		worker->avb = true;
		return;
	case TALIH_APEXD_DM_BRANCH:
		if (!worker->avb)
			talih_pass2_park_apexd(-ENODATA);
		if (worker->arg & 1) {
			pr_info("TALIH_PASS2_DIAG: apexd mount not armed; branch=verity-dm package=%s\n",
				talih_pass2_apex_files[worker->package].file);
			talih_pass2_park_apexd(-EOPNOTSUPP);
		}
		worker->direct = true;
		return;
	case TALIH_APEXD_FSOFFSET:
		pr_info("TALIH_PASS2_DIAG: apexd alternate fsoffset mount blocked\n");
		talih_pass2_park_apexd(-EOPNOTSUPP);
		return;
	case TALIH_APEXD_MOUNT_CALL:
		if (!worker->direct || worker->arg ||
		    worker->mount_armed || worker->mount_checked)
			talih_pass2_park_apexd(-EPERM);
		worker->mount_armed = true;
		return;
	case TALIH_APEXD_MOUNT_RET:
		if (!worker->arg && worker->mount_checked &&
		    !worker->mount_open)
			worker->mounted = talih_pass2_read_apex_mount(worker);
		pr_info("TALIH_PASS2_DIAG: apexd %s mount returned %d; ro-ext4=%d\n",
			talih_pass2_apex_files[worker->package].file,
			(s32)worker->arg, worker->mounted);
		if (!worker->mounted)
			talih_pass2_park_apexd(-EIO);
		return;
	case TALIH_APEXD_MANIFEST_RET:
		if (!worker->mounted ||
		    !talih_pass2_read_user(sp + 0x100, &tag, sizeof(tag)))
			talih_pass2_park_apexd(-EFAULT);
		pr_info("TALIH_PASS2_DIAG: apexd %s inner manifest result=%u\n",
			talih_pass2_apex_files[worker->package].file, tag);
		if (tag)
			talih_pass2_park_apexd(-EIO);
		set_bit(worker->package, &talih_pass2_apex_verified);
		return;
	}
	panic("TALIH_PASS2_DIAG: unexpected apexd worker boundary");
}

static bool talih_pass2_apexd_filter(struct uprobe_consumer *self,
				    enum uprobe_filter_ctx ctx,
				    struct mm_struct *mm)
{
	return mm == READ_ONCE(talih_pass2_apexd_mm);
}

static void talih_pass2_park_extra_worker(struct callback_head *work)
{
	kfree(work);
	if (current->flags & PF_EXITING)
		return;
	for (;;)
		wait_for_completion(&talih_pass2_apexd_parked);
}

static int talih_pass2_apex_worker_hit(struct talih_pass2_probe *probe,
				       struct pt_regs *regs)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();
	struct callback_head *work;
	unsigned int i;

	if (!talih_pass2_apexd_scope())
		return -EPERM;
	if (probe->offset == TALIH_APEXD_MOUNT_IMPL) {
		if (worker && worker->alias_done) {
			worker->stopping = true;
			worker = NULL;
		}
		if (!worker && READ_ONCE(talih_pass2_apexd_phase) == 8) {
			for (i = 0; i < ARRAY_SIZE(talih_pass2_apex_workers); i++) {
				worker = &talih_pass2_apex_workers[i];
				if (cmpxchg(&worker->task, NULL, current))
					continue;
				get_task_struct(current);
				init_task_work(&worker->work, talih_pass2_apex_worker_boundary);
				return 0;
			}
		}
		work = kmalloc(sizeof(*work), GFP_ATOMIC);
		if (!work)
			return -ENOMEM;
		init_task_work(work, talih_pass2_park_extra_worker);
		if (task_work_add(current, work, true)) {
			kfree(work);
			return -ECANCELED;
		}
		return 0;
	}
	if (probe->offset == TALIH_APEXD_ACT_RET || probe->offset == TALIH_APEXD_XML_RET) {
		if (!talih_pass2_apexd_leader() || regs->regs[30] != probe->pc)
			return -EPERM;
		talih_pass2_apexd_probe = probe->offset;
		talih_pass2_apexd_sp = user_stack_pointer(regs);
		return task_work_add(current, &talih_pass2_apexd_work, true);
	}
	if (!worker)
		return -EPERM;
	switch (probe->offset) {
	case TALIH_APEXD_FLUSH_RET:
	case TALIH_APEXD_BLKSZ_RET:
	case TALIH_APEXD_AVB_RET:
	case TALIH_APEXD_MOUNT_RET:
	case TALIH_APEXD_MANIFEST_RET:
		if (regs->regs[30] != probe->pc)
			return -EPERM;
		break;
	case TALIH_APEXD_DM_BRANCH:
	case TALIH_APEXD_FSOFFSET:
	case TALIH_APEXD_MOUNT_CALL:
		break;
	default:
		return -EPERM;
	}
	worker->probe = probe->offset;
	worker->sp = user_stack_pointer(regs);
	if (probe->offset == TALIH_APEXD_DM_BRANCH)
		worker->arg = (u32)regs->regs[26];
	else if (probe->offset == TALIH_APEXD_MOUNT_CALL)
		worker->arg = regs->regs[4];
	else
		worker->arg = (u32)regs->regs[0];
	return task_work_add(current, &worker->work, true);
}

static int talih_pass2_apexd_hit(struct uprobe_consumer *self,
				struct pt_regs *regs)
{
	struct talih_pass2_probe *probe;

	if (current->mm != READ_ONCE(talih_pass2_apexd_mm))
		return 0;
	probe = container_of(self, struct talih_pass2_probe, consumer);
	if (instruction_pointer(regs) != probe->pc)
		goto reject;
	if (READ_ONCE(talih_pass2_apexd_phase) == 8 ||
	    (READ_ONCE(talih_pass2_apexd_phase) == 9 &&
	     probe->offset == TALIH_APEXD_MOUNT_IMPL)) {
		if (!talih_pass2_apex_worker_hit(probe, regs))
			return 0;
		goto reject;
	}
	if (!talih_pass2_apexd_leader())
		goto reject;
	if (probe->offset == TALIH_APEXD_BOOTSTRAP) {
		if (talih_pass2_apexd_phase != 1 ||
		    regs->regs[30] != probe->pc - probe->offset + 0x35250)
			goto reject;
		WRITE_ONCE(talih_pass2_apexd_phase, 2);
		pr_info("TALIH_PASS2_DIAG: apexd --bootstrap dispatch reached\n");
		return 0;
	}
	if (probe->offset == TALIH_APEXD_SCAN_RET) {
		if (talih_pass2_apexd_phase != 2 || regs->regs[30] != probe->pc)
			goto reject;
	} else if (probe->offset == TALIH_APEXD_LOOP_RET) {
		if (talih_pass2_apexd_phase != 4 || regs->regs[30] != probe->pc)
			goto reject;
	} else if (probe->offset == TALIH_APEXD_DM_CALL ||
		   probe->offset == TALIH_APEXD_ACTIVATE) {
		if (talih_pass2_apexd_phase != 5)
			goto reject;
	} else if (probe->offset == TALIH_APEXD_DM_RET) {
		if (talih_pass2_apexd_phase != 6 || regs->regs[30] != probe->pc)
			goto reject;
	} else if (talih_pass2_apexd_phase != 3) {
		goto reject;
	}
	talih_pass2_apexd_probe = probe->offset;
	talih_pass2_apexd_sp = user_stack_pointer(regs);
	if (probe->offset == TALIH_APEXD_PRE_LOOP)
		talih_pass2_apexd_loops = regs->regs[0];
	talih_pass2_apexd_arg = probe->offset == TALIH_APEXD_DM_CALL ?
				regs->regs[1] : (u32)regs->regs[0];
	if (!task_work_add(current, &talih_pass2_apexd_work, true))
		return 0;
reject:
	panic("TALIH_PASS2_DIAG: unexpected apexd probe sequence");
}

#define TALIH_APEXD_PROBE(addr, word) { \
	.offset = (addr), .insn = (word), \
	.consumer = { .handler = talih_pass2_apexd_hit, \
		      .filter = talih_pass2_apexd_filter }, \
}

static struct talih_pass2_probe talih_pass2_apexd_probes[] = {
	TALIH_APEXD_PROBE(TALIH_APEXD_BOOTSTRAP, 0xd104c3ffU),
	TALIH_APEXD_PROBE(TALIH_APEXD_SCAN_RET, 0xb94083e8U),
	TALIH_APEXD_PROBE(TALIH_APEXD_ALT_BRANCH, 0x94000235U),
	TALIH_APEXD_PROBE(TALIH_APEXD_PRE_LOOP, 0x9400ccdaU),
	TALIH_APEXD_PROBE(TALIH_APEXD_LOOP_RET, 0xb85e03a8U),
	TALIH_APEXD_PROBE(TALIH_APEXD_DM_CALL, 0x9401e3afU),
	TALIH_APEXD_PROBE(TALIH_APEXD_DM_RET, 0x3707ff40U),
	TALIH_APEXD_PROBE(TALIH_APEXD_ACTIVATE, 0x94000201U),
	TALIH_APEXD_PROBE(TALIH_APEXD_XML_RET, 0x94020d92U),
	TALIH_APEXD_PROBE(TALIH_APEXD_ACT_RET, 0xb85e03a8U),
	TALIH_APEXD_PROBE(TALIH_APEXD_MOUNT_IMPL, 0xa9ba7bfdU),
	TALIH_APEXD_PROBE(TALIH_APEXD_AVB_RET, 0xb94253e8U),
	TALIH_APEXD_PROBE(TALIH_APEXD_DM_BRANCH, 0x360015daU),
	TALIH_APEXD_PROBE(TALIH_APEXD_FLUSH_RET, 0x3100041fU),
	TALIH_APEXD_PROBE(TALIH_APEXD_BLKSZ_RET, 0x3100041fU),
	TALIH_APEXD_PROBE(TALIH_APEXD_FSOFFSET, 0x940248cfU),
	TALIH_APEXD_PROBE(TALIH_APEXD_MOUNT_CALL, 0x940248afU),
	TALIH_APEXD_PROBE(TALIH_APEXD_MOUNT_RET, 0x34000480U),
	TALIH_APEXD_PROBE(TALIH_APEXD_MANIFEST_RET, 0xb94103e8U),
};

static int talih_pass2_arm_action_probe(struct mm_struct *mm, struct inode *inode,
					struct talih_pass2_probe *probe)
{
	struct vm_area_struct *vma;
	unsigned long addr = 0;
	__le32 insn;
	int ret;

	down_read(&mm->mmap_sem);
	for (vma = mm->mmap; vma; vma = vma->vm_next) {
		unsigned long delta;

		if (!vma->vm_file || file_inode(vma->vm_file) != inode ||
		    (vma->vm_flags & (VM_EXEC | VM_WRITE)) != VM_EXEC ||
		    vma->vm_pgoff > (probe->offset >> PAGE_SHIFT))
			continue;
		delta = probe->offset - (vma->vm_pgoff << PAGE_SHIFT);
		if (delta + sizeof(insn) <= vma->vm_end - vma->vm_start) {
			addr = vma->vm_start + delta;
			break;
		}
	}
	up_read(&mm->mmap_sem);
	if (addr < probe->offset ||
	    !talih_pass2_read_user(addr, &insn, sizeof(insn)) ||
	    le32_to_cpu(insn) != probe->insn)
		return -ENOEXEC;

	probe->pc = addr;
	ret = uprobe_register(inode, probe->offset, &probe->consumer);
	if (ret)
		return ret;
	if (!talih_pass2_read_user(addr, &insn, sizeof(insn)) ||
	    le32_to_cpu(insn) != UPROBE_SWBP_INSN)
		return -EIO;
	return 0;
}

#define TALIH_PASS2_GETCON_RETURN	0x116fdcUL
#define TALIH_PASS2_GETCON_GOT		0x35e210UL
#define TALIH_PASS2_GETCON_ENTRY	0x147a0UL
#define TALIH_PASS2_GETCON_FREE_RET	0x14834UL
#define TALIH_PASS2_GETCON_LIB_EXIT	0x14840UL
#define TALIH_PASS2_GETCON_OK		0x116fe4UL
#define TALIH_PASS2_GETCON_ERROR	0x117170UL

static unsigned int talih_pass2_getcon_line(void);
static struct callback_head talih_pass2_getcon_work;
static unsigned long talih_pass2_getcon_lib_bias;
static struct {
	unsigned long site, sp, lr;
	int value;
	bool z;
} talih_pass2_getcon_trace;

static void talih_pass2_report_getcon(struct callback_head *work)
{
	unsigned long site = talih_pass2_getcon_trace.site;
	unsigned long ptr;
	int direct = -1, bound = -1, output = -1;

	if (site == TALIH_PASS2_GETCON_LIB_EXIT)
		direct = talih_pass2_getcon_trace.lr ==
			talih_pass2_init_bias + TALIH_PASS2_GETCON_RETURN;
	if (site == TALIH_PASS2_GETCON_OK || site == TALIH_PASS2_GETCON_ERROR) {
		if (talih_pass2_read_user(talih_pass2_init_bias + TALIH_PASS2_GETCON_GOT,
					 &ptr, sizeof(ptr)))
			bound = ptr == talih_pass2_getcon_lib_bias + TALIH_PASS2_GETCON_ENTRY;
		if (talih_pass2_read_user(talih_pass2_getcon_trace.sp + 0x18,
					 &ptr, sizeof(ptr)))
			output = !!ptr;
	}
	pr_info("TALIH_PASS2_DIAG: getcon return line=%u site=%lx result=%d z=%d direct=%d bound=%d output=%d\n",
		talih_pass2_getcon_line(), site, talih_pass2_getcon_trace.value,
		talih_pass2_getcon_trace.z, direct, bound, output);
}

static int talih_pass2_getcon_hit(struct uprobe_consumer *self, struct pt_regs *regs)
{
	struct talih_pass2_probe *probe;

	if (!talih_pass2_getcon_line())
		return 0;
	probe = container_of(self, struct talih_pass2_probe, consumer);
	if (instruction_pointer(regs) != probe->pc)
		return 0;
	talih_pass2_getcon_trace.site = probe->offset;
	talih_pass2_getcon_trace.sp = regs->sp;
	talih_pass2_getcon_trace.lr = regs->regs[30];
	talih_pass2_getcon_trace.z = !!(regs->pstate & PSR_Z_BIT);
	talih_pass2_getcon_trace.value = (s32)regs->regs[
		probe->offset == TALIH_PASS2_GETCON_FREE_RET ? 19 : 0];
	if (task_work_add(current, &talih_pass2_getcon_work, true))
		pr_warn_once("TALIH_PASS2_DIAG: getcon trace work unavailable\n");
	return 0;
}

#define TALIH_GETCON_PROBE(off, word) { .offset = off, .insn = word, .consumer = { \
	.handler = talih_pass2_getcon_hit, .filter = talih_pass2_second_filter } }
static struct talih_pass2_probe talih_pass2_getcon_probes[] = {
	TALIH_GETCON_PROBE(0x14818, 0xf94016a8U),
	TALIH_GETCON_PROBE(TALIH_PASS2_GETCON_FREE_RET, 0x2a1303e0U),
	TALIH_GETCON_PROBE(TALIH_PASS2_GETCON_LIB_EXIT, 0xf94013f5U),
};

/* 在原生分支落点采样，不探测 CMP/条件跳转指令本身。 */
static struct talih_pass2_probe talih_pass2_context_probes[] = {
	TALIH_GETCON_PROBE(TALIH_PASS2_GETCON_OK, 0x394002c8U),
	TALIH_GETCON_PROBE(TALIH_PASS2_GETCON_ERROR, 0xd0001237U),
	TALIH_GETCON_PROBE(0x117008, 0xd0fff7e0U),
	TALIH_GETCON_PROBE(0x117294, 0xd0001228U),
	TALIH_GETCON_PROBE(0x117470, 0xf94007e1U),
	TALIH_GETCON_PROBE(0x117038, 0xd0001228U),
	TALIH_GETCON_PROBE(0x1174d0, 0x3dc00be0U),
};
#undef TALIH_GETCON_PROBE

static struct file *talih_pass2_getcon_image(const char *path, size_t bytes, u32 crc)
{
	struct file *file = filp_open(path, O_RDONLY | O_NOFOLLOW, 0);
	void *image = NULL;
	loff_t size;
	int ret;

	if (IS_ERR(file))
		return file;
	if (!__mnt_is_readonly(file->f_path.mnt)) {
		ret = -EXDEV;
		goto out;
	}
	ret = kernel_read_file(file, &image, &size, SZ_2M, READING_UNKNOWN);
	if (ret)
		goto out;
	ret = size == bytes && (crc32_le(~0U, image, size) ^ ~0U) == crc ? 0 : -EBADMSG;
	vfree(image);
	if (!ret)
		return file;
 out:
	fput(file);
	return ERR_PTR(ret);
}

#define TALIH_PASS2_INIT_SETPROP_GOT 0x35e038UL
#define TALIH_PASS2_LIBBASE_SETPROP 0x18bc0UL
#define TALIH_PASS2_LIBBASE_SYSPROP_GOT 0x307f0UL
#define TALIH_PASS2_LIBC_SYSPROP 0x8f190UL
#define TALIH_PASS2_LIBC_RECV_RET 0x8f52cUL
#define TALIH_PASS2_LIBC_PROP_REPLY 0x8f610UL

static void talih_pass2_capture_lockstate(struct callback_head *work)
{
	unsigned int i = talih_pass2_lockstate_wire.index;
	const char *expected = talih_pass2_init_end_commands[i].args[2];
	char name[sizeof(TALIH_PASS2_LOCKSTATE)], value[sizeof("unlocked")];
	size_t len = strlen(expected) + 1;
	u32 status;
	int ret = -EPROTO;

	if (READ_ONCE(talih_pass2_lockstate_reply) != -ENOMSG)
		return;
	if (len <= sizeof(value) && talih_pass2_followup_line == TALIH_PASS2_INIT_END_START + i &&
	    talih_pass2_read_user(talih_pass2_lockstate_wire.name, name, sizeof(name)) &&
	    !memcmp(name, TALIH_PASS2_LOCKSTATE, sizeof(name)) &&
	    talih_pass2_read_user(talih_pass2_lockstate_wire.value, value, len) &&
	    !memcmp(value, expected, len) &&
	    talih_pass2_read_user(talih_pass2_lockstate_wire.status, &status, sizeof(status)))
		ret = (s32)status;
	WRITE_ONCE(talih_pass2_lockstate_reply, ret);
}

static int talih_pass2_lockstate_hit(struct uprobe_consumer *self, struct pt_regs *regs)
{
	struct talih_pass2_probe *probe = container_of(self, struct talih_pass2_probe, consumer);
	unsigned int line = READ_ONCE(talih_pass2_followup_line);
	unsigned long sp = user_stack_pointer(regs);

	if (line < TALIH_PASS2_INIT_END_START + TALIH_PASS2_INIT_END_LOCK ||
	    line >= TALIH_PASS2_INIT_END_START + ARRAY_SIZE(talih_pass2_init_end_commands) ||
	    task_pid_nr(current) != 1 || current->mm != READ_ONCE(talih_pass2_second_mm) ||
	    instruction_pointer(regs) != probe->pc || regs->regs[0] != 4 ||
	    regs->regs[30] != probe->pc - probe->offset + TALIH_PASS2_LIBC_RECV_RET ||
	    regs->regs[29] != sp + 0xe0)
		return 0;
	if (READ_ONCE(talih_pass2_lockstate_reply) != -EINPROGRESS) {
		WRITE_ONCE(talih_pass2_lockstate_reply, -EALREADY);
		return 0;
	}
	/* 已从原连接收到四字节；离开探针锁再读取栈和请求字符串。 */
	talih_pass2_lockstate_wire.index = line - TALIH_PASS2_INIT_END_START;
	talih_pass2_lockstate_wire.name = regs->regs[20];
	talih_pass2_lockstate_wire.value = regs->regs[19];
	talih_pass2_lockstate_wire.status = sp + 0xd0;
	WRITE_ONCE(talih_pass2_lockstate_reply, -ENOMSG);
	if (task_work_add(current, &talih_pass2_lockstate_work, true))
		WRITE_ONCE(talih_pass2_lockstate_reply, -EIO);
	return 0;
}

static struct talih_pass2_probe talih_pass2_lockstate_probe = {
	.offset = TALIH_PASS2_LIBC_PROP_REPLY,
	.insn = 0xb85f03b5U,
	.consumer = {
		.handler = talih_pass2_lockstate_hit,
		.filter = talih_pass2_second_filter,
	},
};

static struct file *talih_pass2_prop_rx_file(unsigned long addr, unsigned long offset,
					    size_t bytes, u32 crc)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	struct file *file = NULL;
	void *code;
	int ret = -ENOEXEC;

	down_read(&mm->mmap_sem);
	vma = find_vma(mm, addr);
	if (vma && addr >= vma->vm_start && bytes <= vma->vm_end - addr && vma->vm_file &&
	    (vma->vm_flags & (VM_EXEC | VM_WRITE)) == VM_EXEC &&
	    __mnt_is_readonly(vma->vm_file->f_path.mnt) &&
	    (vma->vm_pgoff << PAGE_SHIFT) + addr - vma->vm_start == offset) {
		file = vma->vm_file;
		get_file(file);
	}
	up_read(&mm->mmap_sem);
	if (!file)
		return ERR_PTR(ret);
	code = kmalloc(bytes, GFP_KERNEL);
	if (code) {
		if (talih_pass2_read_user(addr, code, bytes) &&
		    (crc32_le(~0U, code, bytes) ^ ~0U) == crc)
			ret = 0;
		kfree(code);
	} else {
		ret = -ENOMEM;
	}
	if (ret) {
		fput(file);
		return ERR_PTR(ret);
	}
	return file;
}

static int talih_pass2_arm_lockstate(void)
{
	unsigned long base, entry;
	struct file *file;
	int ret;

	/* 从 PID 1 实际解析的 GOT 校验 RX 落点，不猜装载路径。 */
	if (!talih_pass2_read_user(talih_pass2_init_bias + TALIH_PASS2_INIT_SETPROP_GOT,
				   &base, sizeof(base)))
		return -EFAULT;
	base = untagged_addr(base);
	file = talih_pass2_prop_rx_file(base, TALIH_PASS2_LIBBASE_SETPROP, 60, 0x2cd77b5c);
	if (IS_ERR(file))
		return PTR_ERR(file);
	fput(file);
	if (!talih_pass2_read_user(base - TALIH_PASS2_LIBBASE_SETPROP +
				   TALIH_PASS2_LIBBASE_SYSPROP_GOT, &entry, sizeof(entry)))
		return -EFAULT;
	entry = untagged_addr(entry);
	file = talih_pass2_prop_rx_file(entry, TALIH_PASS2_LIBC_SYSPROP, 1372, 0x09c0ba33);
	if (IS_ERR(file))
		return PTR_ERR(file);
	init_task_work(&talih_pass2_lockstate_work, talih_pass2_capture_lockstate);
	ret = talih_pass2_arm_action_probe(current->mm, file_inode(file),
					  &talih_pass2_lockstate_probe);
	if (!ret && talih_pass2_lockstate_probe.pc != entry - TALIH_PASS2_LIBC_SYSPROP +
		    TALIH_PASS2_LIBC_PROP_REPLY)
		ret = -ENOEXEC;
	fput(file);
	pr_info("TALIH_PASS2_DIAG: lockstate reply probe result=%d\n", ret);
	return ret;
}

static int talih_pass2_arm_getcon(void)
{
	struct mm_struct *mm = current->mm;
	struct file *file;
	unsigned int lib = 0, init = 0;
	int ret = 0;

	file = talih_pass2_getcon_image("/system/lib64/libselinux.so", 147808, 0xe1816240);
	if (IS_ERR(file))
		return PTR_ERR(file);
	init_task_work(&talih_pass2_getcon_work, talih_pass2_report_getcon);
	for (; lib < ARRAY_SIZE(talih_pass2_getcon_probes); lib++) {
		struct talih_pass2_probe *probe = &talih_pass2_getcon_probes[lib];
		unsigned long bias;

		ret = talih_pass2_arm_action_probe(mm, file_inode(file), probe);
		if (ret)
			break;
		bias = probe->pc - probe->offset;
		if (lib && bias != talih_pass2_getcon_lib_bias) {
			ret = -ENOEXEC;
			break;
		}
		talih_pass2_getcon_lib_bias = bias;
	}
	fput(file);
	if (ret)
		goto out;
	for (; init < ARRAY_SIZE(talih_pass2_context_probes); init++) {
		struct talih_pass2_probe *probe = &talih_pass2_context_probes[init];

		ret = talih_pass2_arm_action_probe(mm, talih_pass2_init_inode, probe);
		if (ret)
			break;
		if (probe->pc - probe->offset != talih_pass2_init_bias) {
			ret = -ENOEXEC;
			break;
		}
	}
 out:
	pr_info("TALIH_PASS2_DIAG: getcon return probes lib=%u init=%u result=%d\n",
		lib, init, ret);
	return ret;
}

static int talih_pass2_arm_second_stage(struct file *file)
{
	struct mm_struct *mm = current->mm;
	struct inode *inode;
	unsigned int i;
	int ret;

	if (!mm || !file)
		return -EINVAL;
	inode = file_inode(file);
	talih_pass2_init_inode = inode;
	init_task_work(&talih_pass2_check_work, talih_pass2_check_action);
	init_task_work(&talih_pass2_result_work, talih_pass2_capture_followup_result);
	init_task_work(&talih_pass2_return_work, talih_pass2_action_return);
	init_task_work(&talih_pass2_branch_work, talih_pass2_check_native_branch);
	init_task_work(&talih_pass2_queue_work, talih_pass2_report_action_queue);
	init_task_work(&talih_pass2_shutdown_work, talih_pass2_block_native_shutdown);
	init_task_work(&talih_pass2_core_reap_work, talih_pass2_block_core_reap);
	init_task_work(&talih_pass2_vold_lookup_work, talih_pass2_report_vold_lookup);
	WRITE_ONCE(talih_pass2_second_mm, mm);
	for (i = 0; i < ARRAY_SIZE(talih_pass2_action_probes); i++) {
		struct talih_pass2_probe *probe = &talih_pass2_action_probes[i];
		unsigned long bias;

		ret = talih_pass2_arm_action_probe(mm, inode, probe);
		if (ret)
			return ret;
		bias = probe->pc - probe->offset;
		if (i && bias != talih_pass2_init_bias)
			return -ENOEXEC;
		talih_pass2_init_bias = bias;
	}
	pr_info("TALIH_PASS2_DIAG: startup builtin gate and return probe armed\n");
	return 0;
}

static bool talih_pass2_service_window(void)
{
	/* 与 L95 准入时发布的诊断窗口配对。 */
	return smp_load_acquire(&talih_pass2_ueventd_enabled);
}

static bool talih_pass2_match_apex_mount(const char *dev_name,
					 const struct path *path, const char *type,
					 unsigned long flags, const void *data)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();
	char node[32];
	struct path source;
	struct inode *inode;
	bool match;

	if (!worker || !worker->mount_armed || worker->mount_checked ||
	    !worker->direct || !dev_name || !type || strcmp(type, "ext4") || data ||
	    flags != (MS_RDONLY | MS_NODEV | MS_DIRSYNC | MS_NOATIME) ||
	    path->mnt != talih_pass2_apex_root.mnt ||
	    path->dentry->d_parent != talih_pass2_apex_root.dentry ||
	    !S_ISDIR(d_inode(path->dentry)->i_mode) ||
	    strcmp(path->dentry->d_name.name, talih_pass2_apex_files[worker->package].target))
		return false;
	snprintf(node, sizeof(node), "/dev/block/loop%d", worker->index);
	if (strcmp(dev_name, node)) {
		snprintf(node, sizeof(node), "/dev/loop%d", worker->index);
		if (strcmp(dev_name, node))
			return false;
	}
	if (kern_path(dev_name, LOOKUP_FOLLOW, &source))
		return false;
	inode = d_inode(source.dentry);
	match = S_ISBLK(inode->i_mode) && inode->i_sb->s_magic == TMPFS_MAGIC &&
		inode->i_rdev == worker->dev;
	path_put(&source);
	return match;
}

static bool talih_pass2_apex_alias_name(struct talih_pass2_apex_worker *worker,
					const struct dentry *dentry)
{
	const char *name = talih_pass2_apex_files[worker->package].target;
	size_t len = strchr(name, '@') - name;

	return dentry->d_name.len == len && !memcmp(dentry->d_name.name, name, len);
}

static bool talih_pass2_match_apex_alias(struct talih_pass2_apex_worker *worker,
					 const char *dev_name, const struct path *path,
					 const char *type, unsigned long flags, const void *data)
{
	struct path source;
	char name[80];
	bool match;

	if (!worker->mounted || !test_bit(worker->package, &talih_pass2_apex_verified) ||
	    worker->binding || worker->alias_done || !dev_name || type || data ||
	    flags != MS_BIND ||
	    path->mnt != talih_pass2_apex_root.mnt ||
	    path->dentry->d_parent != talih_pass2_apex_root.dentry ||
	    !S_ISDIR(d_inode(path->dentry)->i_mode) ||
	    !talih_pass2_apex_alias_name(worker, path->dentry))
		return false;
	snprintf(name, sizeof(name), "/apex/%s", talih_pass2_apex_files[worker->package].target);
	if (strcmp(dev_name, name) || kern_path(dev_name, LOOKUP_DIRECTORY, &source))
		return false;
	match = path_equal(&source, &worker->version_mount);
	path_put(&source);
	return match;
}

int talih_pass2_apex_alias_target(const struct path *source, const struct path *target,
				 bool has_receivers, bool recurse)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();

	if (!talih_pass2_apexd_scope())
		return 0;
	if (!worker || !worker->binding || !worker->mount_open || has_receivers || recurse ||
	    !path_equal(target, &worker->mount_path) ||
	    target->dentry->d_parent != talih_pass2_apex_root.dentry ||
	    !talih_pass2_apex_alias_name(worker, target->dentry) ||
	    !path_equal(source, &worker->version_mount) || !__mnt_is_readonly(source->mnt))
		return -EXDEV;
	return 0;
}

void talih_pass2_apex_mount_report(const char *stage, long result)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();

	if (worker && worker->mount_checked && (worker->mount_armed || worker->mount_open))
		pr_info("TALIH_PASS2_DIAG: apexd mount %u:%u %s=%ld\n",
			MAJOR(worker->dev), MINOR(worker->dev), stage, result);
}

bool talih_pass2_apex_mount_begin(const struct path *path)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();

	if (!worker || !worker->mount_checked || !worker->mount_armed)
		return false;
	worker->mount_armed = false;
	worker->mount_path = *path;
	path_get(&worker->mount_path);
	WRITE_ONCE(worker->mount_open, true);
	return true;
}

int talih_pass2_apex_mount_target(const struct path *path, bool has_receivers)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();

	if (!talih_pass2_apexd_scope())
		return 0;
	if (!worker || !worker->mount_open || worker->binding ||
	    has_receivers || !path_equal(path, &worker->mount_path) ||
	    path->dentry->d_parent != talih_pass2_apex_root.dentry ||
	    strcmp(path->dentry->d_name.name, talih_pass2_apex_files[worker->package].target))
		return -EXDEV;
	return 0;
}

void talih_pass2_apex_mount_end(long result)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();

	if (WARN_ON_ONCE(!worker))
		return;
	WRITE_ONCE(worker->mount_open, false);
	path_put(&worker->mount_path);
	if (worker->binding && !result) {
		const char *version = talih_pass2_apex_files[worker->package].target;
		struct path alias;
		char name[80];

		snprintf(name, sizeof(name), "/apex/%.*s",
			 (int)(strchr(version, '@') - version), version);
		if (!kern_path(name, LOOKUP_DIRECTORY, &alias)) {
			worker->alias_done = alias.mnt != worker->version_mount.mnt &&
				alias.dentry == worker->version_mount.dentry &&
				alias.dentry == alias.mnt->mnt_root && __mnt_is_readonly(alias.mnt);
			path_put(&alias);
		}
		if (worker->alias_done)
			set_bit(worker->package, &talih_pass2_apex_aliased);
		pr_info("TALIH_PASS2_DIAG: apexd %s alias ro=%d\n", name, worker->alias_done);
	}
}

int talih_pass2_apex_mount_bdev(dev_t dev, bool ro, bool whole, int flags)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();

	if (!talih_pass2_apexd_scope())
		return 0;
	if (!worker || !worker->mount_open || worker->binding ||
	    !whole || !ro || dev != worker->dev || !(flags & SB_RDONLY))
		return -EPERM;
	return 0;
}

int talih_pass2_check_mount(const char *dev_name, const struct path *path,
			   const char *type, unsigned long flags, const void *data)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();
	const struct talih_pass2_ram_mount *entry = talih_pass2_followup_mount;
	static const char options[] = "gid=3012";

	if (!talih_pass2_service_window())
		return 0;

	if (task_pid_nr(current) == 1 && talih_pass2_action_active && entry &&
	    !talih_pass2_mount_used && path_equal(path, &talih_pass2_mount_target) &&
	    dev_name && !strcmp(dev_name, entry->source) && type && !strcmp(type, entry->type) &&
	    flags == entry->flags &&
	    (entry->options ? data && !strcmp(data, entry->options) :
			      !data || !*(const char *)data)) {
		talih_pass2_mount_used = true;
		return 0;
	}

	if (task_pid_nr(current) == 1 && talih_pass2_apex_isolating &&
	    flags == MS_PRIVATE && !dev_name && !type && !data &&
	    path_equal(path, &talih_pass2_apex_root))
		return 0;

	/* 仅 PID 1 的 L98 回调可设置或消费此挂载点。 */
	if (task_pid_nr(current) == 1 && talih_pass2_action_active &&
	    talih_pass2_tracefs_target.dentry && !talih_pass2_tracefs_used &&
	    !flags && dev_name && !strcmp(dev_name, "tracefs") &&
	    type && !strcmp(type, "tracefs") && data &&
	    !strncmp(data, options, sizeof(options)) &&
	    path_equal(path, &talih_pass2_tracefs_target)) {
		talih_pass2_tracefs_used = true;
		pr_info("TALIH_PASS2_DIAG: tracefs mount request admitted\n");
		return 0;
	}

	if (worker && talih_pass2_match_apex_mount(dev_name, path, type, flags, data)) {
		worker->mount_checked = true;
		pr_info("TALIH_PASS2_DIAG: apexd verified ext4 mount admitted\n");
		return 0;
	}
	if (worker && talih_pass2_match_apex_alias(worker, dev_name, path, type, flags, data)) {
		worker->binding = true;
		worker->mount_armed = true;
		return 0;
	}
	pr_warn_once("TALIH_PASS2_DIAG: mount blocked during early-init services\n");
	/* R70：fs 阶段按方案 A 拒绝的挂载逐条留回执，并计入拒绝计数。 */
	atomic_inc(&talih_pass2_fs_denied_mounts);
	pr_info("TALIH_PASS2_DIAG: fs stage mount denied dev=%s type=%s flags=%#lx pid=%d denied_mounts=%d\n",
		dev_name ?: "(none)", type ?: "(none)", flags, task_pid_nr(current),
		atomic_read(&talih_pass2_fs_denied_mounts));
	return -EPERM;
}

static int talih_pass2_check_service_context(struct mm_struct *mm,
					    const char *interpreter, const char *domain)
{
	unsigned long pc = instruction_pointer(current_pt_regs());
	struct vm_area_struct *vma;
	struct path linker;
	size_t domain_len = strlen(domain);
	char *ctx;
	u32 sid, len;
	bool match;
	int ret;

	if (!mm || mm == talih_pass2_second_mm)
		return -EXDEV;
	ret = kern_path(interpreter, LOOKUP_FOLLOW, &linker);
	if (ret)
		return ret;
	down_read(&mm->mmap_sem);
	vma = find_vma(mm, pc);
	match = vma && pc >= vma->vm_start && (vma->vm_flags & VM_EXEC) &&
		vma->vm_file && path_equal(&vma->vm_file->f_path, &linker);
	up_read(&mm->mmap_sem);
	path_put(&linker);
	if (!match)
		return -ENOEXEC;

	security_task_getsecid(current, &sid);
	ret = security_secid_to_secctx(sid, &ctx, &len);
	if (ret)
		return ret;
	match = (len == domain_len || len == domain_len + 1) &&
		!memcmp(ctx, domain, len);
	security_release_secctx(ctx, len);
	return match ? 0 : -EACCES;
}

static int talih_pass2_arm_ueventd(struct file *file)
{
	struct mm_struct *mm = current->mm;
	unsigned long bias = 0;
	unsigned int i;
	int ret;

	if (!file || file_inode(file) != talih_pass2_init_inode)
		return -EXDEV;
	ret = talih_pass2_check_service_context(mm, "/system/bin/bootstrap/linker64",
					       "u:r:ueventd:s0");
	if (ret)
		return ret;

	/* 本次诊断仅执行一次，到机器重启为止持有任务和 mm 身份。 */
	mmgrab(mm);
	WRITE_ONCE(talih_pass2_ueventd_mm, mm);
	init_task_work(&talih_pass2_config_work, talih_pass2_report_ueventd_config);
	init_task_work(&talih_pass2_publish_work, talih_pass2_finish_publish);
	for (i = 0; i < ARRAY_SIZE(talih_pass2_ueventd_probes); i++) {
		struct talih_pass2_probe *probe = &talih_pass2_ueventd_probes[i];

		ret = talih_pass2_arm_action_probe(mm, file_inode(file), probe);
		if (ret)
			return ret;
		if (i && bias != probe->pc - probe->offset)
			return -ENOEXEC;
		bias = probe->pc - probe->offset;
	}
	WRITE_ONCE(talih_pass2_ueventd_phase, 1);
	pr_info("TALIH_PASS2_DIAG: ueventd exec committed; bootstrap linker, domain and probes verified\n");
	return 0;
}

static int talih_pass2_bssl_current(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(talih_pass2_bssl_state); i++)
		if (current == READ_ONCE(talih_pass2_bssl_state[i].task))
			return i;
	return -1;
}

static int talih_pass2_current_binder(bool committed)
{
	unsigned int i;

	for (i = TALIH_PASS2_MANAGER; i < ARRAY_SIZE(talih_pass2_core_images); i++) {
		const struct talih_pass2_core_image *image = &talih_pass2_core_images[i];
		struct talih_pass2_core_state *state = &talih_pass2_core_states[i];

		if (!image->binder_name)
			continue;
		/* R70: servicemanager is a thread pool; pool threads share the leader mm. */
		if (current != READ_ONCE(state->task) &&
		    (!current->mm || current->mm != READ_ONCE(state->mm)))
			continue;
		if (!committed)
			return i;
		if (READ_ONCE(state->committed) && current->mm == READ_ONCE(state->mm) &&
		    (READ_ONCE(talih_pass2_followup_line) == image->line ||
		     (i == TALIH_PASS2_MANAGER && talih_pass2_d0_active() &&
		      talih_pass2_d0_released())))
			return i;
		break;
	}
	return -1;
}

static bool talih_pass2_framework_committed(void)
{
	return talih_pass2_current_binder(true) == TALIH_PASS2_MANAGER;
}

static bool talih_pass2_manager_filter(struct uprobe_consumer *self,
				       enum uprobe_filter_ctx ctx, struct mm_struct *mm)
{
	return mm == READ_ONCE(talih_pass2_manager->mm);
}

static void talih_pass2_check_manager_ready(struct callback_head *work)
{
	const char *name = talih_pass2_core_images[TALIH_PASS2_MANAGER].ready_name;

	if (!talih_pass2_match_string(talih_pass2_manager_ready_name, name) ||
	    !talih_pass2_match_string(talih_pass2_manager_ready_value, "true")) {
		pr_err("TALIH_PASS2_DIAG: framework ready arguments rejected\n");
		talih_pass2_finish_manager(-EPROTO);
		return;
	}
	WRITE_ONCE(talih_pass2_manager_step, TALIH_MANAGER_SETTING_READY);
}

static int talih_pass2_manager_hit(struct uprobe_consumer *self, struct pt_regs *regs)
{
	struct talih_pass2_probe *probe = container_of(self, struct talih_pass2_probe, consumer);
	enum talih_pass2_manager_step step = READ_ONCE(talih_pass2_manager_step);
	enum talih_pass2_manager_step next;
	const char *stage;
	s32 value = (s32)regs->regs[0];
	bool ok;

	if (!talih_pass2_framework_committed() || instruction_pointer(regs) != probe->pc ||
	    READ_ONCE(talih_pass2_followup_line) != 562)
		return 0;
	switch (probe->offset) {
	case 0x14394: /* addService 失败落点 */
	case 0x143a4: /* addService 继续点，核对仍存于 w21 的 Status */
		stage = "self-add";
		value = (s32)regs->regs[21];
		ok = step == TALIH_MANAGER_START && probe->offset == 0x143a4 && !value;
		next = TALIH_MANAGER_ADDED;
		break;
	case 0x144f8:
		stage = "binder addFd";
		ok = step == TALIH_MANAGER_ADDED && READ_ONCE(talih_pass2_manager_loop_entered) &&
		     value == 1;
		next = TALIH_MANAGER_BINDER_FD;
		break;
	case 0x145f0:
		stage = "timerfd create";
		ok = step == TALIH_MANAGER_BINDER_FD && value >= 0;
		next = TALIH_MANAGER_TIMER;
		break;
	case 0x14620:
		stage = "timerfd settime";
		ok = step == TALIH_MANAGER_TIMER && !value;
		next = TALIH_MANAGER_TIMER_ARMED;
		break;
	case 0x14658:
		stage = "timer addFd";
		ok = step == TALIH_MANAGER_TIMER_ARMED && value == 1;
		next = TALIH_MANAGER_TIMER_FD;
		break;
	case 0x146f8:
		if (step != TALIH_MANAGER_TIMER_FD) {
			talih_pass2_finish_manager(-EPROTO);
			return 0;
		}
		talih_pass2_manager_ready_name = regs->regs[0];
		talih_pass2_manager_ready_value = regs->regs[1];
		if (task_work_add(current, &talih_pass2_manager_ready_work, true))
			talih_pass2_finish_manager(-ESRCH);
		return 0;
	case 0x146fc:
		stage = "ready";
		ok = step == TALIH_MANAGER_SETTING_READY && (value == 0 || value == 1);
		talih_pass2_manager_ready_result = value ? 0 : -EIO;
		next = TALIH_MANAGER_READY_RETURNED;
		break;
	case 0x14768:
		stage = "pollAll";
		value = (s32)regs->regs[1];
		ok = step == TALIH_MANAGER_READY_RETURNED && value == -1;
		next = TALIH_MANAGER_POLLING;
		break;
	default:
		return 0;
	}
	pr_info("TALIH_PASS2_DIAG: framework manager stage=%s result=%d valid=%d\n",
		stage, value, ok);
	if (!ok)
		talih_pass2_finish_manager(-EPROTO);
	else
		WRITE_ONCE(talih_pass2_manager_step, next);
	return 0;
}

#define TALIH_MANAGER_PROBE(off, word) { .offset = off, .insn = word, .consumer = { \
	.handler = talih_pass2_manager_hit, .filter = talih_pass2_manager_filter } }
static struct talih_pass2_probe talih_pass2_manager_probes[] = {
	TALIH_MANAGER_PROBE(0x14394, 0x52800080U),
	TALIH_MANAGER_PROBE(0x143a4, 0x94000333U),
	TALIH_MANAGER_PROBE(0x144f8, 0xf85d03a8U),
	TALIH_MANAGER_PROBE(0x145f0, 0x2a0003f3U),
	TALIH_MANAGER_PROBE(0x14620, 0xf9400288U),
	TALIH_MANAGER_PROBE(0x14658, 0xf9401be8U),
	TALIH_MANAGER_PROBE(0x146f8, 0x940003a6U),
	TALIH_MANAGER_PROBE(0x146fc, 0x3940c3e8U),
	TALIH_MANAGER_PROBE(0x14768, 0x94000412U),
};
#undef TALIH_MANAGER_PROBE

#define TALIH_D0_FIND_CALL	0x9938UL
#define TALIH_D0_FIND_RETURN	0x993cUL
#define TALIH_D0_CLIENT_RESULT	0x4574UL

static struct {
	struct callback_head work;
	unsigned long sp, name;
	bool matched, pending, queued, allowed;
} talih_pass2_d0_find;

static struct {
	struct callback_head work;
	unsigned long sp, selected, bias;
	bool queued;
} talih_pass2_d0_client_observation;

static void talih_pass2_d0_record_find(struct callback_head *work)
{
	unsigned long sp = talih_pass2_d0_find.sp, caller, check;
	unsigned long bias = READ_ONCE(talih_pass2_d0.manager_bias);
	bool allowed = talih_pass2_d0_find.allowed;
	bool valid;

	talih_pass2_d0_find.queued = false;
	if (!talih_pass2_d0_active())
		return;
	/* The bare name takes the ordinary lookup, not the parsed-name path. */
	valid = talih_pass2_d0_find.matched && sp <= TASK_SIZE - 0x140 &&
		talih_pass2_read_user(sp + 0x68, &caller, sizeof(caller)) &&
		caller == bias + 0x9e18 &&
		talih_pass2_read_user(sp + 0x138, &check, sizeof(check)) &&
		check == bias + 0xa06c &&
		talih_pass2_match_string(talih_pass2_d0_find.name, TALIH_PASS2_D0_NAME);
	spin_lock(&talih_pass2_d0_lock);
	valid = valid && talih_pass2_d0.enabled &&
		talih_pass2_d0.step == TALIH_D0_PING_DISPATCHED &&
		!talih_pass2_d0.find_seen;
	if (valid) {
		talih_pass2_d0.find_seen = true;
		talih_pass2_d0.find_allowed = allowed;
	}
	spin_unlock(&talih_pass2_d0_lock);
	if (valid)
		pr_info("TALIH_PASS2_DIAG: D0 native SELinux find name=%s allowed=%d\n",
			TALIH_PASS2_D0_NAME, allowed);
	else
		talih_pass2_d0_terminal(-EPROTO);
}

static int talih_pass2_d0_find_hit(struct uprobe_consumer *self, struct pt_regs *regs)
{
	struct talih_pass2_probe *probe = container_of(self, struct talih_pass2_probe, consumer);
	unsigned long bias = READ_ONCE(talih_pass2_d0.manager_bias);
	unsigned long name = untagged_addr(regs->regs[20]);
	unsigned long sp = regs->sp;

	if (!talih_pass2_d0_active() || !talih_pass2_framework_committed() ||
	    instruction_pointer(regs) != probe->pc ||
	    READ_ONCE(talih_pass2_d0.step) != TALIH_D0_PING_DISPATCHED)
		return 0;
	if (probe->offset == TALIH_D0_FIND_CALL) {
		talih_pass2_d0_find.matched = !talih_pass2_d0_find.pending &&
			regs->regs[8] == bias + 0x8a00 && name == untagged_addr(regs->regs[2]) &&
			!(u32)regs->regs[22];
		talih_pass2_d0_find.pending = true;
		talih_pass2_d0_find.sp = sp;
		talih_pass2_d0_find.name = name;
		return 0;
	}
	if (talih_pass2_d0_find.queued)
		return 0;
	talih_pass2_d0_find.matched = talih_pass2_d0_find.matched && talih_pass2_d0_find.pending &&
		sp == talih_pass2_d0_find.sp &&
		name == talih_pass2_d0_find.name && regs->regs[30] == probe->pc &&
		(u32)regs->regs[0] <= 1;
	talih_pass2_d0_find.pending = false;
	talih_pass2_d0_find.allowed = !!(u32)regs->regs[0];
	talih_pass2_d0_find.queued = true;
	if (task_work_add(current, &talih_pass2_d0_find.work, true))
		talih_pass2_d0_terminal(-ESRCH);
	return 0;
}

#define TALIH_D0_FIND_PROBE(off, word) { .offset = off, .insn = word, .consumer = { \
	.handler = talih_pass2_d0_find_hit, .filter = talih_pass2_manager_filter } }
static struct talih_pass2_probe talih_pass2_d0_find_probes[] = {
	TALIH_D0_FIND_PROBE(TALIH_D0_FIND_CALL, 0xd63f0100U),
	TALIH_D0_FIND_PROBE(TALIH_D0_FIND_RETURN, 0x36000660U),
};
#undef TALIH_D0_FIND_PROBE

static void talih_pass2_d0_client_result(struct callback_head *work)
{
	unsigned long sp = talih_pass2_d0_client_observation.sp;
	unsigned long selected = talih_pass2_d0_client_observation.selected;
	unsigned long bias = talih_pass2_d0_client_observation.bias;
	unsigned long binder;
	bool seen, allowed;
	bool found = selected == bias + 0x1a73;
	int ret = -EPROTO;

	spin_lock(&talih_pass2_d0_lock);
	seen = talih_pass2_d0.find_seen;
	allowed = talih_pass2_d0.find_allowed;
	if (talih_pass2_d0.enabled && talih_pass2_d0.step == TALIH_D0_CHECK_COPIED)
		ret = -ENOMSG;
	spin_unlock(&talih_pass2_d0_lock);
	if (ret == -ENOMSG && sp <= TASK_SIZE - 0x1a8 &&
	    (found || selected == bias + 0x1f16) &&
	    talih_pass2_read_user(sp + 0x1a0, &binder, sizeof(binder)) && found == !!binder) {
		if (seen && !allowed)
			ret = found ? -EPROTO : -EACCES;
		else if (seen)
			/* R70: vold is not registered, so the manager's null reply is the real answer. */
			ret = 0;
		pr_info("TALIH_PASS2_DIAG: D0 native client selected %s find_seen=%d find_allowed=%d result=%d\n",
			found ? "found" : "null", seen, allowed, ret);
	}
	talih_pass2_d0_terminal(ret);
	talih_pass2_d0_park_actor(work);
}

static bool talih_pass2_d0_client_filter(struct uprobe_consumer *self,
				       enum uprobe_filter_ctx ctx, struct mm_struct *mm)
{
	return mm == READ_ONCE(talih_pass2_d0.client_mm);
}

static int talih_pass2_d0_client_hit(struct uprobe_consumer *self, struct pt_regs *regs)
{
	struct talih_pass2_probe *probe = container_of(self, struct talih_pass2_probe, consumer);

	if (!talih_pass2_d0_client_committed() || instruction_pointer(regs) != probe->pc ||
	    talih_pass2_d0_client_observation.queued)
		return 0;
	talih_pass2_d0_client_observation.sp = regs->sp;
	talih_pass2_d0_client_observation.selected = regs->regs[8];
	talih_pass2_d0_client_observation.bias = probe->pc - probe->offset;
	talih_pass2_d0_client_observation.queued = true;
	if (task_work_add(current, &talih_pass2_d0_client_observation.work, true))
		talih_pass2_d0_terminal(-ESRCH);
	return 0;
}

static struct talih_pass2_probe talih_pass2_d0_client_probe = {
	.offset = TALIH_D0_CLIENT_RESULT,
	.insn = 0xf90093e8U,
	.consumer = {
		.handler = talih_pass2_d0_client_hit,
		.filter = talih_pass2_d0_client_filter,
	},
};

static int talih_pass2_arm_d0_client(struct inode *inode, struct mm_struct *mm)
{
	int ret;

	mmgrab(mm);
	WRITE_ONCE(talih_pass2_d0.client_mm, mm);
	init_task_work(&talih_pass2_d0_client_observation.work, talih_pass2_d0_client_result);
	ret = talih_pass2_arm_action_probe(mm, inode, &talih_pass2_d0_client_probe);
	if (!ret) {
		/* Publish the client only after its result probe is installed. */
		smp_store_release(&talih_pass2_d0.client_ready, true);
	}
	return ret;
}

static int talih_pass2_arm_manager(struct mm_struct *mm)
{
	struct file *exe = get_mm_exe_file(mm);
	unsigned long bias = 0;
	unsigned int i;
	int ret = 0;

	if (!exe)
		return -ENOENT;
	mmgrab(mm);
	WRITE_ONCE(talih_pass2_manager->mm, mm);
	init_task_work(&talih_pass2_manager_ready_work, talih_pass2_check_manager_ready);
	for (i = 0; i < ARRAY_SIZE(talih_pass2_manager_probes); i++) {
		struct talih_pass2_probe *probe = &talih_pass2_manager_probes[i];

		ret = talih_pass2_arm_action_probe(mm, file_inode(exe), probe);
		if (ret)
			break;
		if (i && bias != probe->pc - probe->offset) {
			ret = -ENOEXEC;
			break;
		}
		bias = probe->pc - probe->offset;
	}
	pr_info("TALIH_PASS2_DIAG: framework manager probes=%u result=%d\n", i, ret);
	init_task_work(&talih_pass2_d0_find.work, talih_pass2_d0_record_find);
	for (i = 0; !ret && i < ARRAY_SIZE(talih_pass2_d0_find_probes); i++) {
		struct talih_pass2_probe *probe = &talih_pass2_d0_find_probes[i];

		ret = talih_pass2_arm_action_probe(mm, file_inode(exe), probe);
		if (!ret && probe->pc - probe->offset != bias)
			ret = -ENOEXEC;
	}
	if (!ret)
		WRITE_ONCE(talih_pass2_d0.manager_bias, bias);
	fput(exe);
	return ret;
}

static bool talih_pass2_framework_property_window(void)
{
	return talih_pass2_framework_committed() && talih_pass2_manager->property.dentry &&
	       READ_ONCE(talih_pass2_followup_line) == 562 &&
	       READ_ONCE(talih_pass2_manager_step) == TALIH_MANAGER_SETTING_READY;
}

bool talih_pass2_framework_socket_create(int family, int type, int protocol, int kern)
{
	return !kern && family == AF_UNIX && type == SOCK_STREAM && !protocol &&
	       talih_pass2_framework_property_window() &&
	       !test_and_set_bit(0, &talih_pass2_manager->socket_claimed);
}

void talih_pass2_note_framework_socket(const struct socket *sock, int family, int kern)
{
	if (!kern && family == AF_UNIX && sock->type == SOCK_STREAM &&
	    talih_pass2_framework_property_window())
		WRITE_ONCE(talih_pass2_manager->property_sock, sock);
}

bool talih_pass2_framework_property_socket(const struct socket *sock)
{
	return sock && sock == READ_ONCE(talih_pass2_manager->property_sock);
}

bool talih_pass2_framework_socket_connect(const struct socket *sock,
					 const struct sockaddr *addr, int len)
{
	const struct sockaddr_un *un = (const struct sockaddr_un *)addr;
	size_t path_len = sizeof(talih_pass2_property_socket_name);

	return talih_pass2_framework_property_window() &&
	       talih_pass2_framework_property_socket(sock) &&
	       len == offsetof(struct sockaddr_un, sun_path) + path_len &&
	       un->sun_family == AF_UNIX &&
	       !memcmp(un->sun_path, talih_pass2_property_socket_name, path_len);
}

bool talih_pass2_framework_socket_peer(const struct socket *sock, const struct path *peer)
{
	const struct path *target = &talih_pass2_manager->property;

	/* 核对原生解析的监听对象；挂载实例可以不同。 */
	return talih_pass2_framework_property_window() &&
	       talih_pass2_framework_property_socket(sock) && peer->dentry == target->dentry &&
	       peer->mnt->mnt_sb == target->mnt->mnt_sb &&
	       peer->mnt->mnt_root == target->mnt->mnt_root;
}

bool talih_pass2_framework_socket_send(const struct socket *sock, const struct msghdr *msg)
{
	return !talih_pass2_framework_property_socket(sock) ||
	       (talih_pass2_framework_property_window() && !msg->msg_name && !msg->msg_controllen);
}

bool talih_pass2_framework_worker(void)
{
	unsigned int i;

	/* 每个允许线程的条目独立持有原生 group_leader 引用。 */
	for (i = TALIH_PASS2_MANAGER; i < ARRAY_SIZE(talih_pass2_core_images); i++) {
		struct task_struct *owner = READ_ONCE(talih_pass2_core_states[i].task);

		if (talih_pass2_core_images[i].thread_flags && owner && current != owner &&
		    current->group_leader == owner)
			return true;
	}
	return false;
}

bool talih_pass2_allow_framework_thread(unsigned long flags)
{
	int i = talih_pass2_current_binder(true);
	unsigned long expected;
	bool allowed;

	if (i < 0)
		return false;
	expected = talih_pass2_core_images[i].thread_flags;
	allowed = expected && flags == expected &&
		  !test_and_set_bit(0, &talih_pass2_core_states[i].clone_claimed);
	pr_info_ratelimited("TALIH_PASS2_DIAG: framework pthread flags=%#lx admitted=%d service=%s\n",
			    flags, allowed, talih_pass2_core_images[i].name);
	return allowed;
}

static bool talih_pass2_framework_file(const struct file *file)
{
	int i = talih_pass2_current_binder(true);

	return i >= 0 && path_equal(&file->f_path, &talih_pass2_core_states[i].binder);
}

static bool talih_pass2_d0_binder_file(const struct file *file)
{
	return talih_pass2_d0_client_committed() &&
	       talih_pass2_d0_same_binder(&file->f_path, &talih_pass2_d0.binder);
}

static bool talih_pass2_framework_access(const struct file *file)
{
	int i = talih_pass2_current_binder(true);

	return i >= 0 && path_equal(&file->f_path, &talih_pass2_core_states[i].access);
}

bool talih_pass2_framework_looper(const struct file *file)
{
	return talih_pass2_framework_committed() && talih_pass2_framework_file(file) &&
	       READ_ONCE(talih_pass2_manager_ctx_registered) &&
	       !READ_ONCE(talih_pass2_manager_loop_entered) &&
	       READ_ONCE(talih_pass2_manager_step) == TALIH_MANAGER_ADDED &&
	       READ_ONCE(talih_pass2_followup_line) == 562;
}

void talih_pass2_note_binder_open_stage(const struct path *path, const char *stage, int result)
{
	const struct path *expected;
	struct inode *inode;
	u32 role = talih_pass2_d0_client_task() ? TALIH_D0_CLIENT : TALIH_D0_NONE;
	bool same_node, same_mount;
	int i = talih_pass2_current_binder(true);

	if (i < 0 && !role)
		return;
	expected = role ? &talih_pass2_d0.binder : &talih_pass2_core_states[i].binder;
	inode = d_inode(path->dentry);
	if (!inode || !S_ISCHR(inode->i_mode) ||
	    (path->dentry != expected->dentry && strcmp(path->dentry->d_name.name, "binder")))
		return;
	same_node = path->dentry == expected->dentry;
	same_mount = path->mnt == expected->mnt;
	pr_info_ratelimited("TALIH_PASS2_DIAG: binder open stage=%s dev=%u:%u node=%d mount=%d result=%d\n",
			    stage, MAJOR(inode->i_rdev), MINOR(inode->i_rdev),
			    same_node, same_mount, result);
}

static unsigned int talih_pass2_getcon_line(void)
{
	unsigned int line = READ_ONCE(talih_pass2_followup_line);

	if (task_pid_nr(current) != 1 || current->mm != READ_ONCE(talih_pass2_second_mm))
		return 0;
	if (line == TALIH_PASS2_PRNG || talih_pass2_bssl_index(line) >= 0 ||
	    line == 552 || line == 559 ||
	    (line >= 562 && line <= 564))
		return line;
	return 0;
}

void talih_pass2_note_framework_lookup(const char *name, int result)
{
	if (talih_pass2_current_binder(true) >= 0 &&
	    (!strcmp(name, "/linkerconfig/ld.config.txt") ||
	     !strcmp(name, "/system/etc/ld.config.txt")))
		pr_info_ratelimited("TALIH_PASS2_DIAG: framework config lookup %s result=%d\n",
				    name, result);
}

void talih_pass2_note_getcon_open(const char *name, int flags, int result)
{
	unsigned int line = talih_pass2_getcon_line();
	int i = talih_pass2_current_binder(true);

	if (i >= 0) {
		const char *node = strrchr(name, '/');

		if (strstarts(name, "/dev/") && node &&
		    !strcmp(node + 1, talih_pass2_core_images[i].binder_name))
			pr_info("TALIH_PASS2_DIAG: framework binder open pid=%d flags=%#x result=%d\n",
				task_pid_nr(current), flags, result);
		else if (!strcmp(name, "/sys/fs/selinux/access"))
			pr_info_ratelimited("TALIH_PASS2_DIAG: framework access open flags=%#x result=%d\n",
					    flags, result);
		else if (!strcmp(name, "/linkerconfig/ld.config.txt") ||
			 !strcmp(name, "/system/etc/ld.config.txt"))
			pr_info_ratelimited("TALIH_PASS2_DIAG: framework config open %s result=%d\n",
					    name, result);
		else if (strstarts(name, "/system/") || strstarts(name, "/apex/") ||
			 strstarts(name, "/linkerconfig/") ||
			 strstarts(name, "/dev/__properties__"))
			pr_info_ratelimited("TALIH_PASS2_DIAG: framework startup open %.120s result=%d\n",
					    name, result);
	}
	if (!line)
		return;
	if (!strcmp(name, "/sys/fs/selinux/create")) {
		pr_info("TALIH_PASS2_DIAG: context create open line=%u flags=%#x result=%d\n",
			line, flags, result);
		return;
	}
	if (strcmp(name, "/proc/thread-self/attr/current") &&
	    strcmp(name, "/proc/self/task/1/attr/current") &&
	    strcmp(name, "/proc/self/attr/current") &&
	    strcmp(name, "/proc/1/attr/current"))
		return;
	pr_info("TALIH_PASS2_DIAG: getcon open line=%u path=%s flags=%#x result=%d\n",
		line, name, flags, result);
}

void talih_pass2_note_framework_stderr(const struct iovec __user *vec, unsigned long vlen,
				      ssize_t result)
{
	char text[256];
	unsigned int i;
	size_t len = 0;
	int service = talih_pass2_current_binder(true);

	if (service < 0 || talih_pass2_core_states[service].stderr_reports >= 6)
		return;
	talih_pass2_core_states[service].stderr_reports++;
	for (i = 0; i < min(vlen, 8UL) && len < sizeof(text) - 1; i++) {
		struct iovec entry;
		size_t count;

		if (copy_from_user(&entry, vec + i, sizeof(entry)))
			break;
		count = min(entry.iov_len, sizeof(text) - 1 - len);
		if (count && copy_from_user(text + len, entry.iov_base, count))
			break;
		len += count;
	}
	for (i = 0; i < len; i++)
		if (text[i] < ' ' || text[i] > '~')
			text[i] = ' ';
	text[len] = '\0';
	pr_info("TALIH_PASS2_DIAG: framework stderr len=%zu result=%zd text=%s\n",
		len, result, text);
}

void talih_pass2_note_getcon_read(const struct file *file, unsigned int fd,
				size_t count, ssize_t result)
{
	unsigned int line = talih_pass2_getcon_line();
	const struct dentry *dentry = file->f_path.dentry;

	if (talih_pass2_framework_access(file)) {
		pr_info_ratelimited("TALIH_PASS2_DIAG: framework access read result=%zd\n", result);
		return;
	}
	/* 只记录实际读的长度和返回值，不转储上下文或用户缓冲区。 */
	if (!line || dentry->d_sb->s_magic != PROC_SUPER_MAGIC ||
	    strcmp(dentry->d_name.name, "current") || strcmp(dentry->d_parent->d_name.name, "attr"))
		return;
	pr_info("TALIH_PASS2_DIAG: getcon read line=%u fd=%u count=%zu result=%zd\n",
		line, fd, count, result);
}

void talih_pass2_note_getcon_vm(const char *name, unsigned long len,
			      unsigned long prot, unsigned long flags, long result)
{
	unsigned int line = talih_pass2_getcon_line();

	if (line)
		pr_info("TALIH_PASS2_DIAG: getcon vm line=%u %s len=%lu prot=%#lx flags=%#lx result=%ld\n",
			line, name, len, prot, flags, result);
}

bool talih_pass2_core_file_open(const struct file *file)
{
	struct inode *inode = file_inode(file);
	unsigned long magic = inode->i_sb->s_magic;
	unsigned int line = READ_ONCE(talih_pass2_followup_line);
	bool launcher = task_pid_nr(current) == 1;

	if (launcher && line == 533 && (file->f_mode & FMODE_WRITE)) {
		pr_info("TALIH_PASS2_DIAG: vibrator trigger write blocked\n");
		return false;
	}
	if (line != 552 && line != 559 && (line < 562 || line > 564))
		return true;
	if (!launcher && !strcmp(current->comm, "init")) {
		rcu_read_lock();
		launcher = task_tgid_nr(rcu_dereference(current->real_parent)) == 1;
		rcu_read_unlock();
	}
	if (!launcher)
		return true;
	if (S_ISBLK(inode->i_mode))
		return false;
	if (S_ISCHR(inode->i_mode))
		return line != 559 && (file->f_mode & FMODE_WRITE) &&
		       path_equal(&file->f_path, &talih_pass2_service_kmsg);
	if (!(file->f_mode & FMODE_WRITE))
		return true;
	/* create 是计算上下文的事务节点，不是策略加载或修改接口。 */
	if (magic == SELINUX_MAGIC)
		return task_pid_nr(current) == 1 &&
		       current->mm == READ_ONCE(talih_pass2_second_mm) &&
		       path_equal(&file->f_path, &talih_pass2_service_create) &&
		       (file->f_flags & (O_ACCMODE | O_CREAT | O_TRUNC | O_APPEND)) == O_RDWR;
	if (!strcmp(file->f_path.dentry->d_name.name, "ylog_buffer"))
		return false;
	if (magic == CGROUP2_SUPER_MAGIC) {
		const struct dentry *dentry = file->f_path.dentry;
		const char *name = dentry->d_name.name;

		return file->f_path.mnt == talih_pass2_service_cgroup.mnt &&
		       is_subdir(file->f_path.dentry, talih_pass2_service_cgroup.dentry) &&
		       (!strcmp(name, "cgroup.procs") || !strcmp(name, "cgroup.subtree_control"));
	}
	return magic == TMPFS_MAGIC || magic == PROC_SUPER_MAGIC || magic == CGROUP_SUPER_MAGIC;
}

bool talih_pass2_framework_ioctl(const struct file *file, unsigned int cmd)
{
	if (talih_pass2_d0_binder_file(file))
		return cmd == BINDER_VERSION || cmd == BINDER_SET_MAX_THREADS ||
		       cmd == BINDER_WRITE_READ;
	if (talih_pass2_d0_active() && talih_pass2_framework_committed() &&
	    talih_pass2_d0_released())
		return cmd == BINDER_WRITE_READ && talih_pass2_framework_file(file);
	if (cmd == BINDER_WRITE_READ)
		return talih_pass2_framework_looper(file);
	if (!talih_pass2_framework_file(file))
		return false;
	return cmd == BINDER_VERSION || cmd == BINDER_SET_MAX_THREADS ||
	       cmd == BINDER_SET_CONTEXT_MGR || cmd == BINDER_SET_CONTEXT_MGR_EXT;
}

bool talih_pass2_volatile_scope(void)
{
	return talih_pass2_d0_client_task() ||
	       current == READ_ONCE(talih_pass2_prng_task) || talih_pass2_bssl_current() >= 0 ||
	       talih_pass2_current_binder(false) >= 0 || talih_pass2_framework_worker();
}

static bool talih_pass2_bssl_marker_window(void)
{
	int i = talih_pass2_bssl_current();

	return i >= 0 && i < TALIH_PASS2_BSSL_SYSTEM_FIRST;
}

bool talih_pass2_volatile_dentry(const struct dentry *dentry)
{
	return talih_pass2_bssl_marker_window() &&
	       dentry->d_parent == talih_pass2_bssl_root.dentry;
}

bool talih_pass2_volatile_inode(const struct inode *inode)
{
	unsigned long magic = inode->i_sb->s_magic;
	int i = talih_pass2_current_binder(true);

	/* may_open 先核 inode，具体挂载路径仍由 file_open 核验。 */
	if (talih_pass2_d0_client_committed() && inode == d_inode(talih_pass2_d0.binder.dentry))
		return true;
	if (i >= 0 && (inode == d_inode(talih_pass2_core_states[i].binder.dentry) ||
		       inode == d_inode(talih_pass2_core_states[i].access.dentry)))
		return true;
	if (talih_pass2_framework_property_window() &&
	    inode == d_backing_inode(talih_pass2_manager->property.dentry))
		return true;
	return magic == SOCKFS_MAGIC || magic == PIPEFS_MAGIC || magic == ANON_INODE_FS_MAGIC ||
	       (talih_pass2_bssl_marker_window() &&
		inode->i_sb == talih_pass2_bssl_root.dentry->d_sb);
}

bool talih_pass2_volatile_file(const struct file *file, bool write, bool open)
{
	struct inode *inode = file_inode(file);
	unsigned long magic = inode->i_sb->s_magic;

	if (talih_pass2_d0_binder_file(file))
		return !open ||
		       (file->f_flags & (O_ACCMODE | O_CREAT | O_TRUNC | O_APPEND)) == O_RDWR;
	if (talih_pass2_framework_file(file))
		return true;
	if (talih_pass2_framework_access(file))
		return !open ||
		       (file->f_flags & (O_ACCMODE | O_CREAT | O_TRUNC | O_APPEND)) == O_RDWR;
	if (S_ISBLK(inode->i_mode))
		return false;
	if (S_ISCHR(inode->i_mode)) {
		if (current == READ_ONCE(talih_pass2_prng_task) && !write &&
		    path_equal(&file->f_path, &talih_pass2_prng_rng))
			return true;
		return !open && write && inode->i_rdev == MKDEV(MEM_MAJOR, 11) &&
		       magic == TMPFS_MAGIC;
	}
	if (!write || magic == SOCKFS_MAGIC || magic == PIPEFS_MAGIC ||
	    magic == ANON_INODE_FS_MAGIC)
		return true;
	return file->f_path.mnt == talih_pass2_bssl_root.mnt && S_ISREG(inode->i_mode) &&
	       talih_pass2_volatile_dentry(file->f_path.dentry);
}

bool talih_pass2_linker_scope(void)
{
	struct task_struct *task;
	bool match;

	rcu_read_lock();
	task = READ_ONCE(talih_pass2_linker_task);
	match = task && same_thread_group(current, task);
	rcu_read_unlock();
	return match;
}

bool talih_pass2_linker_inode(const struct inode *inode)
{
	return inode->i_sb == talih_pass2_linker_root.dentry->d_sb;
}

bool talih_pass2_linker_file(const struct file *file)
{
	return file->f_path.mnt == talih_pass2_linker_root.mnt &&
	       is_subdir(file->f_path.dentry, talih_pass2_linker_root.dentry) &&
	       S_ISREG(file_inode(file)->i_mode);
}

bool talih_pass2_apexd_scope(void)
{
	struct task_struct *task = READ_ONCE(talih_pass2_apexd_task);

	return task && same_thread_group(current, task);
}

bool talih_pass2_apexd_control(struct inode *inode)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();
	unsigned int phase = READ_ONCE(talih_pass2_apexd_phase);
	const struct path *path;

	if (worker) {
		return inode == d_inode(talih_pass2_loop_control.dentry) ||
		       (worker->dev && S_ISBLK(inode->i_mode) &&
			inode->i_sb->s_magic == TMPFS_MAGIC &&
			inode->i_rdev == worker->dev);
	}
	if (!talih_pass2_apexd_leader())
		return false;
	if (phase == 4)
		path = &talih_pass2_loop_control;
	else if (phase == 5 || phase == 6)
		path = &talih_pass2_dm_control;
	else
		return false;
	return path->dentry && inode == d_inode(path->dentry);
}

bool talih_pass2_apexd_entropy(struct file *file)
{
	struct inode *inode = file_inode(file);

	return talih_pass2_apexd_leader() && talih_pass2_apexd_phase == 6 &&
	       !(file->f_mode & FMODE_WRITE) && S_ISCHR(inode->i_mode) &&
	       inode->i_sb->s_magic == TMPFS_MAGIC &&
	       (inode->i_rdev == MKDEV(MEM_MAJOR, 9) || inode->i_rdev == MKDEV(MEM_MAJOR, 8));
}

static bool talih_pass2_apex_xml_active(void)
{
	return talih_pass2_apexd_leader() && READ_ONCE(talih_pass2_apex_xml_window);
}

static bool talih_pass2_apex_xml_dentry(const struct dentry *dentry)
{
	return dentry->d_parent == talih_pass2_apex_root.dentry &&
	       !strcmp(dentry->d_name.name, "apex-info-list.xml");
}

int talih_pass2_apex_xml_create(const struct dentry *dentry)
{
	if (!talih_pass2_apex_xml_active())
		return 0;
	return talih_pass2_apex_xml_dentry(dentry) ? 0 : -EROFS;
}

bool talih_pass2_apex_xml_file(const struct file *file)
{
	if (!talih_pass2_apex_xml_active() || talih_pass2_apex_xml_output.dentry ||
	    file->f_path.mnt != talih_pass2_apex_root.mnt || !S_ISREG(file_inode(file)->i_mode) ||
	    !talih_pass2_apex_xml_dentry(file->f_path.dentry) ||
	    (file->f_flags & ~(O_CREAT | O_TRUNC | O_CLOEXEC | O_LARGEFILE)) != O_WRONLY)
		return false;
	talih_pass2_apex_xml_output = file->f_path;
	path_get(&talih_pass2_apex_xml_output);
	return true;
}

static void talih_pass2_park_core(struct callback_head *work)
{
	struct talih_pass2_core_state *state;

	state = container_of(work, struct talih_pass2_core_state, park);
	if (state == talih_pass2_manager && !READ_ONCE(state->result)) {
		/* PID 1 can now acquire the old manager receipts and probe bias. */
		smp_store_release(&talih_pass2_d0.manager_parked, true);
		complete(&state->done);
		wait_for_completion(&talih_pass2_d0_release_manager);
		if (talih_pass2_d0_active())
			return;
	} else {
		complete(&state->done);
	}
	for (;;)
		wait_for_completion(&talih_pass2_core_park);
}

static void talih_pass2_finish_binder_core(unsigned int i, int result)
{
	struct talih_pass2_core_state *state = &talih_pass2_core_states[i];

	WRITE_ONCE(state->result, result);
	/* task_work_add 仅在任务已退出、不再返回用户态时失败。 */
	if (task_work_add(current, &state->park, true)) {
		WRITE_ONCE(state->result, -ESRCH);
		complete(&state->done);
	}
}

static void talih_pass2_finish_manager(int result)
{
	talih_pass2_finish_binder_core(TALIH_PASS2_MANAGER, result);
}

void talih_pass2_note_framework_mmap(const struct file *file, int result)
{
	if (talih_pass2_d0_binder_file(file))
		pr_info("TALIH_PASS2_DIAG: D0 native binder mmap pid=%d result=%d\n",
			task_pid_nr(current), result);
	else if (talih_pass2_framework_file(file))
		pr_info("TALIH_PASS2_DIAG: framework binder mmap pid=%d result=%d\n",
			task_pid_nr(current), result);
}

void talih_pass2_note_framework_ioctl(const struct file *file, unsigned int cmd,
				     const char *name, int result)
{
	int i = talih_pass2_current_binder(true);

	if (name && !strcmp(name, "binder") && talih_pass2_d0_binder_file(file)) {
		if (cmd == BINDER_VERSION || cmd == BINDER_SET_MAX_THREADS || result)
			pr_info_ratelimited("TALIH_PASS2_DIAG: D0 native binder ioctl cmd=%#x result=%d\n",
					    cmd, result);
		return;
	}
	if (i < 0 || !talih_pass2_framework_ioctl(file, cmd) || !name ||
	    strcmp(name, talih_pass2_core_images[i].binder_name))
		return;
	if (cmd != BINDER_SET_CONTEXT_MGR && cmd != BINDER_SET_CONTEXT_MGR_EXT) {
		pr_info("TALIH_PASS2_DIAG: framework binder ioctl pid=%d cmd=%#x result=%d context=%s\n",
			task_pid_nr(current), cmd, result, name);
		return;
	}
	if (!uid_eq(current_euid(), KUIDT_INIT(1000)))
		return;
	pr_info("TALIH_PASS2_DIAG: framework context manager pid=%d cmd=%#x result=%d context=%s\n",
		task_pid_nr(current), cmd, result, name);
	if (result)
		return;
	if (i == TALIH_PASS2_MANAGER)
		WRITE_ONCE(talih_pass2_manager_ctx_registered, true);
	else
		talih_pass2_finish_binder_core(i, 0);
}

void talih_pass2_note_framework_looper(const struct file *file, const char *name, int result)
{
	if (!talih_pass2_framework_looper(file) || !name || strcmp(name, "binder"))
		return;
	pr_info("TALIH_PASS2_DIAG: framework binder looper pid=%d result=%d\n",
		task_pid_nr(current), result);
	if (result)
		talih_pass2_finish_manager(result);
	else
		WRITE_ONCE(talih_pass2_manager_loop_entered, true);
}

void talih_pass2_note_apex_reap(struct task_struct *task, int status)
{
	unsigned int i;

	if (task_pid_nr(current) != 1)
		return;
	for (i = 0; i < ARRAY_SIZE(talih_pass2_core_states); i++) {
		if (task != READ_ONCE(talih_pass2_core_states[i].task))
			continue;
		pr_emerg("TALIH_PASS2_DIAG: core service %s died before task release, status=%#x\n",
			 talih_pass2_core_images[i].name, status);
		talih_pass2_stop_service(-ECHILD);
	}
	for (i = 0; i < ARRAY_SIZE(talih_pass2_bssl_state); i++) {
		struct talih_pass2_bssl_state *state = &talih_pass2_bssl_state[i];

		if (task != READ_ONCE(state->task))
			continue;
		WRITE_ONCE(state->status, status);
		WRITE_ONCE(state->reaped, true);
		pr_info("TALIH_PASS2_DIAG: PID 1 reaped boringssl %s pid=%d status=%#x\n",
			talih_pass2_bssl_images[i].path, task_pid_nr(task), status);
		return;
	}
	if (task == READ_ONCE(talih_pass2_linker_task)) {
		WRITE_ONCE(talih_pass2_linker_exit, status);
		WRITE_ONCE(talih_pass2_linker_reaped, true);
		pr_info("TALIH_PASS2_DIAG: PID 1 reaped linkerconfig pid=%d status=%#x\n",
			task_pid_nr(task), status);
		return;
	}
	if (task != READ_ONCE(talih_pass2_apexd_task))
		return;
	pr_info("TALIH_PASS2_DIAG: PID 1 reaped apexd-bootstrap pid=%d status=%#x\n",
		task_pid_nr(task), status);
	/* 只接受 XML 核验后的实际正常退出。 */
	if (!status && smp_load_acquire(&talih_pass2_apex_xml_ok))
		WRITE_ONCE(talih_pass2_apex_reaped, true);
}

bool talih_pass2_apex_tmpfs(struct inode *inode)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();

	if (talih_pass2_apex_xml_active())
		return inode == d_inode(talih_pass2_apex_root.dentry) ||
		       (talih_pass2_apex_xml_output.dentry &&
			inode == d_inode(talih_pass2_apex_xml_output.dentry));
	return worker &&
	       inode->i_sb == talih_pass2_apex_root.dentry->d_sb;
}

static bool talih_pass2_apex_ra_active(struct talih_pass2_apex_worker *worker)
{
	return worker && worker->ra_path.dentry &&
	       !worker->ra_done && !worker->avb;
}

bool talih_pass2_apex_ra_inode(const struct inode *inode)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();

	return talih_pass2_apex_ra_active(worker) && inode == d_inode(worker->ra_path.dentry);
}

bool talih_pass2_apex_ra_file(const struct file *file)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();

	return talih_pass2_apex_ra_active(worker) &&
	       path_equal(&file->f_path, &worker->ra_path) &&
	       (file->f_flags & ~(O_LARGEFILE | O_CLOEXEC)) == O_RDWR;
}

int talih_pass2_apex_ra_store(dev_t dev, bool ro, const char *buf, size_t count)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();

	if (!talih_pass2_apex_ra_active(worker) || dev != worker->dev || !ro ||
	    count != 3 || memcmp(buf, "128", 3))
		return -EPERM;
	worker->ra_done = true;
	return 0;
}

static void talih_pass2_stop_apex_cleanup(struct callback_head *work)
{
	if ((current->flags & PF_EXITING) || !current->mm) {
		talih_pass2_finish_apexd(-EIO);
		return;
	}
	talih_pass2_park_apexd(-EIO);
}

bool talih_pass2_apex_ioctl(struct inode *inode, unsigned int cmd, unsigned long arg)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();

	if (READ_ONCE(talih_pass2_apexd_phase) != 8)
		return true;
	if (!worker)
		return false;
	if (S_ISCHR(inode->i_mode))
		return cmd == LOOP_CTL_GET_FREE;
	if (inode->i_rdev != worker->dev)
		return false;
	switch (cmd) {
	case LOOP_SET_FD:
		return !worker->bound;
	case LOOP_SET_STATUS64:
		return worker->bound && !worker->geometry;
	case BLKFLSBUF:
		return worker->geometry && !worker->flushed && !arg;
	case LOOP_SET_BLOCK_SIZE:
		return worker->geometry && worker->flushed && arg == 4096;
	case LOOP_CLR_FD:
		pr_info("TALIH_PASS2_DIAG: apexd requested loop cleanup before boundary\n");
		worker->stopping = true;
		init_task_work(&worker->cleanup, talih_pass2_stop_apex_cleanup);
		if (task_work_add(current, &worker->cleanup, true))
			talih_pass2_finish_apexd(-EIO);
		return false;
	case LOOP_GET_STATUS64:
	case BLKGETSIZE64:
		return true;
	default:
		pr_info("TALIH_PASS2_DIAG: apexd loop ioctl blocked cmd=%x\n", cmd);
		return false;
	}
}

bool talih_pass2_apexd_admin_check(void)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();

	return (talih_pass2_apexd_leader() && READ_ONCE(talih_pass2_dm_admin)) ||
	       (worker &&
		(READ_ONCE(worker->admin) || READ_ONCE(worker->mount_open)));
}

int talih_pass2_apex_loop_get(int index, dev_t dev)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();

	if (!worker || index < 0 || !dev ||
	    index >= ARRAY_SIZE(talih_pass2_loop_nodes) || worker->bound ||
	    talih_pass2_loop_nodes[index] != dev ||
	    (worker->dev ? worker->dev != dev : test_and_set_bit(index, &talih_pass2_apex_devices)))
		return -ENODEV;
	worker->dev = dev;
	worker->index = index;
	pr_info("TALIH_PASS2_DIAG: apexd GET_FREE index=%d dev=%u:%u\n",
		index, MAJOR(dev), MINOR(dev));
	return index;
}
EXPORT_SYMBOL_GPL(talih_pass2_apex_loop_get);

int talih_pass2_apex_loop_file(dev_t dev, struct file *file)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();
	unsigned int i;

	if (!talih_pass2_apexd_scope())
		return 0;
	if (!worker || !dev || dev != worker->dev ||
	    worker->bound || (file->f_mode & FMODE_WRITE))
		return -EPERM;
	for (i = 0; i < ARRAY_SIZE(talih_pass2_apex_paths); i++) {
		if (path_equal(&file->f_path, &talih_pass2_apex_paths[i])) {
			if (test_and_set_bit(i, &talih_pass2_apex_packages))
				return -EBUSY;
			worker->package = i;
			return 0;
		}
	}
	pr_info("TALIH_PASS2_DIAG: apexd backing outside verified factory paths\n");
	return -EXDEV;
}
EXPORT_SYMBOL_GPL(talih_pass2_apex_loop_file);

int talih_pass2_apex_loop_geometry(dev_t dev, struct file *file,
				  const struct loop_info64 *info)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();
	unsigned int i;

	if (!talih_pass2_apexd_scope())
		return 0;
	if (!worker)
		return -EPERM;
	i = worker->package;
	if (dev != worker->dev || !worker->bound || worker->geometry ||
	    !file || !path_equal(&file->f_path, &talih_pass2_apex_paths[i]) ||
	    info->lo_offset != 4096 || info->lo_sizelimit != talih_pass2_apex_files[i].payload ||
	    info->lo_encrypt_type || info->lo_encrypt_key_size ||
	    (info->lo_flags & ~(LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR))) {
		pr_info("TALIH_PASS2_DIAG: apexd loop geometry rejected offset=%llu size=%llu flags=%x\n",
			info->lo_offset, info->lo_sizelimit, info->lo_flags);
		return -EPERM;
	}
	return 0;
}
EXPORT_SYMBOL_GPL(talih_pass2_apex_loop_geometry);

void talih_pass2_note_apex_ioctl(dev_t dev, unsigned int cmd, int result, bool ro)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();

	if (!worker || dev != worker->dev ||
	    (cmd != LOOP_SET_FD && cmd != LOOP_SET_STATUS64 && cmd != LOOP_SET_BLOCK_SIZE))
		return;
	pr_info("TALIH_PASS2_DIAG: apexd loop ioctl cmd=%x result=%d dev=%u:%u ro=%d package=%s\n",
		cmd, result, MAJOR(dev), MINOR(dev), ro,
		talih_pass2_apex_files[worker->package].file);
	if (result || !ro)
		return;
	if (cmd == LOOP_SET_FD)
		worker->bound = true;
	else if (cmd == LOOP_SET_STATUS64)
		worker->geometry = true;
	else
		worker->block_size = true;
}
EXPORT_SYMBOL_GPL(talih_pass2_note_apex_ioctl);

int talih_pass2_apex_block_capable(dev_t dev, unsigned int cmd, unsigned long arg, bool ro)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();
	bool allowed;

	if (!talih_pass2_apexd_scope())
		return 0;
	if (!worker || !dev || dev != worker->dev ||
	    cmd != BLKFLSBUF || arg || !ro || !worker->geometry ||
	    worker->flushed)
		return -EPERM;

	/* 只在已核定的只读 loop 缓存 ioctl 中执行原有权限检查。 */
	WRITE_ONCE(worker->admin, true);
	allowed = capable(CAP_SYS_ADMIN);
	WRITE_ONCE(worker->admin, false);
	return allowed ? 1 : -EACCES;
}
EXPORT_SYMBOL_GPL(talih_pass2_apex_block_capable);

int talih_pass2_check_loop(unsigned int cmd, unsigned long index)
{
	struct talih_pass2_apex_worker *worker = talih_pass2_current_apex_worker();

	if (!talih_pass2_apexd_scope())
		return 0;
	if (worker && cmd == LOOP_CTL_GET_FREE)
		return 2;
	if (!talih_pass2_apexd_leader() || talih_pass2_apexd_phase != 4 ||
	    cmd != LOOP_CTL_ADD || index >= talih_pass2_apexd_loops ||
	    (talih_pass2_loop_seen & BIT_ULL(index))) {
		pr_info("TALIH_PASS2_DIAG: apexd loop request blocked cmd=%x index=%lu\n",
			cmd, index);
		return -EPERM;
	}
	talih_pass2_loop_seen |= BIT_ULL(index);
	return 1;
}
EXPORT_SYMBOL_GPL(talih_pass2_check_loop);

void talih_pass2_note_loop(unsigned long index, int result, dev_t dev)
{
	if (!talih_pass2_apexd_leader() || talih_pass2_apexd_phase != 4)
		return;
	if (result == -EEXIST) {
		talih_pass2_loop_old++;
		talih_pass2_cold_loops[index] = dev;
	} else if (result >= 0 && (unsigned long)result == index) {
		talih_pass2_loop_new++;
	} else {
		pr_info("TALIH_PASS2_DIAG: apexd loop add index=%lu returned %d\n", index, result);
	}
}
EXPORT_SYMBOL_GPL(talih_pass2_note_loop);

int talih_pass2_dm_capable(unsigned int command)
{
	unsigned int phase = READ_ONCE(talih_pass2_apexd_phase);
	bool allowed;

	if (!talih_pass2_apexd_scope())
		return 0;
	if (!talih_pass2_apexd_leader() ||
	    !((command == DM_VERSION && (phase == 5 || phase == 6)) ||
	      (command == DM_DEV_CREATE && phase == 6 && !talih_pass2_dm_created))) {
		pr_info("TALIH_PASS2_DIAG: apexd DM command blocked cmd=%x phase=%u\n",
			command, phase);
		return -EPERM;
	}

	/* 仅对当前 ioctl 内的这一次原始 capability 检查生效。 */
	WRITE_ONCE(talih_pass2_dm_admin, true);
	allowed = capable(CAP_SYS_ADMIN);
	WRITE_ONCE(talih_pass2_dm_admin, false);
	return allowed ? 1 : -EACCES;
}
EXPORT_SYMBOL_GPL(talih_pass2_dm_capable);

int talih_pass2_check_dm_create(const struct dm_ioctl *param)
{
	if (!talih_pass2_apexd_scope())
		return 0;
	if (!talih_pass2_apexd_leader() || talih_pass2_apexd_phase != 6 ||
	    talih_pass2_dm_created || param->target_count || param->flags ||
	    param->dev || param->data_start || strcmp(param->name, talih_pass2_dm_name) ||
	    strnlen(param->uuid, sizeof(param->uuid)) != 36) {
		pr_info("TALIH_PASS2_DIAG: apexd DM create parameters rejected name=%s\n",
			param->name);
		return -EPERM;
	}
	return 0;
}
EXPORT_SYMBOL_GPL(talih_pass2_check_dm_create);

void talih_pass2_note_dm_create(const struct dm_ioctl *param)
{
	if (!talih_pass2_apexd_leader() || talih_pass2_apexd_phase != 6)
		return;
	if (!param->dev || param->target_count || param->open_count ||
	    (param->flags & (DM_ACTIVE_PRESENT_FLAG | DM_INACTIVE_PRESENT_FLAG)))
		return;
	talih_pass2_dm_count++;
	talih_pass2_dm_created = true;
	pr_info("TALIH_PASS2_DIAG: apexd DM empty device %s dev=%llu\n", param->name, param->dev);
}
EXPORT_SYMBOL_GPL(talih_pass2_note_dm_create);

static int talih_pass2_arm_apexd(struct file *file)
{
	struct mm_struct *mm = current->mm;
	unsigned long bias = 0;
	unsigned int i;
	int ret;

	if (!file)
		return -EINVAL;
	ret = talih_pass2_check_service_context(mm, "/system/bin/bootstrap/linker64",
					       "u:r:apexd:s0");
	if (ret)
		return ret;
	mmgrab(mm);
	WRITE_ONCE(talih_pass2_apexd_mm, mm);
	init_task_work(&talih_pass2_apexd_work, talih_pass2_apexd_boundary);
	for (i = 0; i < ARRAY_SIZE(talih_pass2_apexd_probes); i++) {
		struct talih_pass2_probe *probe = &talih_pass2_apexd_probes[i];

		ret = talih_pass2_arm_action_probe(mm, file_inode(file), probe);
		if (ret)
			return ret;
		if (i && bias != probe->pc - probe->offset)
			return -ENOEXEC;
		bias = probe->pc - probe->offset;
	}
	WRITE_ONCE(talih_pass2_apexd_phase, 1);
	pr_info("TALIH_PASS2_DIAG: apexd exec committed; bootstrap linker, domain and probes verified\n");
	return 0;
}
#endif

static bool talih_pass2_match_argv(struct linux_binprm *bprm,
				  const char *args, size_t size)
{
	unsigned long pos = bprm->p;

	/* 从已复制到新进程栈上的参数读取，不再访问原用户指针。 */
	while (size) {
		size_t offset = offset_in_page(pos);
		size_t count = min(size, PAGE_SIZE - offset);
		struct page *page = get_arg_page(bprm, pos, 0);
		const char *addr;
		bool match;

		if (!page)
			return false;
		addr = kmap(page);
		match = !memcmp(addr + offset, args, count);
		kunmap(page);
		put_arg_page(page);
		if (!match)
			return false;
		pos += count;
		args += count;
		size -= count;
	}
	return true;
}

static bool talih_pass2_match_args(struct linux_binprm *bprm,
				  const char *args, size_t size)
{
	return bprm->argc == 2 && !strcmp(bprm->filename, "/system/bin/init") &&
	       talih_pass2_match_argv(bprm, args, size);
}

#ifdef CONFIG_TALIH_PASS2_SECOND_STAGE_DIAG
enum talih_pass2_service {
	TALIH_PASS2_EXEC_UEVENTD = 1,
	TALIH_PASS2_EXEC_APEXD,
	TALIH_PASS2_EXEC_LINKERCONFIG,
	TALIH_PASS2_EXEC_PRNG,
	TALIH_PASS2_EXEC_BSSL32,
	TALIH_PASS2_EXEC_BSSL64,
	TALIH_PASS2_EXEC_SYSTEM_BSSL32,
	TALIH_PASS2_EXEC_SYSTEM_BSSL64,
	TALIH_PASS2_EXEC_D0_CLIENT,
	TALIH_PASS2_EXEC_CORE,
};

static int talih_pass2_try_d0_exec(struct linux_binprm *bprm)
{
	static const char argv[] = TALIH_PASS2_D0_ARGV;
	bool child;
	void *data = NULL;
	loff_t size;
	u32 crc;
	int ret;

	if (!talih_pass2_d0_active() || READ_ONCE(talih_pass2_followup_line) != TALIH_PASS2_D0_EXEC)
		return -EPERM;
	rcu_read_lock();
	child = rcu_dereference(current->real_parent) == READ_ONCE(talih_pass2_d0.parent);
	rcu_read_unlock();
	if (!child || !current->mm || current->mm == READ_ONCE(talih_pass2_second_mm))
		return -EPERM;
	/* init 原生 exec：文件名与 argv 必须逐字等于主 rc L692。 */
	if (bprm->argc != 3 || strcmp(bprm->filename, TALIH_PASS2_D0_CLIENT) ||
	    !talih_pass2_match_argv(bprm, argv, sizeof(argv))) {
		talih_pass2_d0_terminal(-EPROTO);
		return -EPERM;
	}
	if (cmpxchg(&talih_pass2_d0.client, NULL, current))
		return -EBUSY;
	get_task_struct(current);

	ret = -EXDEV;
	if (!talih_pass2_ro_erofs(&bprm->file->f_path))
		goto fail;
	ret = kernel_read_file(bprm->file, &data, &size, SZ_1M, READING_UNKNOWN);
	if (ret)
		goto fail;
	crc = crc32_le(~0U, data, size) ^ ~0U;
	vfree(data);
	pr_info("TALIH_PASS2_DIAG: D0 ELF %s bytes=%lld crc32=%08x\n", bprm->filename, size, crc);
	if (size != TALIH_PASS2_D0_ELF_SIZE || crc != TALIH_PASS2_D0_ELF_CRC) {
		ret = -EBADMSG;
		goto fail;
	}
	return TALIH_PASS2_EXEC_D0_CLIENT;
fail:
	talih_pass2_d0_terminal(ret);
	return ret;
}

static void talih_pass2_commit_d0_exec(struct file *file, bool client, int result)
{
	struct mm_struct *mm = current->mm;
	int ret;

	if (result < 0) {
		pr_info("TALIH_PASS2_DIAG: D0 native exec failed client=%d result=%d\n",
			client, result);
		talih_pass2_d0_terminal(result);
		return;
	}
	ret = talih_pass2_check_service_context(mm, "/system/bin/linker64", TALIH_PASS2_D0_DOMAIN);
	if (!ret && (!uid_eq(current_uid(), KUIDT_INIT(TALIH_PASS2_D0_UID)) ||
		     !uid_eq(current_euid(), KUIDT_INIT(TALIH_PASS2_D0_UID)) ||
		     !gid_eq(current_gid(), KGIDT_INIT(TALIH_PASS2_D0_UID)) ||
		     !gid_eq(current_egid(), KGIDT_INIT(TALIH_PASS2_D0_UID)) ||
		     !cap_isclear(current_cred()->cap_effective)))
		ret = -EACCES;
	if (!ret && (!talih_pass2_d0_active() || !file))
		ret = -ECANCELED;
	if (!ret)
		ret = talih_pass2_arm_d0_client(file_inode(file), mm);
	if (ret) {
		pr_info("TALIH_PASS2_DIAG: D0 exec commit rejected client=%d result=%d\n",
			client, ret);
		talih_pass2_d0_terminal(ret);
		do_exit(127 << 8);
	}
	pr_info("TALIH_PASS2_DIAG: D0 native exec committed pid=%d domain=vdc uid=%d\n",
		task_pid_nr(current), TALIH_PASS2_D0_UID);
}

static int talih_pass2_try_core_exec(struct linux_binprm *bprm)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(talih_pass2_core_images); i++) {
		const struct talih_pass2_core_image *image = &talih_pass2_core_images[i];
		struct talih_pass2_core_state *state = &talih_pass2_core_states[i];
		const char *argv = image->argv ?: image->path;
		size_t argv_size = image->argv_size ?: strlen(argv) + 1;
		u32 magic = image->fs_magic ?: 0xe0f5e1e2;
		void *contents = NULL;
		loff_t size;
		u32 crc;
		int ret;

		/* 与 PID 1 的原生 start 窗口发布配对。 */
		if (!smp_load_acquire(&state->enabled) ||
		    READ_ONCE(talih_pass2_followup_line) != image->line ||
		    bprm->argc != (image->argv ? 2 : 1) || strcmp(bprm->filename, image->path) ||
		    !talih_pass2_match_argv(bprm, argv, argv_size) ||
		    cmpxchg(&state->task, NULL, current))
			continue;
		get_task_struct(current);
		if (!__mnt_is_readonly(bprm->file->f_path.mnt) ||
		    file_inode(bprm->file)->i_sb->s_magic != magic)
			return -EXDEV;
		ret = kernel_read_file(bprm->file, &contents, &size, SZ_1M, READING_UNKNOWN);
		if (ret)
			return ret;
		crc = crc32_le(~0U, contents, size) ^ ~0U;
		vfree(contents);
		pr_info("TALIH_PASS2_DIAG: core ELF %s bytes=%lld crc32=%08x\n",
			image->path, size, crc);
		return size == image->size && crc == image->crc ? TALIH_PASS2_EXEC_CORE + i :
		       -EBADMSG;
	}
	return 0;
}

static int talih_pass2_pin_core_binder(unsigned int i)
{
	const struct path *expected = &talih_pass2_binder_nodes[i];
	const char *name = talih_pass2_core_images[i].binder_name;
	struct path path, node;
	char alias[32];
	int ret;

	if (!expected->dentry)
		return -ENODEV;
	snprintf(alias, sizeof(alias), "/dev/%s", name);
	ret = kern_path(alias, LOOKUP_FOLLOW, &path);
	if (ret)
		goto out;
	snprintf(alias, sizeof(alias), "/dev/binderfs/%s", name);
	ret = kern_path(alias, LOOKUP_FOLLOW, &node);
	if (ret)
		goto put_path;
	if (!path_equal(&node, &path) || path.dentry != expected->dentry ||
	    path.mnt->mnt_sb != expected->mnt->mnt_sb ||
	    path.mnt->mnt_root != expected->mnt->mnt_root)
		ret = -EXDEV;
	path_put(&node);
	if (ret)
		goto put_path;
	talih_pass2_core_states[i].binder = path;
	pr_info("TALIH_PASS2_DIAG: framework binder view same_mount=%d result=0 context=%s\n",
		path.mnt == expected->mnt, name);
	return 0;

put_path:
	path_put(&path);
out:
	pr_info("TALIH_PASS2_DIAG: framework binder view result=%d context=%s\n", ret, name);
	return ret;
}

static int talih_pass2_pin_core_access(unsigned int i)
{
	struct path path;
	int ret;

	ret = kern_path("/sys/fs/selinux/access", 0, &path);
	if (ret)
		return ret;
	if (!S_ISREG(d_inode(path.dentry)->i_mode) ||
	    path.dentry->d_sb != talih_pass2_service_create.dentry->d_sb ||
	    path.dentry->d_parent != path.mnt->mnt_root ||
	    path.mnt->mnt_root != path.dentry->d_sb->s_root) {
		path_put(&path);
		return -EXDEV;
	}
	talih_pass2_core_states[i].access = path;
	return 0;
}

static int talih_pass2_pin_manager_property(void)
{
	struct path path;
	int ret = kern_path(talih_pass2_property_socket_name, 0, &path);

	if (ret)
		return ret;
	if (!S_ISSOCK(d_backing_inode(path.dentry)->i_mode) ||
	    path.dentry->d_sb->s_magic != TMPFS_MAGIC) {
		path_put(&path);
		return -EXDEV;
	}
	talih_pass2_manager->property = path;
	return 0;
}

static void talih_pass2_commit_core(unsigned int i, int ret)
{
	struct talih_pass2_core_state *state = &talih_pass2_core_states[i];
	const struct talih_pass2_core_image *image = &talih_pass2_core_images[i];

	if (ret >= 0)
		ret = talih_pass2_check_service_context(current->mm, image->interpreter,
							image->domain);
	if (!ret && image->binder_name) {
		ret = talih_pass2_pin_core_access(i);
		pr_info("TALIH_PASS2_DIAG: framework access view result=%d service=%s\n",
			ret, image->name);
		if (!ret) {
			ret = talih_pass2_pin_core_binder(i);
			if (ret)
				path_put(&state->access);
		}
	}
	if (!ret && i == TALIH_PASS2_MANAGER) {
		int property = talih_pass2_pin_manager_property();

		pr_info("TALIH_PASS2_DIAG: framework property socket view result=%d\n", property);
		talih_pass2_report_config_view(true);
		ret = talih_pass2_arm_manager(current->mm);
	} else if (!ret && image->binder_name) {
		mmgrab(current->mm);
		WRITE_ONCE(state->mm, current->mm);
	}
	if (!ret) {
		WRITE_ONCE(state->committed, true);
		pr_info("TALIH_PASS2_DIAG: core service %s exec committed pid=%d\n",
			image->name, task_pid_nr(current));
		if (image->binder_name)
			return;
	}
	WRITE_ONCE(state->result, ret);
	complete(&state->done);
	for (;;)
		wait_for_completion(&talih_pass2_core_park);
}

static void talih_pass2_verify_apexd(struct file *file)
{
	struct inode *inode = file_inode(file);
	void *image = NULL;
	loff_t size;
	u32 crc;
	int ret;

	if (inode->i_sb->s_magic != 0xe0f5e1e2 || !S_ISREG(inode->i_mode))
		talih_pass2_park_apexd(-EXDEV);
	ret = kernel_read_file(file, &image, &size, SZ_2M, READING_UNKNOWN);
	if (ret)
		talih_pass2_park_apexd(ret);
	crc = crc32_le(~0U, image, size) ^ ~0U;
	vfree(image);
	pr_info("TALIH_PASS2_DIAG: EROFS apexd size=%lld crc32=%08x\n", size, crc);
	if (size != 1045328 || crc != 0x3651df37)
		talih_pass2_park_apexd(-EBADMSG);
}

static int talih_pass2_verify_linker_elf(struct file *file)
{
	void *image = NULL;
	loff_t size;
	u32 crc;
	int ret;

	if (!path_equal(&file->f_path, &talih_pass2_linker_exe))
		return -EXDEV;
	ret = kernel_read_file(file, &image, &size, SZ_512K, READING_UNKNOWN);
	if (ret)
		return ret;
	crc = crc32_le(~0U, image, size) ^ ~0U;
	vfree(image);
	pr_info("TALIH_PASS2_DIAG: runtime linkerconfig ELF bytes=%lld crc32=%08x\n", size, crc);
	return size == 340008 && crc == 0x3d777e15 ? 0 : -EBADMSG;
}

static int talih_pass2_verify_prng_elf(struct file *file)
{
	struct path path;
	void *image = NULL;
	loff_t size;
	u32 crc;
	int ret;

	ret = kern_path(TALIH_PASS2_PRNG_PATH, LOOKUP_FOLLOW, &path);
	if (ret)
		return ret;
	if (!path_equal(&file->f_path, &path) || !S_ISREG(file_inode(file)->i_mode) ||
	    !__mnt_is_readonly(path.mnt))
		ret = -EXDEV;
	path_put(&path);
	if (ret)
		return ret;
	ret = kernel_read_file(file, &image, &size, SZ_256K, READING_UNKNOWN);
	if (ret)
		return ret;
	crc = crc32_le(~0U, image, size) ^ ~0U;
	vfree(image);
	pr_info("TALIH_PASS2_DIAG: prng_seeder ELF bytes=%lld crc32=%08x\n", size, crc);
	return size == 154312 && crc == 0x8e2d2639 ? 0 : -EBADMSG;
}

static int talih_pass2_verify_bssl_elf(struct file *file,
				       const struct talih_pass2_bssl_image *image)
{
	struct path path;
	void *contents = NULL;
	loff_t size;
	u32 crc;
	int ret;

	if (!image->size || !image->domain || !image->interpreter)
		return -EPERM;
	ret = kern_path(image->path, LOOKUP_FOLLOW, &path);
	if (ret)
		return ret;
	if (!path_equal(&file->f_path, &path) || !S_ISREG(file_inode(file)->i_mode) ||
	    !__mnt_is_readonly(path.mnt))
		ret = -EXDEV;
	path_put(&path);
	if (ret)
		return ret;
	ret = kernel_read_file(file, &contents, &size, SZ_2M, READING_UNKNOWN);
	if (ret)
		return ret;
	crc = crc32_le(~0U, contents, size) ^ ~0U;
	vfree(contents);
	pr_info("TALIH_PASS2_DIAG: boringssl ELF %s bytes=%lld crc32=%08x\n",
		image->path, size, crc);
	return size == image->size && crc == image->crc ? 0 : -EBADMSG;
}

static int talih_pass2_try_bssl_exec(struct linux_binprm *bprm)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(talih_pass2_bssl_images); i++) {
		const struct talih_pass2_bssl_image *image = &talih_pass2_bssl_images[i];
		struct talih_pass2_bssl_state *state = &talih_pass2_bssl_state[i];
		int ret;

		/* 与 PID 1 发布的临时目录和此架构的自测入口配对。 */
		if (!smp_load_acquire(&state->enabled) || bprm->argc != 1 ||
		    strcmp(bprm->filename, image->path) ||
		    !talih_pass2_match_argv(bprm, image->path, strlen(image->path) + 1) ||
		    cmpxchg(&state->task, NULL, current))
			continue;
		get_task_struct(current);
		ret = talih_pass2_verify_bssl_elf(bprm->file, image);
		return ret ? ret : TALIH_PASS2_EXEC_BSSL32 + i;
	}
	return 0;
}

static int talih_pass2_check_service_exec(struct linux_binprm *bprm)
{
	static const char ueventd[] = "/system/bin/ueventd";
	static const char linker[] = TALIH_PASS2_LINKERCONFIG "\0--target\0/linkerconfig";
	static const char apexd[] = "/system/bin/apexd\0--bootstrap";
	bool child;

	if (talih_pass2_current_binder(false) >= 0 || talih_pass2_framework_worker())
		return -EPERM;
	if (talih_pass2_d0_client_task() || talih_pass2_d0_active())
		return talih_pass2_try_d0_exec(bprm);
	if (!talih_pass2_service_window())
		return 0;

	rcu_read_lock();
	child = task_tgid_nr(rcu_dereference(current->real_parent)) == 1;
	rcu_read_unlock();

	if (child && current->mm && current->mm != talih_pass2_second_mm) {
		int ret = talih_pass2_try_core_exec(bprm);

		if (ret)
			return ret;
		ret = talih_pass2_try_bssl_exec(bprm);
		if (ret)
			return ret;
		/* 与 PID 1 固定的 RNG 路径发布配对。 */
		if (smp_load_acquire(&talih_pass2_prng_enabled) &&
		    !strcmp(bprm->filename, TALIH_PASS2_PRNG_PATH) && bprm->argc == 1 &&
		    talih_pass2_match_argv(bprm, TALIH_PASS2_PRNG_PATH,
					   sizeof(TALIH_PASS2_PRNG_PATH)) &&
		    !cmpxchg(&talih_pass2_prng_task, NULL, current)) {
			int ret;

			get_task_struct(current);
			ret = talih_pass2_verify_prng_elf(bprm->file);
			return ret ? ret : TALIH_PASS2_EXEC_PRNG;
		}
		/* 与 PID 1 在 L104 核准的路径和参数发布配对。 */
		if (smp_load_acquire(&talih_pass2_linker_enabled) &&
		    !strcmp(bprm->filename, TALIH_PASS2_LINKERCONFIG) && bprm->argc == 3 &&
		    talih_pass2_match_argv(bprm, linker, sizeof(linker)) &&
		    !test_and_set_bit(0, &talih_pass2_linker_claimed)) {
			int ret;

			get_task_struct(current);
			WRITE_ONCE(talih_pass2_linker_task, current);
			ret = talih_pass2_verify_linker_elf(bprm->file);
			if (ret)
				return ret;
			return TALIH_PASS2_EXEC_LINKERCONFIG;
		}
		/* 与 PID 1 核准 L103 的发布配对。 */
		if (smp_load_acquire(&talih_pass2_apexd_enabled) &&
		    !strcmp(bprm->filename, "/system/bin/apexd") && bprm->argc == 2 &&
		    talih_pass2_match_argv(bprm, apexd, sizeof(apexd)) &&
		    !cmpxchg(&talih_pass2_apexd_task, NULL, current)) {
			get_task_struct(current);
			talih_pass2_verify_apexd(bprm->file);
			return TALIH_PASS2_EXEC_APEXD;
		}
		if (file_inode(bprm->file) == talih_pass2_init_inode && bprm->argc == 1 &&
		    !strcmp(bprm->filename, ueventd) &&
		    talih_pass2_match_argv(bprm, ueventd, sizeof(ueventd)) &&
		    !cmpxchg(&talih_pass2_ueventd_task, NULL, current)) {
			get_task_struct(current);
			return TALIH_PASS2_EXEC_UEVENTD;
		}
	}

	pr_warn_once("TALIH_PASS2_DIAG: unapproved exec blocked during early-init services\n");
	/* R70：fs 阶段按方案 A 拒绝的 exec 逐条留回执，并计入拒绝计数。 */
	atomic_inc(&talih_pass2_fs_denied_execs);
	pr_info("TALIH_PASS2_DIAG: fs stage exec denied path=%s argc=%d pid=%d denied_execs=%d\n",
		bprm->filename, bprm->argc, task_pid_nr(current),
		atomic_read(&talih_pass2_fs_denied_execs));
	return -EPERM;
}
#endif

static bool talih_pass2_check_selinux_stage(struct linux_binprm *bprm)
{
	static const char setup[] = "/system/bin/init\0selinux_setup";
	static const char next[] = "/system/bin/init\0second_stage";

	if (talih_pass2_selinux_entered) {
		if (talih_pass2_match_args(bprm, next, sizeof(next))) {
#ifdef CONFIG_TALIH_PASS2_SECOND_STAGE_DIAG
			if (talih_pass2_policy_loaded &&
			    !talih_pass2_second_attempted) {
				talih_pass2_second_attempted = true;
				return true;
			}
#endif
			pr_emerg("TALIH_PASS2_DIAG: second_stage blocked before exec\n");
		} else {
			pr_emerg("TALIH_PASS2_DIAG: unexpected PID 1 exec blocked\n");
		}
		talih_pass2_stop(-ECANCELED);
	}
	if (!talih_pass2_match_args(bprm, setup, sizeof(setup)))
		talih_pass2_stop(-EINVAL);
	return false;
}

static unsigned int talih_pass2_recovery_stage;

static bool talih_pass2_is_recovery(void)
{
	return get_boot_mode() == RECOVERY_BOOT &&
	       !strstr(saved_command_line, "androidboot.force_normal_boot=");
}

static void talih_pass2_check_recovery_stage(struct linux_binprm *bprm)
{
	static const char setup[] = "/system/bin/init\0selinux_setup";
	static const char next[] = "/system/bin/init\0second_stage";
	struct file *exe;
	bool same_path;

	if (talih_pass2_recovery_stage == 0) {
		if (!talih_pass2_match_args(bprm, setup, sizeof(setup)))
			talih_pass2_stop(-EINVAL);
	} else if (talih_pass2_recovery_stage == 1) {
		if (!talih_pass2_match_args(bprm, next, sizeof(next)))
			talih_pass2_stop(-EINVAL);
	} else {
		talih_pass2_stop(-ECANCELED);
	}

	/* /init 和这两次恢复态交棒必须解析到同一个 ramdisk 文件。 */
	exe = get_mm_exe_file(current->mm);
	if (!exe)
		talih_pass2_stop(-ENOENT);
	same_path = path_equal(&exe->f_path, &bprm->file->f_path);
	fput(exe);
	if (!same_path)
		talih_pass2_stop(-EXDEV);
}
#endif

static int exec_binprm(struct linux_binprm *bprm)
{
	pid_t old_pid, old_vpid;
	int ret;
#ifdef CONFIG_TALIH_PASS2_BOOT_DIAG
	bool stop_before_userspace = task_pid_nr(current) == 1 && current->mm;
	bool recovery = false;
#ifdef CONFIG_TALIH_PASS2_SELINUX_DIAG
	bool second_stage = false;
#endif
#ifdef CONFIG_TALIH_PASS2_SECOND_STAGE_DIAG
	int service_exec = talih_pass2_check_service_exec(bprm);

	if (service_exec < 0)
		return service_exec;
#endif

	if (stop_before_userspace) {
#ifdef CONFIG_TALIH_PASS2_SELINUX_DIAG
		recovery = talih_pass2_is_recovery();
		if (recovery)
			talih_pass2_check_recovery_stage(bprm);
		else
			second_stage = talih_pass2_check_selinux_stage(bprm);
#endif
		ret = talih_pass2_read_init(bprm, recovery);
		if (ret)
			talih_pass2_stop(ret);
	}
#endif

	/* Need to fetch pid before load_binary changes it */
	old_pid = current->pid;
	rcu_read_lock();
	old_vpid = task_pid_nr_ns(current, task_active_pid_ns(current->parent));
	rcu_read_unlock();

	ret = search_binary_handler(bprm);
#ifdef CONFIG_TALIH_PASS2_SECOND_STAGE_DIAG
	if (service_exec >= TALIH_PASS2_EXEC_CORE) {
		talih_pass2_commit_core(service_exec - TALIH_PASS2_EXEC_CORE, ret);
	} else if (service_exec == TALIH_PASS2_EXEC_D0_CLIENT) {
		talih_pass2_commit_d0_exec(bprm->file, true, ret);
	} else if (service_exec >= TALIH_PASS2_EXEC_BSSL32 &&
		   service_exec <= TALIH_PASS2_EXEC_SYSTEM_BSSL64) {
		unsigned int i = service_exec - TALIH_PASS2_EXEC_BSSL32;
		const struct talih_pass2_bssl_image *image = &talih_pass2_bssl_images[i];

		if (ret >= 0) {
			ret = talih_pass2_check_service_context(current->mm, image->interpreter,
							image->domain);
			if (!ret && i >= TALIH_PASS2_BSSL_SYSTEM_FIRST &&
			    (from_kuid(&init_user_ns, current_uid()) != 9999 ||
			     from_kuid(&init_user_ns, current_euid()) != 9999 ||
			     !cap_isclear(current_cred()->cap_effective)))
				ret = -EACCES;
			if (ret) {
				pr_info("TALIH_PASS2_DIAG: boringssl context %s rejected: %d\n",
					image->path, ret);
				do_exit(127 << 8);
			}
			WRITE_ONCE(talih_pass2_bssl_state[i].committed, true);
			pr_info("TALIH_PASS2_DIAG: boringssl %s exec committed pid=%d\n",
				image->path, task_pid_nr(current));
		} else {
			pr_info("TALIH_PASS2_DIAG: boringssl %s exec failed: %d\n",
				image->path, ret);
		}
	} else if (service_exec == TALIH_PASS2_EXEC_PRNG) {
		if (ret >= 0) {
			ret = talih_pass2_check_service_context(current->mm,
							"/apex/com.android.runtime/bin/linker64",
							"u:r:prng_seeder:s0");
			if (ret) {
				pr_info("TALIH_PASS2_DIAG: prng_seeder context rejected: %d\n",
					ret);
				do_exit(127 << 8);
			}
			pr_info("TALIH_PASS2_DIAG: prng_seeder exec committed\n");
			complete(&talih_pass2_prng_exec);
		}
	} else if (service_exec == TALIH_PASS2_EXEC_LINKERCONFIG) {
		if (ret >= 0) {
			ret = talih_pass2_check_service_context(current->mm,
							"/apex/com.android.runtime/bin/linker64",
							"u:r:linkerconfig:s0");
			if (ret) {
				pr_info("TALIH_PASS2_DIAG: linkerconfig context rejected: %d\n",
					ret);
				do_exit(127 << 8);
			}
			WRITE_ONCE(talih_pass2_linker_committed, true);
			pr_info("TALIH_PASS2_DIAG: runtime linkerconfig exec committed\n");
		}
	} else if (service_exec == TALIH_PASS2_EXEC_APEXD) {
		if (ret >= 0)
			ret = talih_pass2_arm_apexd(bprm->file);
		if (ret < 0) {
			pr_emerg("TALIH_PASS2_DIAG: apexd exec or probe setup failed: %d\n", ret);
			talih_pass2_park_apexd(ret);
		}
	} else if (service_exec == TALIH_PASS2_EXEC_UEVENTD) {
		if (ret >= 0)
			ret = talih_pass2_arm_ueventd(bprm->file);
		if (ret < 0) {
			pr_emerg("TALIH_PASS2_DIAG: ueventd exec or probe setup failed: %d\n",
				 ret);
			talih_pass2_ueventd_result = ret;
			complete(&talih_pass2_ueventd_done);
			/* 即使新 mm 已提交，也不得进入未布防的用户态。 */
			for (;;)
				wait_for_completion(&talih_pass2_ueventd_parked);
		}
	}
#endif
#ifdef CONFIG_TALIH_PASS2_BOOT_DIAG
	if (stop_before_userspace) {
#ifdef CONFIG_TALIH_PASS2_SELINUX_DIAG
		if (ret < 0)
			talih_pass2_stop(ret);
		if (recovery) {
			talih_pass2_recovery_stage++;
			pr_info("TALIH_PASS2_DIAG: entering recovery %s\n",
				talih_pass2_recovery_stage == 1 ? "selinux_setup" :
				"second_stage");
		} else if (second_stage) {
#ifdef CONFIG_TALIH_PASS2_SECOND_STAGE_DIAG
			ret = talih_pass2_arm_second_stage(bprm->file);
			if (ret) {
				pr_emerg("TALIH_PASS2_DIAG: cgroup probes not armed\n");
				talih_pass2_stop(ret);
			}
#else
			talih_pass2_stop(-EOPNOTSUPP);
#endif
		} else {
			talih_pass2_selinux_entered = true;
			pr_info("TALIH_PASS2_DIAG: entering selinux_setup\n");
		}
#else
		talih_pass2_stop(ret);
#endif
	}
#endif
	if (ret >= 0) {
		audit_bprm(bprm);
		trace_sched_process_exec(current, old_pid, bprm);
		ptrace_event(PTRACE_EVENT_EXEC, old_vpid);
		proc_exec_connector(current);
	}

	return ret;
}

/*
 * sys_execve() executes a new program.
 */
static int do_execveat_common(int fd, struct filename *filename,
			      struct user_arg_ptr argv,
			      struct user_arg_ptr envp,
			      int flags)
{
	char *pathbuf = NULL;
	struct linux_binprm *bprm;
	struct file *file;
	struct files_struct *displaced;
	int retval;

	if (IS_ERR(filename))
		return PTR_ERR(filename);

#ifdef CONFIG_KSU_SUSFS
	/* Mark user app processes (uid >= 10000) for SUSFS hiding paths.
	 * Zygote spawns apps with uid already set before exec, so this
	 * covers every app process incl. isolated ones. */
	if (unlikely(current_uid().val >= 10000))
		current->susfs_task_state |= TASK_STRUCT_NON_ROOT_USER_APP_PROC;
#endif

	/*
	 * We move the actual failure in case of RLIMIT_NPROC excess from
	 * set*uid() to execve() because too many poorly written programs
	 * don't check setuid() return code.  Here we additionally recheck
	 * whether NPROC limit is still exceeded.
	 */
	if ((current->flags & PF_NPROC_EXCEEDED) &&
	    atomic_read(&current_user()->processes) > rlimit(RLIMIT_NPROC)) {
		retval = -EAGAIN;
		goto out_ret;
	}

	/* We're below the limit (still or again), so we don't want to make
	 * further execve() calls fail. */
	current->flags &= ~PF_NPROC_EXCEEDED;

	retval = unshare_files(&displaced);
	if (retval)
		goto out_ret;

	retval = -ENOMEM;
	bprm = kzalloc(sizeof(*bprm), GFP_KERNEL);
	if (!bprm)
		goto out_files;

	retval = prepare_bprm_creds(bprm);
	if (retval)
		goto out_free;

	check_unsafe_exec(bprm);
	current->in_execve = 1;

	file = do_open_execat(fd, filename, flags);
	retval = PTR_ERR(file);
	if (IS_ERR(file))
		goto out_unmark;

	sched_exec();

	bprm->file = file;
	if (fd == AT_FDCWD || filename->name[0] == '/') {
		bprm->filename = filename->name;
	} else {
		if (filename->name[0] == '\0')
			pathbuf = kasprintf(GFP_KERNEL, "/dev/fd/%d", fd);
		else
			pathbuf = kasprintf(GFP_KERNEL, "/dev/fd/%d/%s",
					    fd, filename->name);
		if (!pathbuf) {
			retval = -ENOMEM;
			goto out_unmark;
		}
		/*
		 * Record that a name derived from an O_CLOEXEC fd will be
		 * inaccessible after exec. Relies on having exclusive access to
		 * current->files (due to unshare_files above).
		 */
		if (close_on_exec(fd, rcu_dereference_raw(current->files->fdt)))
			bprm->interp_flags |= BINPRM_FLAGS_PATH_INACCESSIBLE;
		bprm->filename = pathbuf;
	}
	bprm->interp = bprm->filename;

	retval = bprm_mm_init(bprm);
	if (retval)
		goto out_unmark;

	bprm->argc = count(argv, MAX_ARG_STRINGS);
	if ((retval = bprm->argc) < 0)
		goto out;

	bprm->envc = count(envp, MAX_ARG_STRINGS);
	if ((retval = bprm->envc) < 0)
		goto out;

	retval = prepare_binprm(bprm);
	if (retval < 0)
		goto out;

	retval = copy_strings_kernel(1, &bprm->filename, bprm);
	if (retval < 0)
		goto out;

	bprm->exec = bprm->p;
	retval = copy_strings(bprm->envc, envp, bprm);
	if (retval < 0)
		goto out;

	retval = copy_strings(bprm->argc, argv, bprm);
	if (retval < 0)
		goto out;

	retval = exec_binprm(bprm);
	if (retval < 0)
		goto out;

	/* execve succeeded */
	current->fs->in_exec = 0;
	current->in_execve = 0;
	membarrier_execve(current);
	acct_update_integrals(current);
	task_numa_free(current, false);
	free_bprm(bprm);
	kfree(pathbuf);
	putname(filename);
	if (displaced)
		put_files_struct(displaced);
	return retval;

out:
	if (bprm->mm) {
		acct_arg_size(bprm, 0);
		mmput(bprm->mm);
	}

out_unmark:
	current->fs->in_exec = 0;
	current->in_execve = 0;

out_free:
	free_bprm(bprm);
	kfree(pathbuf);

out_files:
	if (displaced)
		reset_files_struct(displaced);
out_ret:
	putname(filename);
	return retval;
}

int do_execve(struct filename *filename,
	const char __user *const __user *__argv,
	const char __user *const __user *__envp)
{
	struct user_arg_ptr argv = { .ptr.native = __argv };
	struct user_arg_ptr envp = { .ptr.native = __envp };
#ifdef CONFIG_KSU_MANUAL_HOOK
	ksu_handle_execveat((int *)AT_FDCWD, &filename, &argv, &envp, 0);
#endif
	return do_execveat_common(AT_FDCWD, filename, argv, envp, 0);
}

int do_execveat(int fd, struct filename *filename,
		const char __user *const __user *__argv,
		const char __user *const __user *__envp,
		int flags)
{
	struct user_arg_ptr argv = { .ptr.native = __argv };
	struct user_arg_ptr envp = { .ptr.native = __envp };

	return do_execveat_common(fd, filename, argv, envp, flags);
}

#ifdef CONFIG_COMPAT
static int compat_do_execve(struct filename *filename,
	const compat_uptr_t __user *__argv,
	const compat_uptr_t __user *__envp)
{
	struct user_arg_ptr argv = {
		.is_compat = true,
		.ptr.compat = __argv,
	};
	struct user_arg_ptr envp = {
		.is_compat = true,
		.ptr.compat = __envp,
	};
	return do_execveat_common(AT_FDCWD, filename, argv, envp, 0);
}

static int compat_do_execveat(int fd, struct filename *filename,
			      const compat_uptr_t __user *__argv,
			      const compat_uptr_t __user *__envp,
			      int flags)
{
	struct user_arg_ptr argv = {
		.is_compat = true,
		.ptr.compat = __argv,
	};
	struct user_arg_ptr envp = {
		.is_compat = true,
		.ptr.compat = __envp,
	};
	return do_execveat_common(fd, filename, argv, envp, flags);
}
#endif

void set_binfmt(struct linux_binfmt *new)
{
	struct mm_struct *mm = current->mm;

	if (mm->binfmt)
		module_put(mm->binfmt->module);

	mm->binfmt = new;
	if (new)
		__module_get(new->module);
}
EXPORT_SYMBOL(set_binfmt);

/*
 * set_dumpable stores three-value SUID_DUMP_* into mm->flags.
 */
void set_dumpable(struct mm_struct *mm, int value)
{
	unsigned long old, new;

	if (WARN_ON((unsigned)value > SUID_DUMP_ROOT))
		return;

	do {
		old = ACCESS_ONCE(mm->flags);
		new = (old & ~MMF_DUMPABLE_MASK) | value;
	} while (cmpxchg(&mm->flags, old, new) != old);
}

SYSCALL_DEFINE3(execve,
		const char __user *, filename,
		const char __user *const __user *, argv,
		const char __user *const __user *, envp)
{
	return do_execve(getname(filename), argv, envp);
}

SYSCALL_DEFINE5(execveat,
		int, fd, const char __user *, filename,
		const char __user *const __user *, argv,
		const char __user *const __user *, envp,
		int, flags)
{
	int lookup_flags = (flags & AT_EMPTY_PATH) ? LOOKUP_EMPTY : 0;

	return do_execveat(fd,
			   getname_flags(filename, lookup_flags, NULL),
			   argv, envp, flags);
}

#ifdef CONFIG_COMPAT
COMPAT_SYSCALL_DEFINE3(execve, const char __user *, filename,
	const compat_uptr_t __user *, argv,
	const compat_uptr_t __user *, envp)
{
	return compat_do_execve(getname(filename), argv, envp);
}

COMPAT_SYSCALL_DEFINE5(execveat, int, fd,
		       const char __user *, filename,
		       const compat_uptr_t __user *, argv,
		       const compat_uptr_t __user *, envp,
		       int,  flags)
{
	int lookup_flags = (flags & AT_EMPTY_PATH) ? LOOKUP_EMPTY : 0;

	return compat_do_execveat(fd,
				  getname_flags(filename, lookup_flags, NULL),
				  argv, envp, flags);
}
#endif
