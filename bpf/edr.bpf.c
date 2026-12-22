// SPDX-License-Identifier: MIT OR GPL-2.0-only
// Kernel side: reports process fork, exec and exit, files opened for writing,
// renamed or linked, reads of credential files, deleted logs, setuid programs,
// links, processes that look into others, raw sockets and outgoing connections through
// one ring buffer.
#include <linux/bpf.h>
#include <stdbool.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

// Only the kernel fields used here. CO-RE finds the real offsets at load time,
// so the same object file works on other kernels that have BTF.
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct kernfs_node { const char *name; };
struct cgroup_subsys_state { struct cgroup_subsys_state *parent; };
struct cgroup { struct cgroup_subsys_state self; struct kernfs_node *kn; };
struct css_set { struct cgroup *dfl_cgrp; };
typedef struct { int counter; } atomic_t;
struct signal_struct { atomic_t live; };
struct qstr { const unsigned char *name; };
struct inode;
struct dentry { struct dentry *d_parent; struct qstr d_name; struct inode *d_inode; };
struct vfsmount { struct dentry *mnt_root; int mnt_flags; };
struct mount { struct mount *mnt_parent; struct dentry *mnt_mountpoint; struct vfsmount mnt; void *mnt_ns; };
struct path { struct vfsmount *mnt; struct dentry *dentry; };
struct fs_struct { struct path root, pwd; };
struct super_block { unsigned int s_dev; };
struct inode { unsigned short i_mode; unsigned long i_ino; unsigned int i_nlink; struct super_block *i_sb; };
struct file { struct path f_path; unsigned int f_mode, f_flags; struct inode *f_inode; };
struct socket { short type; };
struct mm_struct { unsigned long arg_start, arg_end; struct file *exe_file; };
typedef struct { unsigned int val; } kuid_t;
struct cred { kuid_t uid; };
struct task_struct {
	int pid, tgid, exit_code;
	__u64 start_boottime;
	struct task_struct *real_parent;
	struct mm_struct *mm;
	struct css_set *cgroups;
	struct signal_struct *signal;
	const struct cred *cred;
	struct fs_struct *fs;
	struct task_struct *group_leader;
};
struct linux_binprm { const char *filename, *interp; struct file *file; };
struct seq_file;
struct bpf_iter_meta { struct seq_file *seq; };
struct bpf_iter__task { struct bpf_iter_meta *meta; struct task_struct *task; };
#pragma clang attribute pop

#define ARGS_MAX 2048
#define PATH_MAX_LEN 1024
#define NAME_MAX_LEN 256
#define TOO_LONG 0xffffffff
enum { EV_FORK = 1, EV_EXEC = 2, EV_EXIT = 3, EV_RUNNING = 4, EV_FILE = 5, EV_CONNECT = 6, EV_RENAME = 7, EV_READ = 8,
       EV_DELETE = 9, EV_CHMOD = 10, EV_TRACE = 11, EV_SOCKET = 12, EV_TRUNCATE = 13, EV_SYMLINK = 14, EV_OPEN = 15 };
enum { LOST_PROCESS, LOST_FILE, LOST_CONNECT, LOST_KINDS };
enum { FILE_CREATED = 1, FILE_READ = 2, FILE_EMPTIED = 4, FILE_WRITE = 8 };
enum { NAME_READ = 1, NAME_DELETE = 2 }; // what is reported for a watched name

// Kernel constants that are not in BTF.
#define FMODE_READ 0x1
#define FMODE_WRITE 0x2
#define FMODE_CREATED 0x100000
#define MNT_NS_INTERNAL ((void *)-22L)
#define S_IFMT 0170000
#define S_IFREG 0100000
#define S_ISUID 04000
#define S_ISGID 02000
#define S_IXGRP 00010
#define O_TRUNC 01000
#define PTRACE_MODE_ATTACH 2
#define RENAME_EXCHANGE 2
#define AF_INET 2
#define AF_INET6 10
#define AF_PACKET 17
#define SOCK_RAW 3
#define SOCK_PACKET 10

// Layout is shared with events.go. Paths marked "names" hold the folder names from
// the file up to the root, each ending in 0; their length is TOO_LONG if they did not fit.
struct hdr {
	__u32 type, pid;
	__u32 ppid; // exit: the exit code, with the signal in the low 7 bits
	__u32 uid;
	__u64 time;  // since boot, in nanoseconds
	__u64 start; // fork, exec and running: when the process was created. Unique together with pid.
};
struct exec_event {
	struct hdr h;
	__u32 args_total; // real length; larger than ARGS_MAX means truncated
	__u32 args_len;
	__u64 ino; // the program file (for a script: its interpreter)
	__u32 dev;
	__u32 unlinked; // the program file has no name on any disk
	__u32 cwd_len, exe_len; // exe_len is 0 if interp names the program
	char cgroup[96];
	char file[256];
	char interp[256];
	char cwd[PATH_MAX_LEN + NAME_MAX_LEN]; // names
	char args[ARGS_MAX];
	char exe[PATH_MAX_LEN + NAME_MAX_LEN]; // names: the program file, if interp does not say which one it is
};
struct file_event {
	struct hdr h;
	__u64 ino;
	__u32 dev, flags;
	char path[512];
};
struct rename_event { // also for a new hard link. Deleted, truncated, opened, new mode: only "from" is used
	struct hdr h;
	__u64 ino;
	__u32 dev, from_len, to_len, mode;
	char from[PATH_MAX_LEN + NAME_MAX_LEN], to[PATH_MAX_LEN + NAME_MAX_LEN]; // names
};
struct connect_event {
	struct hdr h;
	__u32 sotype;
	__u8 addr[28]; // struct sockaddr_in or sockaddr_in6
};
struct value_event { // trace: the PID of the other process. socket: family and protocol
	struct hdr h;
	__u32 a, b;
};
_Static_assert(sizeof(struct hdr) == 32, "change events.go too");
_Static_assert(sizeof(struct exec_event) == 5280, "change events.go too");
_Static_assert(sizeof(struct file_event) == 560, "change events.go too");
_Static_assert(sizeof(struct rename_event) == 2616, "change events.go too");
_Static_assert(sizeof(struct connect_event) == 64, "change events.go too");
_Static_assert(sizeof(struct value_event) == 40, "change events.go too");

#define BUFFER (16 << 20)
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, BUFFER);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, LOST_KINDS);
	__type(key, __u32);
	__type(value, __u64);
} lost SEC(".maps");

// Names of files that hold credentials, and of logs, filled in by main.go. Only the
// name is compared here, because this runs for every file that any program opens.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, char[32]);
	__type(value, __u8);
} watched SEC(".maps");

static __always_inline void count_lost(__u32 kind)
{
	__u64 *v = bpf_map_lookup_elem(&lost, &kind);
	if (v)
		__sync_fetch_and_add(v, 1);
}

// Frequent events do not wake the reader each time. They wait for the next exec
// or connection, or for the reader's own timer, unless a lot is already waiting.
static __always_inline __u64 lazy_wakeup(void)
{
	return bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA) > (1 << 20) ? BPF_RB_FORCE_WAKEUP : BPF_RB_NO_WAKEUP;
}

static __always_inline bool is_watched(struct dentry *file, __u8 what)
{
	char name[32] = {};
	__u8 *v;

	bpf_probe_read_kernel_str(name, sizeof(name), BPF_CORE_READ(file, d_name.name));
	v = bpf_map_lookup_elem(&watched, name);
	return v && *v & what;
}

// The last quarter of the buffer is kept for fork, exec and exit. Otherwise a process
// that opens files or connections in a loop could hide the start of other programs.
// And while a lot is waiting, each container may add only 2000 program starts and 2000
// other events per second, so that the losses fall on the one that causes the flood.
struct share { __u64 second, count; };
struct shares {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64); // cgroup
	__type(value, struct share);
} shares SEC(".maps"), exec_shares SEC(".maps");

static __always_inline bool over_share(struct shares *shares)
{
	__u64 id = bpf_get_current_cgroup_id(), second = bpf_ktime_get_boot_ns() >> 30;
	struct share *s = bpf_map_lookup_elem(shares, &id), first = { second, 1 };

	if (!s) {
		bpf_map_update_elem(shares, &id, &first, BPF_ANY);
		return false;
	}
	if (s->second != second) {
		s->second = second;
		s->count = 0;
	}
	return __sync_fetch_and_add(&s->count, 1) >= 2000;
}

static __always_inline bool crowded(__u32 kind)
{
	__u64 waiting = bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA);

	if (waiting < BUFFER / 8 || (waiting < BUFFER / 4 * 3 && !over_share(&shares)))
		return false;
	count_lost(kind);
	return true;
}

// For events caused by the current process.
static __always_inline void fill_hdr(struct hdr *h, __u32 type)
{
	h->type = type;
	h->pid = bpf_get_current_pid_tgid() >> 32;
	h->ppid = 0;
	h->uid = (__u32)bpf_get_current_uid_gid();
	h->time = bpf_ktime_get_boot_ns();
	h->start = 0;
}

static __always_inline void send_hdr(__u32 type, __u32 pid, __u32 ppid, __u64 start)
{
	struct hdr *h = bpf_ringbuf_reserve(&events, sizeof(*h), 0);
	if (!h) {
		count_lost(LOST_PROCESS);
		return;
	}
	fill_hdr(h, type);
	h->pid = pid;
	h->ppid = ppid;
	h->start = start;
	bpf_ringbuf_submit(h, lazy_wakeup());
}

struct cgroup_name { char c[96]; };

// Whether a name is a container ID or something like docker-<ID>.scope. A function of its own,
// so that the verifier looks at it once, and without branches for each digit.
__noinline int has_container_id(const struct cgroup_name *n)
{
	__u32 end = 0;
	__u64 bad = 0;

	if (!n)
		return 0;
	for (__u32 i = 64; i < 96; i++) {
		if (!n->c[i] || n->c[i] == '.') {
			end = i;
			break;
		}
	}
	if (end < 64 || end > 95)
		return 0;
	for (__u32 i = 0; i < 64; i++) {
		__u32 k = end - 64 + i, digit, letter;

		if (k > 95)
			return 0;
		digit = (__u32)n->c[k] - '0';
		letter = (__u32)n->c[k] - 'a';
		barrier_var(digit);
		barrier_var(letter);
		bad |= ((9 - (__u64)digit) & (5 - (__u64)letter)) >> 63; // the top bit is set if both went below zero
		barrier_var(bad);
	}
	return !bad;
}

// The name of the closest cgroup with a container ID (64 digits). A process can be in a
// cgroup below that of its container, for example with Podman.
static __always_inline void container_cgroup(char *buf, struct task_struct *p)
{
	struct cgroup *cg = BPF_CORE_READ(p, cgroups, dfl_cgrp);
	struct cgroup_subsys_state *up;

	for (int i = 0; i < 64 && cg; i++) {
		if (bpf_probe_read_kernel_str(buf, 96, BPF_CORE_READ(cg, kn, name)) > 64 && has_container_id((void *)buf))
			return;
		up = BPF_CORE_READ(cg, self.parent);
		cg = up ? (void *)up - bpf_core_field_offset(struct cgroup, self) : NULL;
	}
	buf[0] = 0;
}

// Collects the names from a file up to the top of the mount namespace, which is the root folder of
// a container. The root folder of the task is not used, because chroot() would hide where a file is.
// bpf_d_path() does that, and it is not allowed in the hooks for exec, rename and link.
static __always_inline __u32 collect(char *buf, struct vfsmount *vfs, struct dentry *dir, struct dentry *file)
{
	struct dentry *d = file, *next;
	struct mount *mnt = (void *)vfs - bpf_core_field_offset(struct mount, mnt), *up;
	__u32 len = 0;
	long n;

	for (int i = 0; i < 48; i++) {
		if (d == BPF_CORE_READ(vfs, mnt_root)) { // go on in the folder this is mounted on
			up = BPF_CORE_READ(mnt, mnt_parent);
			if (up == mnt)
				return len;
			d = BPF_CORE_READ(mnt, mnt_mountpoint);
			mnt = up;
			vfs = (void *)mnt + bpf_core_field_offset(struct mount, mnt);
			continue;
		}
		if (len >= PATH_MAX_LEN)
			return TOO_LONG;
		n = bpf_probe_read_kernel_str(buf + len, NAME_MAX_LEN, BPF_CORE_READ(d, d_name.name));
		if (n <= 0)
			return TOO_LONG;
		len += n;
		next = i == 0 ? dir : BPF_CORE_READ(d, d_parent);
		if (next == d) // not in any folder, like a file in memory
			return len;
		d = next;
	}
	return TOO_LONG;
}

// Whether the task sees another root folder than the top of its mount namespace.
static __always_inline bool in_chroot(void)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	struct vfsmount *vfs = BPF_CORE_READ(task, fs, root.mnt);
	struct dentry *d = BPF_CORE_READ(task, fs, root.dentry);
	struct mount *mnt = (void *)vfs - bpf_core_field_offset(struct mount, mnt), *up;

	for (int i = 0; i < 8; i++) { // several file systems can be mounted on top of each other there
		if (d != BPF_CORE_READ(mnt, mnt.mnt_root))
			return true;
		up = BPF_CORE_READ(mnt, mnt_parent);
		if (up == mnt)
			return false;
		d = BPF_CORE_READ(mnt, mnt_mountpoint);
		mnt = up;
	}
	return true;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
	__u32 ptgid = BPF_CORE_READ(parent, tgid), ctgid = BPF_CORE_READ(child, tgid);

	if (ptgid != ctgid) // equal: a new thread, not a new process
		send_hdr(EV_FORK, ctgid, ptgid, BPF_CORE_READ(child, start_boottime));
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit, struct task_struct *p)
{
	if (BPF_CORE_READ(p, signal, live.counter) == 0) // last thread is gone
		send_hdr(EV_EXIT, BPF_CORE_READ(p, tgid), BPF_CORE_READ(p, exit_code), 0);
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *p, int old_pid, struct linux_binprm *bprm)
{
	unsigned long start, end;
	struct exec_event *e;
	struct dentry *file;
	__u64 len;
	long n;

	// Fork and exit are never limited: they are small, and the process tree needs them.
	if (bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA) >= BUFFER / 8 && over_share(&exec_shares)) {
		count_lost(LOST_PROCESS);
		return 0;
	}
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_lost(LOST_PROCESS);
		return 0;
	}
	fill_hdr(&e->h, EV_EXEC);
	e->h.ppid = BPF_CORE_READ(p, real_parent, tgid);
	e->h.start = BPF_CORE_READ(p, start_boottime);
	e->ino = BPF_CORE_READ(bprm, file, f_inode, i_ino);
	e->dev = BPF_CORE_READ(bprm, file, f_inode, i_sb, s_dev);
	e->unlinked = BPF_CORE_READ(bprm, file, f_inode, i_nlink) == 0;

	e->file[0] = e->interp[0] = 0;
	container_cgroup(e->cgroup, p);
	bpf_probe_read_kernel_str(e->file, sizeof(e->file), BPF_CORE_READ(bprm, filename));
	n = bpf_probe_read_kernel_str(e->interp, sizeof(e->interp), BPF_CORE_READ(bprm, interp));
	file = BPF_CORE_READ(p, fs, pwd.dentry);
	e->cwd_len = collect(e->cwd, BPF_CORE_READ(p, fs, pwd.mnt), BPF_CORE_READ(file, d_parent), file);
	// Too long, or only a number as with fexecve(): report the path of the file itself.
	e->exe_len = 0;
	if (n == sizeof(e->interp) || bpf_strncmp(e->interp, 8, "/dev/fd/") == 0 || bpf_strncmp(e->interp, 6, "/proc/") == 0) {
		file = BPF_CORE_READ(bprm, file, f_path.dentry);
		e->exe_len = collect(e->exe, BPF_CORE_READ(bprm, file, f_path.mnt), BPF_CORE_READ(file, d_parent), file);
	}

	start = BPF_CORE_READ(p, mm, arg_start);
	end = BPF_CORE_READ(p, mm, arg_end);
	len = end > start ? end - start : 0;
	e->args_total = len;
	if (len > ARGS_MAX)
		len = ARGS_MAX;
	if (bpf_probe_read_user(e->args, len, (void *)start))
		len = 0;
	e->args_len = len;
	// Forced: the default skips the wakeup when older events are still unread.
	bpf_ringbuf_submit(e, BPF_RB_FORCE_WAKEUP);
	return 0;
}

// Whether a file becomes a program that runs with the rights of its owner or group.
static __always_inline bool is_setuid(__u32 mode)
{
	return mode & S_ISUID || (mode & (S_ISGID | S_IXGRP)) == (S_ISGID | S_IXGRP);
}

static __always_inline int send_names(__u32 type, struct vfsmount *mnt, struct dentry *old_dir, struct dentry *old,
				      struct dentry *new_dir, struct dentry *new, __u32 mode)
{
	struct inode *inode = BPF_CORE_READ(old, d_inode);
	struct rename_event *e;

	if ((BPF_CORE_READ(inode, i_mode) & S_IFMT) != S_IFREG || crowded(LOST_FILE))
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_lost(LOST_FILE);
		return 0;
	}
	fill_hdr(&e->h, type);
	e->mode = mode;
	e->ino = BPF_CORE_READ(inode, i_ino);
	e->dev = BPF_CORE_READ(inode, i_sb, s_dev);
	e->from_len = collect(e->from, mnt, old_dir, old);
	e->to_len = new ? collect(e->to, mnt, new_dir, new) : TOO_LONG;
	bpf_ringbuf_submit(e, lazy_wakeup());
	return 0;
}

// Regular files opened for writing, and credential files opened for reading.
// One event per open, not per write or read.
SEC("fentry/security_file_open")
int BPF_PROG(on_file_open, struct file *file)
{
	unsigned int mode = BPF_CORE_READ(file, f_mode), imode = BPF_CORE_READ(file, f_inode, i_mode), flags;
	struct dentry *name = BPF_CORE_READ(file, f_path.dentry);
	struct vfsmount *vfs = BPF_CORE_READ(file, f_path.mnt);
	struct file_event *e;
	struct mount *mnt;

	if (!(mode & FMODE_WRITE) && !is_watched(name, NAME_READ))
		return 0;
	if ((imode & S_IFMT) != S_IFREG)
		return 0;
	// overlayfs opens the file a second time: through a mount of its own,
	// or up to Linux 6.6 with the path of the first one, but the file below.
	mnt = (void *)vfs - bpf_core_field_offset(struct mount, mnt);
	if (BPF_CORE_READ(mnt, mnt_ns) == MNT_NS_INTERNAL || BPF_CORE_READ(name, d_inode) != BPF_CORE_READ(file, f_inode))
		return 0;
	if (mode & FMODE_CREATED && is_setuid(imode)) // open() can do this without chmod()
		send_names(EV_CHMOD, vfs, BPF_CORE_READ(name, d_parent), name, NULL, NULL, imode & 07777);
	flags = (mode & FMODE_CREATED ? FILE_CREATED : 0) | (mode & FMODE_READ ? FILE_READ : 0) | (mode & FMODE_WRITE ? FILE_WRITE : 0) |
		(BPF_CORE_READ(file, f_flags) & O_TRUNC ? FILE_EMPTIED : 0);
	if (in_chroot())
		return send_names(EV_OPEN, vfs, BPF_CORE_READ(name, d_parent), name, NULL, NULL, flags);
	if (crowded(LOST_FILE))
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_lost(LOST_FILE);
		return 0;
	}
	fill_hdr(&e->h, mode & FMODE_WRITE ? EV_FILE : EV_READ);
	e->ino = BPF_CORE_READ(file, f_inode, i_ino);
	e->dev = BPF_CORE_READ(file, f_inode, i_sb, s_dev);
	e->flags = flags;
	if (bpf_d_path(&file->f_path, e->path, sizeof(e->path)) < 0) { // too long for this kind of event
		bpf_ringbuf_discard(e, BPF_RB_NO_WAKEUP);
		return send_names(EV_OPEN, vfs, BPF_CORE_READ(name, d_parent), name, NULL, NULL, flags);
	}
	bpf_ringbuf_submit(e, lazy_wakeup());
	return 0;
}

// Reported before the kernel does it, so also when it fails later.
SEC("fentry/security_path_rename")
int BPF_PROG(on_rename, struct path *old_dir, struct dentry *old, struct path *new_dir, struct dentry *new, unsigned int flags)
{
	send_names(EV_RENAME, BPF_CORE_READ(new_dir, mnt), BPF_CORE_READ(old_dir, dentry), old, BPF_CORE_READ(new_dir, dentry), new, 0);
	if (flags & RENAME_EXCHANGE) // both files get a new name
		send_names(EV_RENAME, BPF_CORE_READ(new_dir, mnt), BPF_CORE_READ(new_dir, dentry), new, BPF_CORE_READ(old_dir, dentry), old, 0);
	return 0;
}

SEC("fentry/security_path_link")
int BPF_PROG(on_link, struct dentry *old, struct path *new_dir, struct dentry *new)
{
	return send_names(EV_RENAME, BPF_CORE_READ(new_dir, mnt), BPF_CORE_READ(old, d_parent), old, BPF_CORE_READ(new_dir, dentry), new, 0);
}

// "from" is what the link points to, as it was given: one text, not a list of names.
SEC("fentry/security_path_symlink")
int BPF_PROG(on_symlink, struct path *dir, struct dentry *link, const char *target)
{
	struct rename_event *e;
	long n;

	if (crowded(LOST_FILE))
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_lost(LOST_FILE);
		return 0;
	}
	fill_hdr(&e->h, EV_SYMLINK);
	e->mode = e->dev = 0;
	e->ino = 0;
	n = bpf_probe_read_kernel_str(e->from, PATH_MAX_LEN, target);
	e->from_len = n > 0 && n < PATH_MAX_LEN ? n : TOO_LONG;
	e->to_len = collect(e->to, BPF_CORE_READ(dir, mnt), BPF_CORE_READ(dir, dentry), link);
	bpf_ringbuf_submit(e, lazy_wakeup());
	return 0;
}

// Only logs and command histories: programs delete files all the time.
SEC("fentry/security_path_unlink")
int BPF_PROG(on_unlink, struct path *dir, struct dentry *file)
{
	if (!is_watched(file, NAME_DELETE))
		return 0;
	return send_names(EV_DELETE, BPF_CORE_READ(dir, mnt), BPF_CORE_READ(dir, dentry), file, NULL, NULL, 0);
}

// truncate(), ftruncate(), and once more after on_file_open when a file is emptied while it is opened.
static __always_inline int send_truncated(struct vfsmount *mnt, struct dentry *file)
{
	if (!is_watched(file, NAME_DELETE))
		return 0;
	return send_names(EV_TRUNCATE, mnt, BPF_CORE_READ(file, d_parent), file, NULL, NULL, 0);
}

SEC("fentry/security_path_truncate")
int BPF_PROG(on_truncate, struct path *path)
{
	return send_truncated(BPF_CORE_READ(path, mnt), BPF_CORE_READ(path, dentry));
}

SEC("fentry/security_file_truncate") // since Linux 6.2; before that ftruncate() used the other one
int BPF_PROG(on_truncate_open, struct file *file)
{
	return send_truncated(BPF_CORE_READ(file, f_path.mnt), BPF_CORE_READ(file, f_path.dentry));
}

SEC("fentry/security_path_chmod")
int BPF_PROG(on_chmod, struct path *path, unsigned short mode)
{
	struct dentry *file;

	if (!is_setuid(mode))
		return 0;
	file = BPF_CORE_READ(path, dentry);
	return send_names(EV_CHMOD, BPF_CORE_READ(path, mnt), BPF_CORE_READ(file, d_parent), file, NULL, NULL, mode);
}

static __always_inline int send_value(__u32 type, __u32 lost_kind, __u32 a, __u32 b)
{
	struct value_event *e;

	if (crowded(lost_kind))
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_lost(lost_kind);
		return 0;
	}
	fill_hdr(&e->h, type);
	e->a = a;
	e->b = b;
	bpf_ringbuf_submit(e, BPF_RB_FORCE_WAKEUP);
	return 0;
}

// A process that can read or change the memory of another one: ptrace(),
// process_vm_readv() and _writev(), or opening /proc/<pid>/mem.
SEC("fentry/security_ptrace_access_check")
int BPF_PROG(on_trace, struct task_struct *other, unsigned int mode)
{
	__u32 pid;

	if (!(mode & PTRACE_MODE_ATTACH))
		return 0;
	pid = BPF_CORE_READ(other, tgid);
	return pid == bpf_get_current_pid_tgid() >> 32 ? 0 : send_value(EV_TRACE, LOST_FILE, pid, 0);
}

// Sockets that see whole packets, also those of other programs.
SEC("fentry/security_socket_create")
int BPF_PROG(on_socket, int family, int type, int protocol, int kern)
{
	if (kern || (family != AF_PACKET && (type != SOCK_RAW || (family != AF_INET && family != AF_INET6)) && type != SOCK_PACKET))
		return 0;
	return send_value(EV_SOCKET, LOST_CONNECT, family, protocol);
}

static __always_inline int send_connect(struct socket *sock, void *address, int len)
{
	struct connect_event *e;
	__u16 family = 0;

	// The kernel refuses a shorter address. The rest would be old data from its stack.
	if (len < 16)
		return 0;
	bpf_probe_read_kernel(&family, sizeof(family), address);
	if ((family != AF_INET && (family != AF_INET6 || len < 24)) || crowded(LOST_CONNECT))
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_lost(LOST_CONNECT);
		return 0;
	}
	fill_hdr(&e->h, EV_CONNECT);
	e->sotype = BPF_CORE_READ(sock, type);
	if (bpf_probe_read_kernel(e->addr, sizeof(e->addr), address))
		__builtin_memset(e->addr, 0, sizeof(e->addr));
	bpf_ringbuf_submit(e, BPF_RB_FORCE_WAKEUP);
	return 0;
}

// Every connect() to an IP address, also when it fails later.
SEC("fentry/security_socket_connect")
int BPF_PROG(on_connect, struct socket *sock, void *address, int len)
{
	return send_connect(sock, address, len);
}

// TCP Fast Open: sendto() that also connects. No security hook sees it.
SEC("fentry/__inet_stream_connect")
int BPF_PROG(on_fastopen, struct socket *sock, void *address, int len, int flags, int is_sendmsg)
{
	return is_sendmsg && address ? send_connect(sock, address, len) : 0;
}

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct exec_event);
} scratch SEC(".maps");

// Lists the processes that are already running, once at startup. /proc is not
// used because its PIDs can differ from the kernel's (nested PID namespaces,
// as in Docker Desktop), and then children could not be linked to their parent.
SEC("iter.s/task")
int list_tasks(struct bpf_iter__task *ctx)
{
	struct task_struct *p = ctx->task;
	unsigned long start, end;
	struct exec_event *e;
	__u32 k = 0;
	__u64 len;

	if (!p || !BPF_CORE_READ(p, mm))
		return 0; // end of the list, or a kernel thread
	if (BPF_CORE_READ(p, pid) != BPF_CORE_READ(p, tgid) && BPF_CORE_READ(p, group_leader, mm))
		return 0; // a thread. One whose main thread has ended stands for the process.
	e = bpf_map_lookup_elem(&scratch, &k);
	if (!e)
		return 0;
	e->h.type = EV_RUNNING;
	e->h.pid = BPF_CORE_READ(p, tgid);
	e->h.ppid = BPF_CORE_READ(p, real_parent, tgid);
	e->h.uid = BPF_CORE_READ(p, cred, uid.val);
	e->h.time = e->h.start = BPF_CORE_READ(p, group_leader, start_boottime);
	e->unlinked = 0;
	e->cwd_len = TOO_LONG; // not read here
	e->exe_len = 0;
	e->file[0] = e->interp[0] = 0;
	container_cgroup(e->cgroup, p);
	bpf_probe_read_kernel_str(e->file, sizeof(e->file), BPF_CORE_READ(p, mm, exe_file, f_path.dentry, d_name.name));

	start = BPF_CORE_READ(p, mm, arg_start);
	end = BPF_CORE_READ(p, mm, arg_end);
	len = end > start ? end - start : 0;
	e->args_total = len;
	if (len > ARGS_MAX)
		len = ARGS_MAX;
	if (bpf_copy_from_user_task(e->args, len, (void *)start, p, 0))
		len = 0;
	e->args_len = len;
	bpf_seq_write(ctx->meta->seq, e, sizeof(*e));
	return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
