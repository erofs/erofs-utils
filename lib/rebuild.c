// SPDX-License-Identifier: GPL-2.0+ OR MIT
#define _GNU_SOURCE
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <sys/stat.h>
#include <config.h>
#if defined(HAVE_SYS_SYSMACROS_H)
#include <sys/sysmacros.h>
#endif
#include "erofs/print.h"
#include "erofs/inode.h"
#include "erofs/dir.h"
#include "erofs/xattr.h"
#include "erofs/internal.h"
#include "erofs/io.h"
#include "erofs/lock.h"
#include "liberofs_chunk.h"
#include "liberofs_rebuild.h"
#include "liberofs_uuid.h"
#include "liberofs_xxhash.h"

#ifdef HAVE_LINUX_AUFS_TYPE_H
#include <linux/aufs_type.h>
#else
#define AUFS_WH_PFX		".wh."
#define AUFS_DIROPQ_NAME	AUFS_WH_PFX ".opq"
#define AUFS_WH_DIROPQ		AUFS_WH_PFX AUFS_DIROPQ_NAME
#endif

/* Use 1 MiB of bucket heads on 64-bit systems. */
#define EROFS_REBUILD_DENTRY_HASHSIZE	65536

struct erofs_rebuild_global {
	erofs_mutex_t lock;
	/* Init and exit are serialized against all dentry users. */
	bool initialized;
	/* A NULL next pointer marks a bucket that has never been used. */
	struct list_head heads[EROFS_REBUILD_DENTRY_HASHSIZE];
};

static struct erofs_rebuild_global g_erofs_rebuild;

struct erofs_dentry_indexed {
	struct list_head list;
	struct erofs_inode *parent;
	/* Keep last: base ends in a flexible array for the entry name. */
	struct erofs_dentry base;
};

static unsigned int erofs_rebuild_dentry_hash(struct erofs_inode *parent,
					      const char *name, size_t len)
{
	u64 addr = (uintptr_t)parent;

	return xxh32(name, len, addr ^ (addr >> 32)) &
		(EROFS_REBUILD_DENTRY_HASHSIZE - 1);
}

void erofs_rebuild_dentry_index_init(void)
{
	struct erofs_rebuild_global *rbg = &g_erofs_rebuild;

	if (rbg->initialized)
		return;
	erofs_mutex_init(&rbg->lock);
	rbg->initialized = true;
}

void erofs_d_free(struct erofs_dentry *d)
{
	struct erofs_dentry_indexed *indexed;
	struct erofs_rebuild_global *rbg = &g_erofs_rebuild;

	if (!(d->flags & EROFS_DENTRY_FLAG_INDEXED)) {
		free(d);
		return;
	}
	indexed = container_of(d, struct erofs_dentry_indexed, base);
	erofs_mutex_lock(&rbg->lock);
	list_del(&indexed->list);
	erofs_mutex_unlock(&rbg->lock);
	free(indexed);
}

int erofs_rebuild_dentry_index_exit(void)
{
	struct erofs_rebuild_global *rbg = &g_erofs_rebuild;
	unsigned int i;

	if (!rbg->initialized)
		return 0;
	/* Keep the index alive until all indexed dentries have been freed. */
	for (i = 0; i < ARRAY_SIZE(rbg->heads); ++i)
		if (rbg->heads[i].next && !list_empty(&rbg->heads[i])) {
			DBG_BUGON(1);
			return -EBUSY;
		}
#ifdef EROFS_MT_ENABLED
	pthread_mutex_destroy(&rbg->lock);
#endif
	rbg->initialized = false;
	return 0;
}

struct erofs_dentry *erofs_d_alloc_indexed(struct erofs_inode *parent,
					  const char *name)
{
	struct erofs_rebuild_global *rbg = &g_erofs_rebuild;
	unsigned int namelen, fsz;
	struct erofs_dentry_indexed *indexed;
	struct erofs_dentry *d;
	struct list_head *head;

	if (!rbg->initialized)
		return erofs_d_alloc(parent, name);
	namelen = strlen(name);
	if (namelen > EROFS_NAME_LEN) {
		DBG_BUGON(1);
		return ERR_PTR(-ENAMETOOLONG);
	}
	fsz = round_up(namelen + 1, EROFS_DENTRY_NAME_ALIGNMENT);
	indexed = malloc(sizeof(*indexed) + fsz);
	if (!indexed)
		return ERR_PTR(-ENOMEM);
	d = &indexed->base;
	__erofs_d_alloc(d, parent, name, namelen);
	indexed->parent = parent;
	d->flags |= EROFS_DENTRY_FLAG_INDEXED;
	head = &rbg->heads[
		erofs_rebuild_dentry_hash(parent, d->name, d->namelen)];
	erofs_mutex_lock(&rbg->lock);
	if (!head->next)
		init_list_head(head);
	list_add_tail(&indexed->list, head);
	erofs_mutex_unlock(&rbg->lock);
	return d;
}

/*
 * These non-existent parent directories are created with the same permissions
 * as their parent directories.  It is expected that a call to create these
 * parent directories with the correct permissions will be made later, at which
 * point the permissions will be updated.  We handle mtime in the same way.
 * Also see: https://github.com/containerd/containerd/issues/3017
 *           https://github.com/containerd/containerd/pull/3528
 */
static struct erofs_dentry *erofs_rebuild_mkdir(struct erofs_inode *dir,
						const char *s)
{
	struct erofs_inode *inode;
	struct erofs_dentry *d;

	inode = erofs_new_inode(dir->sbi);
	if (IS_ERR(inode))
		return ERR_CAST(inode);

	if (asprintf(&inode->i_srcpath, "%s/%s",
		     dir->i_srcpath ? : "", s) < 0) {
		erofs_iput(inode);
		return ERR_PTR(-ENOMEM);
	}
	inode->i_mode = S_IFDIR | 0755;
	if (dir->i_mode & S_IWGRP)
		inode->i_mode |= S_IWGRP;
	if (dir->i_mode & S_IWOTH)
		inode->i_mode |= S_IWOTH;
	inode->i_parent = dir;
	inode->i_uid = dir->i_uid;
	inode->i_gid = dir->i_gid;
	inode->i_mtime = dir->i_mtime;
	inode->i_mtime_nsec = dir->i_mtime_nsec;
	inode->dev = dir->dev;
	inode->i_nlink = 2;

	d = erofs_d_alloc_indexed(dir, s);
	if (IS_ERR(d)) {
		erofs_iput(inode);
	} else {
		d->type = EROFS_FT_DIR;
		d->inode = inode;
	}
	return d;
}

struct erofs_dentry *erofs_d_lookup(struct erofs_inode *dir, const char *name)
{
	struct erofs_rebuild_global *rbg = &g_erofs_rebuild;
	struct erofs_dentry *d;

	if (rbg->initialized) {
		struct erofs_dentry_indexed *indexed;
		struct list_head *head = &rbg->heads[
			erofs_rebuild_dentry_hash(dir, name, strlen(name))];

		d = NULL;
		erofs_mutex_lock(&rbg->lock);
		if (head->next) {
			list_for_each_entry(indexed, head, list)
				if (indexed->parent == dir &&
				    !strcmp(indexed->base.name, name)) {
					d = &indexed->base;
					break;
				}
		}
		erofs_mutex_unlock(&rbg->lock);
		return d;
	}
	list_for_each_entry(d, &dir->i_subdirs, d_child)
		if (!strcmp(d->name, name))
			return d;
	return NULL;
}

/* Bound symlink chains during path resolution, like the kernel's MAXSYMLINKS. */
#define EROFS_REBUILD_SYMLINK_DEPTH	40

static struct erofs_dentry *erofs_d_find_any_alias(struct erofs_inode *inode)
{
	struct erofs_dentry *d;

	if (IS_ROOT(inode))
		return NULL;
	list_for_each_entry(d, &erofs_parent_inode(inode)->i_subdirs, d_child)
		if (d->inode == inode)
			return d;
	return ERR_PTR(-ENOENT);
}

static struct erofs_dentry *__erofs_rebuild_get_dentry(struct erofs_inode *root,
		struct erofs_inode *pwd, char *path, bool aufs,
		bool *whout, bool *opq, bool to_head, unsigned int depth);

static struct erofs_dentry *erofs_rebuild_follow_link(struct erofs_inode *root,
		struct erofs_inode *pwd, struct erofs_inode *link,
		unsigned int depth)
{
	char target[PATH_MAX + 1];
	bool dumb_wh, dumb_opq;

	for (;;) {
		struct erofs_dentry *d;
		struct erofs_inode *base;

		if (depth++ >= EROFS_REBUILD_SYMLINK_DEPTH)
			return ERR_PTR(-ELOOP);
		if (!link->i_link)
			return ERR_PTR(-ENOENT);
		if (strlen(link->i_link) > PATH_MAX)
			return ERR_PTR(-ENAMETOOLONG);
		strcpy(target, link->i_link);

		/* absolute targets are resolved from the tree root */
		base = target[0] == '/' ? root : pwd;
		d = __erofs_rebuild_get_dentry(root, base, target, false,
					       &dumb_wh, &dumb_opq, false, depth);
		if (IS_ERR(d) || !d || d->type == EROFS_FT_DIR)
			return d;
		if (d->type == EROFS_FT_UNKNOWN) {
			/* The unresolved target does not own an inode. */
			list_del(&d->d_child);
			erofs_d_free(d);
			return ERR_PTR(-ENOENT);
		}
		if (d->type != EROFS_FT_SYMLINK)
			return ERR_PTR(-ENOTDIR);
		/* the target is itself a symlink: keep following the chain */
		pwd = d->inode->i_parent;
		link = d->inode;
	}
}

static struct erofs_dentry *__erofs_rebuild_get_dentry(struct erofs_inode *root,
		struct erofs_inode *pwd, char *path, bool aufs,
		bool *whout, bool *opq, bool to_head, unsigned int depth)
{
	struct erofs_dentry *d, *parent = NULL;
	char *s = path;
	bool parent_cached = false;

	d = (pwd == root ? NULL : erofs_d_find_any_alias(pwd));
	if (IS_ERR(d))
		return d;
	*whout = false;
	*opq = false;

	while (1) {
		char *slash = strchr(s, '/');

		if (slash) {
			if (s == slash) {
				while (*++s == '/');	/* skip '//...' */
				continue;
			}
			*slash = '\0';
		} else if (*s == '\0') {
			break;
		}

		if (__erofs_unlikely(is_dot_dotdot(s))) {
			if (s[1] == '.') {
				pwd = pwd->i_parent;
				d = parent_cached ? parent :
					(pwd == root ? NULL : erofs_d_find_any_alias(pwd));
				if (IS_ERR(d))
					return d;
				parent_cached = false;
			}
		} else {
			if (aufs && !slash) {
				if (!strcmp(s, AUFS_WH_DIROPQ)) {
					*opq = true;
					break;
				}
				if (!strncmp(s, AUFS_WH_PFX, sizeof(AUFS_WH_PFX) - 1)) {
					s += sizeof(AUFS_WH_PFX) - 1;
					*whout = true;
				}
			}

			parent = d;
			d = erofs_d_lookup(pwd, s);
			/* follow a symlinked intermediate component like a real fs */
			if (d && slash && d->type == EROFS_FT_SYMLINK) {
				d = erofs_rebuild_follow_link(root, pwd,
							d->inode, depth);
				if (IS_ERR(d))
					return d;
				pwd = d ? d->inode : root;
				/* The target may have a different parent. */
				parent_cached = false;
				*slash = '/';
				s = slash + 1;
				continue;
			}
			if (d) {
				if (d->type != EROFS_FT_DIR) {
					if (slash)
						return ERR_PTR(-ENOTDIR);
				} else if (to_head) {
					list_del(&d->d_child);
					list_add(&d->d_child, &pwd->i_subdirs);
				}
				pwd = d->inode;
			} else if (slash) {
				d = erofs_rebuild_mkdir(pwd, s);
				if (IS_ERR(d))
					return d;
			} else {
				d = erofs_d_alloc_indexed(pwd, s);
				if (IS_ERR(d))
					return d;
				d->type = EROFS_FT_UNKNOWN;
				d->inode = pwd;
			}
			parent_cached = true;
			pwd = d->inode;
		}

		if (!slash)
			break;
		*slash = '/';
		s = slash + 1;
	}
	return d;
}

struct erofs_dentry *erofs_rebuild_get_dentry(struct erofs_inode *pwd,
		char *path, bool aufs, bool *whout, bool *opq, bool to_head)
{
	return __erofs_rebuild_get_dentry(pwd, pwd, path, aufs, whout, opq,
					  to_head, 0);
}

void erofs_rebuild_cleanup_tree(struct erofs_inode *inode)
{
	struct erofs_dentry *d, *n;

	list_for_each_entry_safe(d, n, &inode->i_subdirs, d_child) {
		list_del(&d->d_child);
		/* Unresolved entries borrow their parent inode, not a reference. */
		if (d->type != EROFS_FT_UNKNOWN &&
		    !(d->flags & EROFS_DENTRY_FLAG_VALIDNID) && d->inode) {
			if (!is_dot_dotdot(d->name))
				erofs_rebuild_cleanup_tree(d->inode);
			erofs_iput(d->inode);
		}
		erofs_d_free(d);
	}
}

static int erofs_rebuild_map_dev(struct erofs_rebuild_params *params,
				 struct erofs_inode *inode, struct erofs_map_dev *mdev)
{
	int ret;

	ret = erofs_map_dev(inode->sbi, mdev);
	if (ret)
		return ret;
	if (erofs_blkoff(inode->sbi, mdev->m_pa))
		return -EFSCORRUPTED;
	if (params->force_omit_fsmeta && !mdev->m_deviceid) {
		erofs_err("%s: file data refers to the source primary device",
			  inode->i_srcpath);
		return -EINVAL;
	}
	mdev->m_deviceid += params->sbi->dev - params->force_omit_fsmeta;
	return 0;
}

static int erofs_rebuild_load_chunk_index(struct erofs_rebuild_params *params,
					  struct erofs_inode *inode)
{
	struct erofs_sb_info *dst_sb = params->mergeroot->sbi;
	int ret;
	unsigned int unit, chunkbits;
	union erofs_chunk_index_slot *idx;
	u64 count, i;
	erofs_off_t chunksize;

	if (inode->datalayout == EROFS_INODE_CHUNK_BASED) {
		chunkbits = inode->u.chunkbits;
		if (chunkbits < dst_sb->blkszbits) {
			erofs_err("%s: chunk size %u is smaller than the target block size %u",
				  inode->i_srcpath, 1U << chunkbits,
				  1U << dst_sb->blkszbits);
			return -EINVAL;
		}
	} else if (inode->datalayout != EROFS_INODE_FLAT_PLAIN) {
		erofs_err("%s: unsupported datalayout %d", inode->i_srcpath,
			  inode->datalayout);
		return -EOPNOTSUPP;
	} else if (erofs_sb_has_48bit(dst_sb)) {
		struct erofs_map_dev mdev = {};

		if (inode->u.i_blkaddr == EROFS_NULL_ADDR)
			return 0;
		mdev.m_pa = erofs_pos(inode->sbi, inode->u.i_blkaddr);
		ret = erofs_rebuild_map_dev(params, inode, &mdev);
		if (ret)
			return ret;
		/* erofs_iflush() resolves the final unified address. */
		inode->u.i_blkaddr = erofs_blknr(dst_sb, mdev.m_pa) |
			((u64)mdev.m_deviceid << EROFS_I_BLKADDR_DEV_ID_BIT);
		return 0;
	} else {
		/* The final unified address may exceed the 32-bit limit. */
		chunkbits = dst_sb->blkszbits;
		if (inode->i_size > erofs_blksiz(dst_sb))
			chunkbits = min_t(unsigned int, ilog2(inode->i_size - 1) + 1,
					  dst_sb->blkszbits + EROFS_CHUNK_FORMAT_BLKBITS_MASK);
	}
	chunksize = 1ULL << chunkbits;
	count = inode->i_size / chunksize + !!(inode->i_size % chunksize);

	unit = sizeof(struct erofs_inode_chunk_index);
	if (count > min_t(u64, UINT_MAX, SSIZE_MAX) / unit)
		return -E2BIG;
	inode->extent_isize = count * unit;
	idx = calloc(count, sizeof(*idx));
	if (!idx)
		return -ENOMEM;
	inode->chunkindexes = idx;

	for (i = 0; i < count; i++) {
		struct erofs_chunkitem *chunk;
		struct erofs_map_blocks map = {
			.buf = __EROFS_BUF_INITIALIZER,
		};

		map.m_la = (erofs_off_t)i << chunkbits;
		ret = erofs_map_blocks(inode, &map, 0);
		if (ret)
			goto err;

		if (!(map.m_flags & EROFS_MAP_MAPPED)) {
			chunk = erofs_get_unhashed_chunk(dst_sb, 0, EROFS_NULL_ADDR, 0);
		} else {
			struct erofs_map_dev mdev = {
				.m_deviceid = map.m_deviceid,
				.m_pa = map.m_pa,
			};

			ret = erofs_rebuild_map_dev(params, inode, &mdev);
			if (ret)
				goto err;
			chunk = erofs_get_unhashed_chunk(dst_sb, mdev.m_deviceid,
					erofs_blknr(inode->sbi, mdev.m_pa), 0);
		}
		if (IS_ERR(chunk)) {
			ret = PTR_ERR(chunk);
			goto err;
		}
		idx++->chunk = chunk;
	}
	inode->datalayout = EROFS_INODE_CHUNK_BASED;
	inode->u.chunkbits = chunkbits;
	inode->u.chunkformat = EROFS_CHUNK_FORMAT_INDEXES;
	inode->u.chunkformat |= chunkbits - dst_sb->blkszbits;
	return 0;
err:
	free(inode->chunkindexes);
	inode->chunkindexes = NULL;
	return ret;
}

static int erofs_rebuild_write_blob_index(struct erofs_rebuild_params *params,
					  struct erofs_inode *inode)
{
	int z_erofs_rebuild_load_metadata(struct erofs_rebuild_params *params,
					  struct erofs_inode *inode);

	if (is_inode_layout_compression(inode))
		return z_erofs_rebuild_load_metadata(params, inode);
	return erofs_rebuild_load_chunk_index(params, inode);
}

static int erofs_rebuild_write_full_data(struct erofs_inode *inode)
{
	struct erofs_sb_info *src_sbi = inode->sbi;
	int err = 0;

	if (inode->datalayout == EROFS_INODE_FLAT_PLAIN) {
		if (inode->u.i_blkaddr == EROFS_NULL_ADDR) {
			if (inode->i_size)
				return -EFSCORRUPTED;
			return 0;
		}
		inode->rebuild_blobpath = strdup(src_sbi->dif0.src_path);
		if (!inode->rebuild_blobpath)
			return -ENOMEM;
		inode->rebuild_src_dataoff =
			erofs_pos(src_sbi, erofs_inode_dev_baddr(inode));
		inode->datasource = EROFS_INODE_DATA_SOURCE_REBUILD_BLOB;
	} else if (inode->datalayout == EROFS_INODE_FLAT_INLINE) {
		erofs_blk_t nblocks = erofs_blknr(src_sbi, inode->i_size);
		unsigned int inline_size = inode->i_size % erofs_blksiz(src_sbi);

		if (nblocks > 0 && inode->u.i_blkaddr != EROFS_NULL_ADDR) {
			inode->rebuild_blobpath = strdup(src_sbi->dif0.src_path);
			if (!inode->rebuild_blobpath)
				return -ENOMEM;
			inode->rebuild_src_dataoff =
				erofs_pos(src_sbi,
					  erofs_inode_dev_baddr(inode));
			inode->datasource = EROFS_INODE_DATA_SOURCE_REBUILD_BLOB;
		}

		inode->idata_size = inline_size;
		if (inline_size > 0) {
			struct erofs_vfile vf;
			erofs_off_t tail_offset = erofs_pos(src_sbi, nblocks);

			inode->idata = malloc(inline_size);
			if (!inode->idata)
				return -ENOMEM;
			err = erofs_iopen(&vf, inode);
			if (err) {
				free(inode->idata);
				inode->idata = NULL;
				return err;
			}
			err = erofs_pread(&vf, inode->idata, inline_size,
					  tail_offset);
			if (err) {
				free(inode->idata);
				inode->idata = NULL;
				return err;
			}
		}
	} else if (inode->datalayout == EROFS_INODE_CHUNK_BASED) {
		erofs_err("chunk-based files not yet supported: %s",
			  inode->i_srcpath);
		err = -EOPNOTSUPP;
	} else if (is_inode_layout_compression(inode)) {
		erofs_err("compressed files not yet supported: %s",
			  inode->i_srcpath);
		err = -EOPNOTSUPP;
	}
	return err;
}

static int erofs_rebuild_update_inode(struct erofs_rebuild_params *params,
				      struct erofs_inode *inode)
{
	enum erofs_rebuild_datamode datamode = params->datamode;
	int err = 0;

	switch (inode->i_mode & S_IFMT) {
	case S_IFCHR:
		if (erofs_inode_is_whiteout(inode))
			inode->i_parent->whiteouts = true;
		__erofs_fallthrough;
	case S_IFBLK:
	case S_IFIFO:
	case S_IFSOCK:
		inode->i_size = 0;
		erofs_dbg("\tdev: %d %d", erofs_os_major(inode->u.i_rdev),
			  erofs_os_minor(inode->u.i_rdev));
		inode->u.i_rdev = erofs_new_encode_dev(inode->u.i_rdev);
		break;
	case S_IFDIR:
		inode->i_nlink = 2;
		break;
	case S_IFLNK: {
		struct erofs_vfile vf;

		inode->i_link = malloc(inode->i_size + 1);
		if (!inode->i_link)
			return -ENOMEM;
		err = erofs_iopen(&vf, inode);
		if (err)
			return err;
		err = erofs_pread(&vf, inode->i_link, inode->i_size, 0);
		erofs_dbg("\tsymlink: %s -> %s", inode->i_srcpath, inode->i_link);
		break;
	}
	case S_IFREG:
		if (!inode->i_size) {
			inode->datalayout = EROFS_INODE_FLAT_PLAIN;
			inode->u.i_blkaddr = EROFS_NULL_ADDR;
			break;
		}
		if (datamode == EROFS_REBUILD_DATA_BLOB_INDEX)
			err = erofs_rebuild_write_blob_index(params, inode);
		else if (datamode == EROFS_REBUILD_DATA_RESVSP)
			inode->datasource = EROFS_INODE_DATA_SOURCE_RESVSP;
		else if (datamode == EROFS_REBUILD_DATA_FULL)
			err = erofs_rebuild_write_full_data(inode);
		else
			err = -EOPNOTSUPP;
		break;
	default:
		return -EINVAL;
	}
	return err;
}

struct erofs_rebuild_dir_context {
	/* @ctx.dir:  parent directory when itering erofs_iterate_dir() */
	struct erofs_dir_context ctx;
	struct erofs_inode *mergedir;	/* parent directory in the merged tree */
	union {
		struct erofs_rebuild_params *params;
		struct {
			u64 *nr_subdirs;
			unsigned int *i_nlink;
		};
	};
};

static int erofs_rebuild_dirent_iter(struct erofs_dir_context *ctx)
{
	struct erofs_rebuild_dir_context *rctx = (void *)ctx;
	struct erofs_inode *mergedir = rctx->mergedir;
	struct erofs_inode *dir = ctx->dir;
	struct erofs_inode *inode, *candidate;
	struct erofs_inode src;
	struct erofs_dentry *d;
	char *path, *dname;
	bool dumb;
	int ret;

	if (ctx->dot_dotdot)
		return 0;

	ret = asprintf(&path, "%s/%.*s", rctx->mergedir->i_srcpath,
		       ctx->de_namelen, ctx->dname);
	if (ret < 0)
		return ret;

	erofs_dbg("parsing %s", path);
	dname = path + strlen(mergedir->i_srcpath) + 1;

	d = erofs_rebuild_get_dentry(mergedir, dname, false,
				     &dumb, &dumb, false);
	if (IS_ERR(d)) {
		ret = PTR_ERR(d);
		goto out;
	}

	ret = 0;
	if (d->type != EROFS_FT_UNKNOWN) {
		/*
		 * bail out if the file exists in the upper layers.  (Note that
		 * extended attributes won't be merged too even for dirs.)
		 */
		if (!S_ISDIR(d->inode->i_mode) || d->inode->opaque)
			goto out;

		/* merge directory entries */
		src = (struct erofs_inode) {
			.sbi = dir->sbi,
			.nid = ctx->de_nid
		};
		ret = erofs_read_inode_from_disk(&src);
		if (ret)
			goto out;
		mergedir = d->inode;
		if (!S_ISDIR(src.i_mode)) {
			/*
			 * The upper directory hides this whiteout or other
			 * non-directory, but older layers must stay hidden as
			 * well, as overlayfs stops its lookup here.  Mark the
			 * merged directory opaque to stop both the current
			 * tree merge and a later overlayfs merge.
			 */
			ret = erofs_set_ovl_xattr(mergedir,
						  EROFS_OVL_XATTR_OPAQUE,
						  "y", 1);
			goto out;
		}
		/*
		 * The lower directory is opaque, so layers below it must stay
		 * hidden.  Preserve that property on the merged directory.
		 */
		if (erofs_has_ovl_xattr(&src, EROFS_OVL_XATTR_OPAQUE))
			ret = erofs_set_ovl_xattr(mergedir,
						  EROFS_OVL_XATTR_OPAQUE,
						  "y", 1);
		erofs_inode_free_xattrs(&src);
		if (ret)
			goto out;
		inode = dir = &src;
	} else {
		u64 nid;

		DBG_BUGON(mergedir != d->inode);
		inode = erofs_new_inode(dir->sbi);
		if (IS_ERR(inode)) {
			ret = PTR_ERR(inode);
			goto out;
		}

		/* reuse i_ino[0] to read nid in source fs */
		nid = inode->i_ino[0];
		inode->sbi = dir->sbi;
		inode->nid = ctx->de_nid;
		ret = erofs_read_inode_from_disk(inode);
		if (ret)
			goto out;

		/* restore nid in new generated fs */
		inode->i_ino[1] = inode->i_ino[0];
		inode->i_ino[0] = nid;
		inode->dev = inode->sbi->dev;

		if (S_ISREG(inode->i_mode) && inode->i_nlink > 1 &&
		    (candidate = erofs_iget(inode->dev, ctx->de_nid))) {
			/* hardlink file */
			erofs_iput(inode);
			inode = candidate;
			if (S_ISDIR(inode->i_mode)) {
				erofs_err("hardlink directory not supported");
				ret = -EISDIR;
				goto out;
			}
			inode->i_nlink++;
			erofs_dbg("\thardlink: %s -> %s", path, inode->i_srcpath);
		} else {
			ret = erofs_read_xattrs_from_disk(inode);
			if (ret) {
				erofs_iput(inode);
				goto out;
			}

			inode->i_parent = d->inode;
			inode->i_srcpath = path;
			path = NULL;
			inode->i_ino[1] = inode->nid;
			inode->i_nlink = 1;

			ret = erofs_rebuild_update_inode(rctx->params, inode);
			if (ret) {
				erofs_iput(inode);
				goto out;
			}

			erofs_insert_ihash(inode);
			mergedir = dir = inode;
		}

		d->inode = inode;
		d->type = erofs_mode_to_ftype(inode->i_mode);
	}

	if (S_ISDIR(inode->i_mode)) {
		struct erofs_rebuild_dir_context nctx = *rctx;

		nctx.mergedir = mergedir;
		nctx.ctx.dir = dir;
		ret = erofs_iterate_dir(&nctx.ctx, false);
		if (ret)
			goto out;
	}

	/* reset sbi, nid after subdirs are all loaded for the final dump */
	inode->sbi = rctx->params->mergeroot->sbi;
	inode->nid = EROFS_NID_UNALLOCATED;
out:
	free(path);
	return ret;
}

int erofs_rebuild_load_tree(struct erofs_rebuild_params *params)
{
	struct erofs_sb_info *dst_sbi = params->mergeroot->sbi;
	struct erofs_sb_info *sbi = params->sbi;
	struct erofs_inode inode = {};
	struct erofs_rebuild_dir_context ctx;
	char uuid_str[37];
	char *fsid = sbi->dif0.src_path;
	int ret;

	if (!fsid) {
		erofs_uuid_unparse_lower(sbi->uuid, uuid_str);
		fsid = uuid_str;
	}

	ret = erofs_read_superblock(sbi);
	if (ret) {
		erofs_err("failed to read superblock of %s", fsid);
		return ret;
	}

	if (params->datamode == EROFS_REBUILD_DATA_BLOB_INDEX) {
		if (erofs_sb_has_48bit(sbi) && !erofs_sb_has_48bit(dst_sbi)) {
			erofs_err("%s requires 48-bit addressing", fsid);
			return -EOPNOTSUPP;
		}
		if (erofs_sb_has_ztailpacking(sbi))
			erofs_sb_set_ztailpacking(dst_sbi);
		if (erofs_sb_has_dedupe(sbi))
			erofs_sb_set_dedupe(dst_sbi);
		if (erofs_sb_has_big_pcluster(sbi) &&
		    !erofs_sb_has_big_pcluster(dst_sbi)) {
			erofs_err("failed to load tree from image %d with big pclusters",
				  sbi->dev);
			ret = -EOPNOTSUPP;
			goto out;
		}
	}

	inode.nid = sbi->root_nid;
	inode.sbi = sbi;
	ret = erofs_read_inode_from_disk(&inode);
	if (ret) {
		erofs_err("failed to read root inode of %s", fsid);
		goto out;
	}
	inode.i_srcpath = strdup("/");
	if (!inode.i_srcpath) {
		ret = -ENOMEM;
		goto out;
	}

	ctx = (struct erofs_rebuild_dir_context) {
		.ctx.dir = &inode,
		.ctx.cb = erofs_rebuild_dirent_iter,
		.mergedir = params->mergeroot,
		.params = params,
	};
	ret = erofs_iterate_dir(&ctx.ctx, false);
out:
	free(inode.i_srcpath);
	return ret;
}

static int erofs_rebuild_basedir_dirent_iter(struct erofs_dir_context *ctx)
{
	struct erofs_rebuild_dir_context *rctx = (void *)ctx;
	struct erofs_inode *mergedir = rctx->mergedir;
	struct erofs_inode *dir = ctx->dir;
	struct erofs_dentry *d;
	char *dname;
	bool dumb;
	int ret;

	if (ctx->dot_dotdot)
		return 0;

	dname = erofs_os_strndup(ctx->dname, ctx->de_namelen);
	if (!dname)
		return -ENOMEM;
	d = erofs_rebuild_get_dentry(mergedir, dname, false,
				     &dumb, &dumb, false);
	if (IS_ERR(d)) {
		ret = PTR_ERR(d);
		goto out;
	}

	ret = 0;
	if (d->type == EROFS_FT_UNKNOWN) {
		d->nid = ctx->de_nid;
		d->type = ctx->de_ftype;
		d->flags |= EROFS_DENTRY_FLAG_VALIDNID;
		if (d->type == EROFS_FT_DIR)
			d->flags |= EROFS_DENTRY_FLAG_FIXUP_PNID;
		if (!mergedir->whiteouts && erofs_dentry_is_wht(dir->sbi, d))
			mergedir->whiteouts = true;
		*rctx->i_nlink += (ctx->de_ftype == EROFS_FT_DIR);
		++*rctx->nr_subdirs;
	} else if (__erofs_unlikely(d->flags & EROFS_DENTRY_FLAG_VALIDNID)) {
		/* The base image appears to be corrupted */
		DBG_BUGON(1);
		ret = -EFSCORRUPTED;
	} else if (S_ISDIR(d->inode->i_mode)) {
		struct erofs_inode *inode = d->inode;

		if (ctx->de_ftype != EROFS_FT_DIR &&
		    ctx->de_ftype != EROFS_FT_UNKNOWN) {
			/*
			 * the upper directory hides this whiteout or other
			 * non-directory, so older layers stay hidden too
			 */
			ret = erofs_set_ovl_xattr(inode,
					EROFS_OVL_XATTR_OPAQUE, "y", 1);
		} else {
			/* update sub-directories only for recursively loading */
			erofs_remove_ihash(inode);
			inode->dev = dir->sbi->dev;
			inode->i_ino[1] = ctx->de_nid;
			erofs_insert_ihash(inode);
		}
	}
out:
	free(dname);
	return ret;
}

int erofs_rebuild_load_basedir(struct erofs_inode *dir, u64 *nr_subdirs,
			       unsigned int *i_nlink)
{
	struct erofs_inode fakeinode = {
		.sbi = dir->sbi,
		.nid = dir->i_ino[1],
	};
	struct erofs_rebuild_dir_context ctx;
	int ret;

	ret = erofs_read_inode_from_disk(&fakeinode);
	if (ret) {
		erofs_err("failed to read inode @ %llu", fakeinode.nid);
		return ret;
	}

	/* Inherit the maximum xattr size for the root directory */
	if (__erofs_unlikely(IS_ROOT(dir)))
		dir->xattr_isize = fakeinode.xattr_isize;

	/*
	 * May be triggered if ftype == EROFS_FT_UNKNOWN, which is impossible
	 * with the current mkfs.
	 */
	if (__erofs_unlikely(!S_ISDIR(fakeinode.i_mode))) {
		DBG_BUGON(1);
		return 0;
	}

	/* the lower opaque directory gets merged */
	if (erofs_has_ovl_xattr(&fakeinode, EROFS_OVL_XATTR_OPAQUE))
		ret = erofs_set_ovl_xattr(dir, EROFS_OVL_XATTR_OPAQUE, "y", 1);
	erofs_inode_free_xattrs(&fakeinode);
	if (ret)
		return ret;

	ctx = (struct erofs_rebuild_dir_context) {
		.ctx.dir = &fakeinode,
		.ctx.cb = erofs_rebuild_basedir_dirent_iter,
		.mergedir = dir,
		.nr_subdirs = nr_subdirs,
		.i_nlink = i_nlink,
	};
	return erofs_iterate_dir(&ctx.ctx, false);
}
