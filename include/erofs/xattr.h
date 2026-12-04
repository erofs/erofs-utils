/* SPDX-License-Identifier: GPL-2.0+ OR MIT */
#ifndef __EROFS_XATTR_H
#define __EROFS_XATTR_H

#ifdef __cplusplus
extern "C"
{
#endif

#include "internal.h"

static inline unsigned int inlinexattr_header_size(struct erofs_inode *vi)
{
	return sizeof(struct erofs_xattr_ibody_header) +
		sizeof(u32) * vi->xattr_shared_count;
}

#define EROFS_INODE_XATTR_ICOUNT(_size)	({\
	u32 __size = le16_to_cpu(_size); \
	((__size) == 0) ? 0 : \
	(_size - sizeof(struct erofs_xattr_ibody_header)) / \
	sizeof(struct erofs_xattr_entry) + 1; })

struct erofs_importer;

enum erofs_ovl_xattr {
	EROFS_OVL_XATTR_OPAQUE,
	EROFS_OVL_XATTR_ORIGIN,
	EROFS_OVL_XATTR_IMPURE,
};

ssize_t erofs_sys_lsetxattr(const char *path, const char *name,
			    void *value, size_t size);

int erofs_xattr_init(struct erofs_sb_info *sbi);
int erofs_scan_file_xattrs(struct erofs_inode *inode);
void erofs_inode_clear_xattrs(struct erofs_inode *inode);
void erofs_inode_clear_digest(struct erofs_inode *inode);
int erofs_prepare_xattr_ibody(struct erofs_inode *inode, bool noroom);
char *erofs_export_xattr_ibody(struct erofs_inode *inode);
int erofs_load_shared_xattrs_from_path(struct erofs_sb_info *sbi, const char *path,
				       long inlinexattr_tolerance);
int erofs_build_shared_xattrs(struct erofs_sb_info *sbi,
			      long inlinexattr_tolerance);
int erofs_xattr_insert_name_prefix(const char *prefix);
int erofs_xattr_set_ishare_prefix(struct erofs_sb_info *sbi,
				  const char *prefix);
char *erofs_xattr_get_ishare_prefix(struct erofs_sb_info *sbi);
void erofs_xattr_cleanup_name_prefixes(void);
int erofs_xattr_flush_name_prefixes(struct erofs_importer *im, bool plain);
int erofs_xattr_prefixes_init(struct erofs_sb_info *sbi);
int __erofs_getxattr(struct erofs_inode *vi, const char *name,
		     char *buffer, size_t buffer_size, bool hidden);
int erofs_setxattr(struct erofs_inode *inode, int index, const char *name,
		   const void *value, size_t size);
int erofs_vfs_setxattr(struct erofs_inode *inode, const char *name,
		       const void *value, size_t size);
bool erofs_is_ovl_xattr(const char *name, enum erofs_ovl_xattr type);
int erofs_set_ovl_xattr(struct erofs_inode *inode, enum erofs_ovl_xattr type,
			const void *value, size_t size);
void erofs_clear_ovl_xattr(struct erofs_inode *inode, enum erofs_ovl_xattr type);
bool erofs_has_ovl_xattr(struct erofs_inode *inode, enum erofs_ovl_xattr type);
int erofs_read_xattrs_from_disk(struct erofs_inode *inode);

bool erofs_xattr_prefix_matches(const char *key, unsigned int *index,
				unsigned int *len);
void erofs_xattr_exit(struct erofs_sb_info *sbi);
void erofs_inode_free_xattrs(struct erofs_inode *inode);

#ifdef __cplusplus
}
#endif

#endif
