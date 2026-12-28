/* SPDX-License-Identifier: GPL-2.0+ OR MIT */
/*
 * Copyright (C) 2019 HUAWEI, Inc.
 *             http://www.huawei.com/
 * Copyright (C) 2025 Alibaba Cloud
 */
#ifndef __EROFS_LIB_LIBEROFS_COMPRESS_H
#define __EROFS_LIB_LIBEROFS_COMPRESS_H

#include "erofs/importer.h"

#define EROFS_CONFIG_COMPR_MAX_SZ	(4000 * 1024)
#define Z_EROFS_COMPR_QUEUE_SZ		(EROFS_CONFIG_COMPR_MAX_SZ * 2)

struct z_erofs_compress_ictx;

int z_erofs_drop_inline_pcluster(struct erofs_inode *inode);
int z_erofs_rebuild_prepare_layout(struct erofs_inode *inode);
void *erofs_prepare_compressed_file(struct erofs_importer *im,
				    struct erofs_inode *inode);
void erofs_bind_compressed_file_with_fd(struct z_erofs_compress_ictx *ictx,
					int fd, u64 fpos);
void z_erofs_free_metadata(struct erofs_inode *inode);
char *z_erofs_write_metadata(struct erofs_inode *inode);
int erofs_begin_compressed_file(struct z_erofs_compress_ictx *ictx);
int erofs_write_compressed_file(struct z_erofs_compress_ictx *ictx);

int erofs_begin_compress_dir(struct erofs_importer *im,
			     struct erofs_inode *inode);
int erofs_write_compress_dir(struct erofs_inode *inode, struct erofs_vfile *vf);

int z_erofs_compress_init(struct erofs_importer *im);
int z_erofs_compress_exit(struct erofs_sb_info *sbi);
bool z_erofs_has_compressors(struct erofs_sb_info *sbi);

int z_erofs_mt_global_exit(void);

#endif
