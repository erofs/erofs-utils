// SPDX-License-Identifier: GPL-2.0+ OR MIT
#define _GNU_SOURCE
#include <config.h>
#include "liberofs_file_delta.h"
#ifdef HAVE_ZLIB
#include <zlib.h>
#endif

#ifdef HAVE_LIBZSTD
#include <zstd.h>
#endif

#define QCOW2_MAGIC_STRING "QFI\xfb"
#define QCOW2_EXT_MAGIC_BACKING_FORMAT 0xe2792aca
#define QCOW2_INCOMPAT_COMPRESSION BIT_ULL(3)
#define QCOW2_COMPRESSION_TYPE_ZLIB 0
#define QCOW2_COMPRESSION_TYPE_ZSTD 1
#define QCOW_OFFSET 0x00fffffffffffe00ULL
/* indicate that the refcount of the referenced cluster is exactly one. */
#define QCOW_OFLAG_COPIED     BIT_ULL(63)
/* indicate that the cluster is compressed (they never have the copied flag) */
#define QCOW_OFLAG_COMPRESSED BIT_ULL(62)

struct QCowHeader {
	__be32 magic;
	__be32 version;
	__be64 backing_file_offset;
	__be32 backing_file_size;
	__be32 cluster_bits;
	__be64 size;
	__be32 crypt_method;
	__be32 l1_size;
	__be64 l1_table_offset;
	__be64 refcount_table_offset;
	__be32 refcount_table_clusters;
	__be32 nb_snapshots;
	__be64 snapshots_offset;

	/* Version 3 and later. */
	__be64 incompatible_features;
	__be64 compatible_features;
	__be64 autoclear_features;
	__be32 refcount_order;
	__be32 header_length;

	/* Additional fields. */
	u8 compression_type;
	u8 padding[7];
} __packed;

struct erofs_qcow2 {
	struct erofs_file_delta fdl;
	struct erofs_vfile *vf;
	struct erofs_vfile backing_vf, decoded;
	struct erofs_qcow2 *backing;
	dev_t dev;
	u64 ino;
	u64 size, file_size, l1_offset;
	u32 cluster_bits, version;
	u8 compression_type;
	bool raw;
};

static const struct erofs_file_delta_ops qcow2_ops;

static int qcow2_read(struct erofs_qcow2 *q, void *buf, size_t len, u64 pos)
{
	if (pos > q->file_size || len > q->file_size - pos)
		return -EFSCORRUPTED;
	return erofs_pread(q->vf, buf, len, pos);
}

static void qcow2_close(struct erofs_file_delta *fdl)
{
	struct erofs_qcow2 *q = container_of(fdl, struct erofs_qcow2, fdl);

	while (q) {
		struct erofs_qcow2 *backing = q->backing;

		if (q->decoded.fd >= 0)
			erofs_io_close(&q->decoded);
		if (q->backing_vf.fd >= 0)
			erofs_io_close(&q->backing_vf);
		free(q);
		q = backing;
	}
}

static struct erofs_qcow2 *qcow2_open(struct erofs_vfile *vf, bool raw,
				    char **next_path, bool *next_raw)
{
	u32 backing_length, header_length, l1_size, type, length;
	u64 backing_offset, extension;
	struct erofs_qcow2 *q;
	erofs_os_stat_t st;
	struct QCowHeader h = {};
	size_t extensions_size;
	u8 *extensions = NULL;
	bool backing_raw;
	char *name;
	int ret;

	*next_path = NULL;
	*next_raw = false;
	q = malloc(sizeof(*q));
	if (!q)
		return ERR_PTR(-ENOMEM);
	*q = (struct erofs_qcow2) {
		.decoded.fd = -1,
		.backing_vf.fd = -1,
		.fdl.ops = &qcow2_ops,
		.vf = vf,
		.raw = raw,
	};
	ret = erofs_io_fstat(q->vf, &st);
	if (ret)
		goto fail;
	q->dev = st.st_dev;
	q->ino = st.st_ino;
	q->file_size = st.st_size;
	if (raw) {
		q->size = q->file_size;
		return q;
	}
	BUILD_BUG_ON(sizeof(h) != 112);
	header_length = min_t(u64, sizeof(h), q->file_size);
	ret = qcow2_read(q, &h, header_length, 0);
	if (ret)
		goto fail;
	ret = -EFSCORRUPTED;
	q->version = be32_to_cpu(h.version);
	if (memcmp(&h.magic, QCOW2_MAGIC_STRING, sizeof(QCOW2_MAGIC_STRING) - 1) ||
	    (q->version != 2 && q->version != 3))
		goto fail;
	backing_offset = be64_to_cpu(h.backing_file_offset);
	backing_length = be32_to_cpu(h.backing_file_size);
	q->cluster_bits = be32_to_cpu(h.cluster_bits);
	q->size = be64_to_cpu(h.size);
	l1_size = be32_to_cpu(h.l1_size);
	q->l1_offset = be64_to_cpu(h.l1_table_offset);
	if (q->cluster_bits < 9 || q->cluster_bits > 21 || q->size > INT64_MAX)
		goto fail;
	if ((l1_size && q->l1_offset < (1ULL << q->cluster_bits)) ||
	    q->l1_offset & ((1ULL << q->cluster_bits) - 1) ||
	    q->l1_offset > q->file_size ||
	    (u64)l1_size * 8 > q->file_size - q->l1_offset ||
	    (q->size && ((q->size - 1) >> (2 * q->cluster_bits - 3)) >= l1_size))
		goto fail;
	if (h.crypt_method) /* Encryption */ {
		ret = -EOPNOTSUPP;
		goto fail;
	}
	header_length = offsetof(struct QCowHeader, incompatible_features);
	if (q->version == 3) {
		if (be64_to_cpu(h.incompatible_features) & ~QCOW2_INCOMPAT_COMPRESSION) {
			ret = -EOPNOTSUPP;
			goto fail;
		}
		header_length = be32_to_cpu(h.header_length);
	}
	ret = -EFSCORRUPTED;
	extensions_size = min_t(u64, 1ULL << q->cluster_bits, q->file_size);
	if (header_length < (q->version == 3 ? 104 : 72) ||
	    header_length > extensions_size)
		goto fail;
	if (backing_offset) {
		if (backing_offset < header_length || backing_offset > extensions_size ||
		    !backing_length || backing_length > extensions_size - backing_offset)
			goto fail;
	} else if (backing_length) {
		goto fail;
	}
	if (header_length > offsetof(struct QCowHeader, compression_type))
		q->compression_type = h.compression_type;
	ret = -EOPNOTSUPP;
	if (q->compression_type > QCOW2_COMPRESSION_TYPE_ZSTD)
		goto fail;
	extensions_size -= header_length;
	extensions = malloc(extensions_size + 1);
	ret = -ENOMEM;
	if (!extensions)
		goto fail;
	ret = qcow2_read(q, extensions, extensions_size, header_length);
	if (ret)
		goto fail;
	backing_raw = false;
	for (extension = 0;;) {
		__be32 ext[2];

		ret = -EFSCORRUPTED;
		if (sizeof(ext) > extensions_size - extension ||
		    (backing_offset && header_length + extension + sizeof(ext) > backing_offset))
			goto fail;
		memcpy(ext, extensions + extension, sizeof(ext));
		type = be32_to_cpu(ext[0]);
		length = be32_to_cpu(ext[1]);
		if (!type)
			break;
		extension += 8;
		if (round_up((u64)length, 8) > extensions_size - extension)
			goto fail;
		if (type == QCOW2_EXT_MAGIC_BACKING_FORMAT) {
			ret = -EOPNOTSUPP;
			if (length == 3 && !memcmp(extensions + extension, "raw", 3))
				backing_raw = true;
			else if (length == 5 && !memcmp(extensions + extension, "qcow2", 5))
				backing_raw = false;
			else
				goto fail;
		}
		extension += round_up((u64)length, 8);
	}
	if (!backing_offset)
		goto out;
	name = (char *)extensions + backing_offset - header_length;
	ret = -EINVAL;
	if (memchr(name, 0, backing_length))
		goto fail;
	name[backing_length] = 0;
	ret = -ENOMEM;
	*next_path = strdup(name);
	if (!*next_path)
		goto fail;
	*next_raw = backing_raw;
out:
	free(extensions);
	return q;
fail:
	free(extensions);
	qcow2_close(&q->fdl);
	return ERR_PTR(ret);
}

/* Materialize compressed data in a raw scratch container for delta callers. */
static int qcow2_compressed(struct erofs_qcow2 *q, u64 entry, u64 pos,
			    struct erofs_delta_map *map)
{
	u64 cluster = 1ULL << q->cluster_bits;
	unsigned int shift = 62 - (q->cluster_bits - 8);
	u64 offset = entry & ((1ULL << shift) - 1);
	u64 sectors = 1 + ((entry >> shift) & ((1ULL << (q->cluster_bits - 8)) - 1));
	u64 length;
	u8 *input, *output;
	int ret;

	if ((entry & QCOW_OFLAG_COPIED) || offset >> 56 || offset >= q->file_size)
		return -EFSCORRUPTED;
	length = min(sectors * 512 - (offset & 511), q->file_size - offset);
	if (length > cluster * 2)
		return -EFSCORRUPTED;
	input = malloc(length + cluster);
	if (!input)
		return -ENOMEM;
	output = input + length;
	ret = qcow2_read(q, input, length, offset);
	if (ret)
		goto out;
	switch (q->compression_type) {
#ifdef HAVE_ZLIB
	case QCOW2_COMPRESSION_TYPE_ZLIB: {
		z_stream stream = {};

		stream.next_in = input;
		stream.avail_in = length;
		stream.next_out = output;
		stream.avail_out = cluster;
		ret = inflateInit2(&stream, -12);
		if (ret != Z_OK) {
			ret = ret == Z_MEM_ERROR ? -ENOMEM : -EIO;
			goto out;
		}
		ret = inflate(&stream, Z_FINISH);
		inflateEnd(&stream);
		if ((ret != Z_STREAM_END && ret != Z_BUF_ERROR) || stream.total_out != cluster) {
			ret = -EFSCORRUPTED;
			goto out;
		}
		break;
	}
#endif
#ifdef HAVE_LIBZSTD
	case QCOW2_COMPRESSION_TYPE_ZSTD: {
		size_t framesize = ZSTD_findFrameCompressedSize(input, length);
		size_t decoded;

		ret = -EFSCORRUPTED;
		if (ZSTD_isError(framesize))
			goto out;
		decoded = ZSTD_decompress(output, cluster, input, framesize);
		if (ZSTD_isError(decoded) || decoded != cluster)
			goto out;
		break;
	}
#endif
	default:
		ret = -EOPNOTSUPP;
		goto out;
	}
	if (q->decoded.fd < 0) {
		q->decoded.fd = erofs_os_tmpfile();
		if (q->decoded.fd < 0) {
			ret = q->decoded.fd;
			goto out;
		}
	}
	ret = erofs_io_pwrite(&q->decoded, output, round_down(pos, cluster), cluster);
	if (ret >= 0) {
		ret = ret == cluster ? 0 : -EIO;
		map->vf = &q->decoded;
		map->sourceoffset = pos;
	}
out:
	free(input);
	return ret;
}

static erofs_off_t qcow2_alignment(struct erofs_file_delta *fdl)
{
	struct erofs_qcow2 *top = container_of(fdl, struct erofs_qcow2, fdl), *q;
	u64 boundary = top->size;

	for (q = top; q; q = q->backing) {
		/* Short backing files introduce an interior zero boundary. */
		if (q->size < top->size)
			boundary |= q->size;
		if (!q->raw)
			boundary |= 1ULL << q->cluster_bits;
	}
	return boundary ? boundary & -boundary : BIT_ULL(63);
}

static int qcow2_map(struct erofs_file_delta *fdl, struct erofs_delta_map *map)
{
	u64 pos = map->offset, end, entry, cluster, index;
	struct erofs_qcow2 *top, *q;
	__be64 disk;
	int ret;

	top = container_of(fdl, struct erofs_qcow2, fdl);
	map->length = 0;
	map->vf = NULL;
	map->sourceoffset = 0;
	while (pos < top->size) {
		end = top->size;
		for (q = top; q; q = q->backing) {
			if (pos >= q->size)
				break; /* A short backing file supplies zeroes. */
			end = min(end, q->size);
			if (q->raw) {
				map->vf = q->vf;
				map->sourceoffset = pos;
				break;
			}
			cluster = 1ULL << q->cluster_bits;
			end = min(end, round_down(pos, cluster) + cluster);
			index = pos >> (2 * q->cluster_bits - 3);
			ret = qcow2_read(q, &disk, sizeof(disk), q->l1_offset + index * 8);
			if (ret)
				return ret;
			entry = be64_to_cpu(disk);
			if (entry & ~(QCOW_OFLAG_COPIED | QCOW_OFFSET))
				return -EFSCORRUPTED;
			entry &= QCOW_OFFSET;
			if (!entry)
				continue;
			if (entry & (cluster - 1) || entry > q->file_size ||
			    cluster > q->file_size - entry)
				return -EFSCORRUPTED;
			index = (pos >> q->cluster_bits) & (cluster / 8 - 1);
			ret = qcow2_read(q, &disk, sizeof(disk), entry + index * 8);
			if (ret)
				return ret;
			entry = be64_to_cpu(disk);
			if (entry & QCOW_OFLAG_COMPRESSED) {
				ret = qcow2_compressed(q, entry, pos, map);
				if (ret)
					return ret;
				break;
			}
			if (entry & ~(QCOW_OFLAG_COPIED | QCOW_OFFSET | 1ULL) ||
			    (q->version == 2 && (entry & 1)))
				return -EFSCORRUPTED;
			if (entry & 1)
				break;
			entry &= QCOW_OFFSET;
			if (!entry)
				continue;
			if (entry & (cluster - 1) || entry > q->file_size ||
			    cluster > q->file_size - entry)
				return -EFSCORRUPTED;
			map->vf = q->vf;
			map->sourceoffset = entry + (pos & (cluster - 1));
			break;
		}
		if (q) {
			map->offset = pos;
			map->length = end - pos;
			return 0;
		}
		pos = end; /* Unallocated throughout the chain inherits the parent. */
	}
	return 0;
}

static const struct erofs_file_delta_ops qcow2_ops = {
	.get_alignment = qcow2_alignment,
	.map = qcow2_map,
	.close = qcow2_close,
	.name = "qcow2",
};

struct erofs_file_delta *erofs_qcow2_open(struct erofs_vfile *vf, const char *dir)
{
	struct erofs_qcow2 *top, *q, *layer, *ancestor;
	char *backing_path, *next_path;
	const char *separator = "/";
	size_t len = strlen(dir);
	bool backing_raw, next_raw, absolute;
	int ret;

	top = qcow2_open(vf, false, &backing_path, &backing_raw);
	if (IS_ERR(top))
		return ERR_CAST(top);
	if (!len || dir[len - 1] == '/')
		separator = "";
#if defined(_WIN32) && !defined(__CYGWIN__)
	else if (dir[len - 1] == '\\' || (len == 2 && dir[1] == ':'))
		separator = "";
	else
		separator = "\\";
#endif
	q = top;
	while (backing_path) {
		absolute = backing_path[0] == '/';
#if defined(_WIN32) && !defined(__CYGWIN__)
		absolute = absolute || backing_path[0] == '\\' ||
			(((backing_path[0] >= 'A' && backing_path[0] <= 'Z') ||
			  (backing_path[0] >= 'a' && backing_path[0] <= 'z')) &&
			 backing_path[1] == ':');
#endif
		if (!absolute) {
			if (asprintf(&next_path, "%s%s%s", dir, separator, backing_path) < 0) {
				ret = -ENOMEM;
				goto fail;
			}
			free(backing_path);
			backing_path = next_path;
		}
		q->backing_vf.fd = erofs_os_open(backing_path, O_RDONLY | O_BINARY);
		if (q->backing_vf.fd < 0) {
			ret = -errno;
			goto fail;
		}
		layer = qcow2_open(&q->backing_vf, backing_raw,
				   &next_path, &next_raw);
		free(backing_path);
		backing_path = next_path;
		if (IS_ERR(layer)) {
			ret = PTR_ERR(layer);
			goto fail;
		}
		q->backing = layer;
		if (!layer->raw) {
			for (ancestor = top; ancestor != layer; ancestor = ancestor->backing) {
				if (ancestor->dev == layer->dev && ancestor->ino == layer->ino) {
					ret = -ELOOP;
					goto fail;
				}
			}
		}
		q = layer;
		backing_raw = next_raw;
	}
	return &top->fdl;
fail:
	free(backing_path);
	qcow2_close(&top->fdl);
	return ERR_PTR(ret);
}
