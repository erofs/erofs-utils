// SPDX-License-Identifier: GPL-2.0+ OR MIT
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "erofs/print.h"
#include "erofs/diskbuf.h"
#include "erofs/inode.h"
#include "erofs/list.h"
#include "erofs/tar.h"
#include "erofs/xattr.h"
#include "erofs/importer.h"
#if defined(HAVE_SYS_SYSMACROS_H)
#include <sys/sysmacros.h>
#endif
#if defined(HAVE_ZLIB)
#include <zlib.h>
#endif
#include "liberofs_base64.h"
#include "liberofs_cache.h"
#include "liberofs_chunk.h"
#include "liberofs_compress.h"
#include "liberofs_gzran.h"
#include "liberofs_rebuild.h"
#include "liberofs_sha256.h"

/* This file is a tape/volume header.  Ignore it on extraction.  */
#define GNUTYPE_VOLHDR 'V'

struct tar_header {
	char name[100];		/*   0-99 */
	char mode[8];		/* 100-107 */
	char uid[8];		/* 108-115 */
	char gid[8];		/* 116-123 */
	char size[12];		/* 124-135 */
	char mtime[12];		/* 136-147 */
	char chksum[8];		/* 148-155 */
	char typeflag;		/* 156-156 */
	char linkname[100];	/* 157-256 */
	char magic[6];		/* 257-262 */
	char version[2];	/* 263-264 */
	char uname[32];		/* 265-296 */
	char gname[32];		/* 297-328 */
	char devmajor[8];	/* 329-336 */
	char devminor[8];	/* 337-344 */
	char prefix[155];	/* 345-499 */
	char padding[12];	/* 500-512 (pad to exactly the 512 byte) */
};

#ifdef HAVE_LIBLZMA
#include <lzma.h>
struct erofs_iostream_liblzma {
	u8 inbuf[32768];
	lzma_stream strm;
	struct erofs_vfile vf;
	int magic;	/* the first byte of the input: its format (-1: none) */
	bool inend;	/* the input hit EOF: LZMA_FINISH from now on */
	bool streamend;	/* a stream ended: another one may follow */
	bool last;	/* the archive ended: read no stream after this one */
};

/* report why liblzma failed, as xz(1) words it: -ENOMEM or -EIO */
static int erofs_iostream_lzma_error(lzma_ret ret)
{
	static const char *const why[] = {
		[LZMA_MEM_ERROR] = "cannot allocate memory",
		[LZMA_MEMLIMIT_ERROR] = "memory usage limit reached",
		[LZMA_FORMAT_ERROR] = "file format not recognized",
		[LZMA_OPTIONS_ERROR] = "unsupported options",
		[LZMA_DATA_ERROR] = "compressed data is corrupt",
		[LZMA_BUF_ERROR] = "unexpected end of input",
	};

	erofs_err("failed to decompress xz input: %s (lzma_ret %d)",
		  (unsigned int)ret < ARRAY_SIZE(why) && why[ret] ?
		  why[ret] : "internal error (bug)", ret);
	return ret == LZMA_MEM_ERROR || ret == LZMA_MEMLIMIT_ERROR ?
		-ENOMEM : -EIO;
}

/*
 * Read more compressed input if lzma_code() has used it up: 0 or -errno.
 * Short reads (pipes) are not the end of the input: only a read of 0 is,
 * and LZMA_FINISH must then be passed on every later call (liblzma fails
 * with LZMA_PROG_ERROR if the action goes back to LZMA_RUN).
 */
static int erofs_iostream_lzma_input(struct erofs_iostream_liblzma *lzma)
{
	ssize_t ret;

	if (lzma->strm.avail_in || lzma->inend)
		return 0;
	ret = erofs_io_read_atleast(&lzma->vf, lzma->inbuf, 1,
				    sizeof(lzma->inbuf));
	if (ret < 0)
		return ret;
	lzma->strm.next_in = lzma->inbuf;
	lzma->strm.avail_in = ret;
	lzma->inend = !ret;
	if (lzma->magic < 0 && ret)
		lzma->magic = lzma->inbuf[0];
	return 0;
}

/*
 * Start decoding a stream, for each stream of the input.  Without
 * LZMA_CONCATENATED, lzma_code() returns LZMA_STREAM_END at the end of
 * every stream, rather than going on into what follows it.
 */
static int erofs_iostream_lzma_init(struct erofs_iostream_liblzma *lzma)
{
	lzma_ret ret = lzma_auto_decoder(&lzma->strm, UINT64_MAX, 0);

	return ret == LZMA_OK ? 0 : erofs_iostream_lzma_error(ret);
}

/*
 * After a stream, when more data is needed: the input may end, or go on
 * with a stream of the format it started with, as LZMA_CONCATENATED reads
 * it: .xz after stream padding (null bytes, a multiple of four), .lz with
 * no padding; .lzma holds one stream.  1 if a stream follows, 0 at the end
 * of the input, or -errno.
 */
static int erofs_iostream_lzma_next(struct erofs_iostream_liblzma *lzma)
{
	unsigned int pad = 0;
	int err;

	for (;;) {
		err = erofs_iostream_lzma_input(lzma);
		if (err)
			return err;
		if (!lzma->strm.avail_in || *lzma->strm.next_in ||
		    lzma->magic != 0xfd)
			break;
		++lzma->strm.next_in;
		--lzma->strm.avail_in;
		++pad;
	}
	if (pad & 3) {
		erofs_err("invalid xz stream padding");
		return -EIO;
	}
	if (!lzma->strm.avail_in)
		return 0;
	/* as lzma_auto_decoder() does, tell .xz by 0xfd and .lz by 'L' */
	if (*lzma->strm.next_in != lzma->magic ||
	    (lzma->magic != 0xfd && lzma->magic != 'L')) {
		erofs_err("unexpected data after an xz stream");
		return -EIO;
	}
	err = erofs_iostream_lzma_init(lzma);
	return err ?: 1;
}
#endif

#if defined(HAVE_ZLIB)
/*
 * --ungzip: decode with inflate(), so that a refill can return as soon as
 * the bytes asked for are there (gzread() reads until its own buffers are
 * full)
 */
struct erofs_iostream_zlib {
	u8 inbuf[32768];
	z_stream strm;
	struct erofs_vfile vf;
	enum {
		EROFS_GZ_START,		/* nothing decoded yet */
		EROFS_GZ_MEMBER,	/* inside a gzip member */
		EROFS_GZ_END,		/* a member ended: another may follow */
		EROFS_GZ_RAW,		/* not gzip: the input is the tar */
	} state;
	bool inend;	/* the input hit EOF */
	bool last;	/* the archive ended: decode no member after this one */
};

/*
 * Add at least @min bytes of input to what inflate() left, unless the input
 * ends first (inend is then set, and stays set): 0 or -errno.
 */
static int erofs_iostream_zlib_input(struct erofs_iostream_zlib *gz,
				     unsigned int min)
{
	z_stream *strm = &gz->strm;
	ssize_t ret;

	if (gz->inend)
		return 0;
	if (strm->avail_in)
		memmove(gz->inbuf, strm->next_in, strm->avail_in);
	ret = erofs_io_read_atleast(&gz->vf, gz->inbuf + strm->avail_in, min,
				    sizeof(gz->inbuf) - strm->avail_in);
	if (ret < 0)
		return ret;
	strm->next_in = gz->inbuf;
	strm->avail_in += ret;
	gz->inend = ret < min;
	return 0;
}

/*
 * Decode until the buffer holds @want bytes or the input ends: 0 or -errno.
 * More input is read only when no more output can be made without it.  As
 * gzread() does, a member may follow another, and input that does not
 * start with one is read as it is.  Where a member ends and more is
 * needed, the input must end or go on with another member; and once the
 * archive has ended (last), nothing after its member is read.
 */
static int erofs_iostream_gunzip(struct erofs_iostream *ios,
				 unsigned int want)
{
	struct erofs_iostream_zlib *gz = ios->handler;
	z_stream *strm = &gz->strm;
	unsigned int n;
	int ret;

	while (ios->tail < want) {
		if (gz->state == EROFS_GZ_MEMBER) {
			strm->next_out = (u8 *)ios->buffer + ios->tail;
			strm->avail_out = ios->bufsize - ios->tail;
			ret = inflate(strm, Z_NO_FLUSH);
			ios->tail = ios->bufsize - strm->avail_out;
			if (ret == Z_STREAM_END) {
				gz->state = EROFS_GZ_END;
			} else if (ret == Z_BUF_ERROR && !gz->inend) {
				/* no progress: inflate() needs more input */
				ret = erofs_iostream_zlib_input(gz, 1);
				if (ret)
					return ret;
			} else if (ret == Z_BUF_ERROR) {
				/* the input ends inside a member */
				goto eof;
			} else if (ret != Z_OK) {
				erofs_err("failed to decompress gzip input: %s",
					  strm->msg ?: zError(ret));
				return ret == Z_MEM_ERROR ? -ENOMEM : -EIO;
			}
			continue;
		}
		if (gz->last) {
			ios->feof = true;
			break;
		}
		if (gz->state != EROFS_GZ_RAW) {
			/* the start of the input or the end of a member */
			if (strm->avail_in < 2) {
				ret = erofs_iostream_zlib_input(gz,
						2 - strm->avail_in);
				if (ret)
					return ret;
			}
			if (strm->avail_in >= 2 && strm->next_in[0] == 0x1f &&
			    strm->next_in[1] == 0x8b) {
				inflateReset(strm);
				gz->state = EROFS_GZ_MEMBER;
				continue;
			}
			if (gz->state == EROFS_GZ_END && strm->avail_in) {
				erofs_err("unexpected data after a gzip member");
				return -EIO;
			}
			if (gz->state == EROFS_GZ_END) {
				ios->feof = true;
				break;
			}
			/* an empty input, which gzip -d rejects too */
			if (!strm->avail_in)
				goto eof;
			gz->state = EROFS_GZ_RAW;
		}
		if (!strm->avail_in) {
			ret = erofs_iostream_zlib_input(gz, 1);
			if (ret)
				return ret;
			if (!strm->avail_in) {
				ios->feof = true;
				break;
			}
		}
		n = min_t(unsigned int, strm->avail_in,
			  ios->bufsize - ios->tail);
		memcpy(ios->buffer + ios->tail, strm->next_in, n);
		strm->next_in += n;
		strm->avail_in -= n;
		ios->tail += n;
	}
	return 0;
eof:
	erofs_err("failed to decompress gzip input: unexpected end of file");
	return -EIO;
}
#endif

void erofs_iostream_close(struct erofs_iostream *ios)
{
	free(ios->buffer);
	if (ios->decoder == EROFS_IOS_DECODER_GZIP) {
#if defined(HAVE_ZLIB)
		struct erofs_iostream_zlib *gz = ios->handler;

		inflateEnd(&gz->strm);
		erofs_io_close(&gz->vf);
		free(gz);
#endif
		return;
	} else if (ios->decoder == EROFS_IOS_DECODER_LIBLZMA) {
#if defined(HAVE_LIBLZMA)
		lzma_end(&ios->lzma->strm);
		erofs_io_close(&ios->lzma->vf);
		free(ios->lzma);
#endif
		return;
	} else if (ios->decoder == EROFS_IOS_DECODER_GZRAN) {
		erofs_gzran_builder_final(ios->gb);
		return;
	}
	erofs_io_close(&ios->vf);
}

int erofs_iostream_open(struct erofs_iostream *ios, int fd, int decoder)
{
	s64 fsz;

	ios->feof = false;
	ios->tail = ios->head = 0;
	ios->decoder = decoder;
	ios->dumpfd = -1;
	if (decoder == EROFS_IOS_DECODER_GZIP) {
#if defined(HAVE_ZLIB)
		struct erofs_iostream_zlib *gz;
		int ret;

		gz = calloc(1, sizeof(*gz));
		if (!gz)
			return -ENOMEM;
		gz->vf = (struct erofs_vfile){ .fd = fd };
		/* gzip only, as gzread() */
		ret = inflateInit2(&gz->strm, 15 + 16);
		if (ret != Z_OK) {
			free(gz);
			return ret == Z_MEM_ERROR ? -ENOMEM : -EFAULT;
		}
		ios->handler = gz;
		ios->sz = fsz = 0;
		ios->bufsize = 32768;
#else
		return -EOPNOTSUPP;
#endif
	} else if (decoder == EROFS_IOS_DECODER_LIBLZMA) {
#ifdef HAVE_LIBLZMA
		int ret;

		ios->lzma = calloc(1, sizeof(*ios->lzma));
		if (!ios->lzma)
			return -ENOMEM;
		ios->lzma->vf = (struct erofs_vfile){ .fd = fd };
		ios->lzma->magic = -1;
		ios->lzma->strm = (lzma_stream)LZMA_STREAM_INIT;
		ret = erofs_iostream_lzma_init(ios->lzma);
		if (ret) {
			free(ios->lzma);
			return ret;
		}
		ios->sz = fsz = 0;
		ios->bufsize = 32768;
#else
		return -EOPNOTSUPP;
#endif
	} else if (decoder == EROFS_IOS_DECODER_GZRAN) {
		ios->vf.fd = fd;
		ios->feof = false;
		ios->sz = 0;
		ios->bufsize = EROFS_GZRAN_WINSIZE * 2;
		ios->gb = erofs_gzran_builder_init(&ios->vf, 4194304);
		if (IS_ERR(ios->gb))
			return PTR_ERR(ios->gb);
	} else {
		ios->vf.fd = fd;
		fsz = erofs_os_lseek(fd, 0, SEEK_END);
		if (fsz <= 0) {
			ios->feof = !fsz;
			ios->sz = 0;
		} else {
			ios->sz = fsz;
			if (erofs_os_lseek(fd, 0, SEEK_SET))
				return -EIO;
#ifdef HAVE_POSIX_FADVISE
			if (posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL))
				erofs_warn("failed to fadvise: %s, ignored.",
					   erofs_strerror(-errno));
#endif
		}
		ios->bufsize = 32768;
	}

	do {
		ios->buffer = malloc(ios->bufsize);
		if (ios->buffer)
			break;
		ios->bufsize >>= 1;
	} while (ios->bufsize >= 1024);

	if (!ios->buffer)
		return -ENOMEM;
	return 0;
}

int erofs_iostream_read(struct erofs_iostream *ios, void **buf, u64 bytes)
{
	unsigned int rabytes = ios->tail - ios->head;
	int ret;

	if (rabytes >= bytes) {
		*buf = ios->buffer + ios->head;
		ios->head += bytes;
		return bytes;
	}

	if (ios->head) {
		memmove(ios->buffer, ios->buffer + ios->head, rabytes);
		ios->head = 0;
		ios->tail = rabytes;
	}

	if (!ios->feof) {
		if (ios->decoder == EROFS_IOS_DECODER_GZIP) {
#if defined(HAVE_ZLIB)
			ret = erofs_iostream_gunzip(ios,
					min_t(u64, bytes, ios->bufsize));
			if (ret)
				return ret;
			ret = ios->tail - rabytes;
#else
			return -EOPNOTSUPP;
#endif
		} else if (ios->decoder == EROFS_IOS_DECODER_LIBLZMA) {
#ifdef HAVE_LIBLZMA
			struct erofs_iostream_liblzma *lzma = ios->lzma;
			bool more = false;
			lzma_ret ret2;

			lzma->strm.next_out = (u8 *)ios->buffer + rabytes;
			lzma->strm.avail_out = ios->bufsize - rabytes;
			/*
			 * decode until the buffer holds @bytes (or is full) or
			 * the input ends; one call may give less, and input is
			 * read only once lzma_code() has used up what it has
			 */
			while (lzma->strm.avail_out &&
			       ios->bufsize - lzma->strm.avail_out < bytes) {
				if (more) {
					ret = erofs_iostream_lzma_input(lzma);
					if (ret)
						return ret;
				}
				if (lzma->streamend) {
					ret = lzma->last ? 0 :
						erofs_iostream_lzma_next(lzma);
					if (ret < 0)
						return ret;
					if (!ret) {
						ios->feof = true;
						break;
					}
					lzma->streamend = false;
				}
				ret2 = lzma_code(&lzma->strm, lzma->inend ?
						 LZMA_FINISH : LZMA_RUN);
				if (ret2 == LZMA_STREAM_END)
					lzma->streamend = true;
				else if (ret2 != LZMA_OK)
					return erofs_iostream_lzma_error(ret2);
				more = ret2 == LZMA_OK;
			}
			ret = ios->bufsize - rabytes - lzma->strm.avail_out;
			ios->tail += ret;
#else
			return -EOPNOTSUPP;
#endif
		} else if (ios->decoder == EROFS_IOS_DECODER_GZRAN) {
			ret = erofs_gzran_builder_read(ios->gb, ios->buffer + rabytes);
			if (ret < 0)
				return ret;
			ios->tail += ret;
			DBG_BUGON(ios->tail > ios->bufsize);
			if (!ret)
				ios->feof = true;
		} else {
			unsigned int want = min_t(u64, bytes, ios->bufsize);

			/* at least what is asked for, at most the buffer */
			ret = erofs_io_read_atleast(&ios->vf,
					ios->buffer + rabytes, want - rabytes,
					ios->bufsize - rabytes);
			if (ret < 0)
				return ret;
			ios->tail += ret;
			/* fewer bytes than asked for only at the end */
			if (ios->tail < want)
				ios->feof = true;
		}
		if (__erofs_unlikely(ios->dumpfd >= 0))
			if (write(ios->dumpfd, ios->buffer + rabytes, ret) < ret)
				erofs_err("failed to dump %d bytes of the raw stream: %s",
					  ret, erofs_strerror(-errno));
	}
	*buf = ios->buffer;
	ret = min_t(int, ios->tail, min_t(u64, bytes, INT_MAX));
	ios->head = ret;
	return ret;
}

int erofs_iostream_bread(struct erofs_iostream *ios, void *buf, u64 bytes)
{
	u64 rem = bytes;
	u8 *dst = buf;
	void *src;
	int ret;

	do {
		ret = erofs_iostream_read(ios, &src, rem);
		if (ret < 0)
			return ret;
		memcpy(dst, src, ret);
		dst += ret;
		rem -= ret;
	} while (rem && ret);

	return bytes - rem;
}

/* skip @sz bytes: 0, -EIO if the stream ends first, or another -errno */
int erofs_iostream_lskip(struct erofs_iostream *ios, u64 sz)
{
	unsigned int rabytes = ios->tail - ios->head;
	int ret;
	void *dummy;

	if (rabytes >= sz) {
		ios->head += sz;
		return 0;
	}

	sz -= rabytes;
	ios->head = ios->tail = 0;
	if (ios->feof)
		return -EIO;

	if (ios->sz && __erofs_likely(ios->dumpfd < 0)) {
		off_t cur = erofs_io_lseek(&ios->vf, sz, SEEK_CUR);

		if (cur < 0)
			return cur;
		return (u64)cur > ios->sz ? -EIO : 0;
	}

	do {
		ret = erofs_iostream_read(ios, &dummy, sz);
		if (ret < 0)
			return ret;
		sz -= ret;
	} while (!(ios->feof || !ret || !sz));

	return sz ? -EIO : 0;
}

/*
 * At the end of the archive, decode the rest of the gzip member or xz
 * stream that it ends in, so that its integrity check covers all that was
 * imported (and a dump file gets the rest of it), but read nothing after
 * it: the writer of a pipe may keep it open.  No more bytes come after
 * this (feof), however often it is called: 0 or -errno.
 */
static int erofs_iostream_finish(struct erofs_iostream *ios)
{
	void *buf;
	int ret;

	if (ios->decoder == EROFS_IOS_DECODER_GZIP) {
#if defined(HAVE_ZLIB)
		struct erofs_iostream_zlib *gz = ios->handler;

		gz->last = true;
#endif
	} else if (ios->decoder == EROFS_IOS_DECODER_LIBLZMA) {
#ifdef HAVE_LIBLZMA
		ios->lzma->last = true;
#endif
	} else {
		ios->feof = true;	/* no integrity check to verify */
	}
	while (!ios->feof) {
		ios->head = ios->tail;	/* the archive needs none of it */
		ret = erofs_iostream_read(ios, &buf, ios->bufsize);
		if (ret < 0)
			return ret;
	}
	ios->head = ios->tail;
	return 0;
}

static long long tarerofs_otoi(const char *ptr, int len)
{
	char inp[32];
	char *endp = inp;
	long long val;

	memcpy(inp, ptr, len);
	inp[len] = '\0';

	errno = 0;
	val = strtoll(inp, &endp, 8);
	if ((*endp == '\0' && endp == inp) |
	    (*endp != '\0' && *endp != ' '))
		errno = EINVAL;
	return val;
}

static long long tarerofs_parsenum(const char *ptr, int len)
{
	errno = 0;
	/*
	 * For fields containing numbers or timestamps that are out of range
	 * for the basic format, the GNU format uses a base-256 representation
	 * instead of an ASCII octal number.
	 */
	if (*(char *)ptr == '\200' || *(char *)ptr == '\377') {
		long long res = 0;

		while (--len)
			res = (res << 8) | (u8)*(++ptr);
		return res;
	}
	return tarerofs_otoi(ptr, len);
}

struct tarerofs_xattr_item {
	struct list_head list;
	char *kv;
	unsigned int len, namelen;
};

int tarerofs_insert_xattr(struct list_head *xattrs,
			  char *kv, int namelen, int len, bool skip)
{
	struct tarerofs_xattr_item *item;
	char *nv;

	DBG_BUGON(namelen >= len);
	list_for_each_entry(item, xattrs, list) {
		if (!strncmp(item->kv, kv, namelen + 1)) {
			if (skip)
				return 0;
			goto found;
		}
	}

	item = malloc(sizeof(*item));
	if (!item)
		return -ENOMEM;
	item->kv = NULL;
	item->namelen = namelen;
	namelen = 0;
	list_add_tail(&item->list, xattrs);
found:
	nv = realloc(item->kv, len);
	if (!nv)
		return -ENOMEM;
	item->kv = nv;
	item->len = len;
	memcpy(nv + namelen, kv + namelen, len - namelen);
	return 0;
}

int tarerofs_merge_xattrs(struct list_head *dst, struct list_head *src)
{
	struct tarerofs_xattr_item *item;

	list_for_each_entry(item, src, list) {
		int ret;

		ret = tarerofs_insert_xattr(dst, item->kv, item->namelen,
					    item->len, true);
		if (ret)
			return ret;
	}
	return 0;
}

void tarerofs_remove_xattrs(struct list_head *xattrs)
{
	struct tarerofs_xattr_item *item, *n;

	list_for_each_entry_safe(item, n, xattrs, list) {
		DBG_BUGON(!item->kv);
		free(item->kv);
		list_del(&item->list);
		free(item);
	}
}

int tarerofs_apply_xattrs(struct erofs_inode *inode, struct list_head *xattrs)
{
	struct tarerofs_xattr_item *item;
	int ret;

	list_for_each_entry(item, xattrs, list) {
		const char *v = item->kv + item->namelen + 1;
		unsigned int vsz = item->len - item->namelen - 1;

		if (item->len <= item->namelen - 1) {
			DBG_BUGON(item->len < item->namelen - 1);
			continue;
		}
		item->kv[item->namelen] = '\0';
		erofs_dbg("Recording xattr(%s)=\"%.*s\" (of %u bytes) to file %s",
			  item->kv, vsz, v, vsz, inode->i_srcpath);
		/* a .wh..wh..opq preceds trusted.overlay.opaque xattr  */
		if (inode->opaque &&
		    erofs_is_ovl_xattr(item->kv, EROFS_OVL_XATTR_OPAQUE))
			continue;
		if (erofs_is_ovl_xattr(item->kv, EROFS_OVL_XATTR_ORIGIN))
			inode->origin = true;
		if (erofs_is_ovl_xattr(item->kv, EROFS_OVL_XATTR_OPAQUE)) {
			erofs_clear_ovl_xattr(inode, EROFS_OVL_XATTR_OPAQUE);
			inode->opaque = S_ISDIR(inode->i_mode) &&
					vsz == 1 && v[0] == 'y';
		}
		ret = erofs_vfs_setxattr(inode, item->kv, v, vsz);
		if (ret == -ENODATA)
			erofs_err("Failed to set xattr(%s)=%.*s to file %s",
				  item->kv, vsz, v, inode->i_srcpath);
		else if (ret)
			return ret;
	}
	return 0;
}

static int tohex(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	else if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	else if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return -1;
}

static unsigned int url_decode(char *str, unsigned int len)
{
	const char *s = str;
	char *d = str;
	int d1, d2;

	for (; len && *s != '\0' && *s != '%'; ++d, ++s, --len);
	if (!len || *s == '\0')
		return d - str;

	while (len && *s != '\0') {
		if (*s == '%' && len > 2) {
			/* Try to convert % escape */
			d1 = tohex(s[1]), d2 = tohex(s[2]);

			/* Look good, consume three chars */
			if (d1 >= 0 && d2 >= 0) {
				s += 3;
				len -= 3;
				*d++ = (d1 << 4) | d2;
				continue;
			}
			/* Otherwise, treat '%' as normal char */
		}
		*d++ = *s++;
		--len;
	}
	return d - str;
}

int tarerofs_parse_pax_header(struct erofs_iostream *ios,
			      struct erofs_pax_header *eh, u32 size)
{
	char *buf, *p;
	int ret;

	buf = malloc((size_t)size + 1);
	if (!buf)
		return -ENOMEM;
	p = buf;

	ret = erofs_iostream_bread(ios, buf, size);
	if (ret != size) {
		if (ret >= 0) {
			erofs_err("unexpected end of file in a pax header");
			ret = -EIO;
		}
		goto out;
	}
	buf[size] = '\0';

	while (p < buf + size) {
		char *kv, *key, *value;
		int len, n;
		/* extended records are of the format: "LEN NAME=VALUE\n" */
		ret = sscanf(p, "%d %n", &len, &n);
		if (ret < 1 || len <= n || len > buf + size - p) {
			ret = -EIO;
			goto out;
		}
		kv = p + n;
		p += len;
		len -= n;

		if (p[-1] != '\n') {
			ret = -EIO;
			goto out;
		}
		p[-1] = '\0';

		value = memchr(kv, '=', p - kv);
		if (!value) {
			ret = -EIO;
			goto out;
		} else {
			long long lln;

			value++;

			if (!strncmp(kv, "path=", sizeof("path=") - 1)) {
				free(eh->path);
				if (!*value) {
					eh->path = NULL;
					continue;
				}
				eh->path = strdup(value);
				if (!eh->path) {
					ret = -ENOMEM;
					goto out;
				}
			} else if (!strncmp(kv, "linkpath=",
					sizeof("linkpath=") - 1)) {
				free(eh->link);
				eh->link = *value ? strdup(value) : NULL;
			} else if (!strncmp(kv, "mtime=",
					sizeof("mtime=") - 1)) {
				if (!*value) {
					eh->use_mtime = false;
					continue;
				}
				ret = sscanf(value, "%lld %n", &lln, &n);
				if(ret < 1) {
					ret = -EIO;
					goto out;
				}
				eh->st.st_mtime = lln;
				if (value[n] == '.') {
					unsigned int ns = 0;
					int digits = 0;

					while (value[n + 1] >= '0' &&
					       value[n + 1] <= '9') {
						if (digits < 9)
							ns = ns * 10 + value[n + 1] - '0';
						++digits;
						++n;
					}
					if (!digits || value[n + 1] != '\0') {
						ret = -EIO;
						goto out;
					}
					while (digits++ < 9)
						ns *= 10;
					if (ns && value[0] == '-') {
						if (check_sub_overflow(eh->st.st_mtime, (time_t)1,
								       &eh->st.st_mtime)) {
							ret = -EIO;
							goto out;
						}
						ns = 1000000000 - ns;
					}
					ST_MTIM_NSEC_SET(&eh->st, ns);
				} else if (value[n] != '\0') {
					ret = -EIO;
					goto out;
				} else {
					ST_MTIM_NSEC_SET(&eh->st, 0);
				}
				eh->use_mtime = true;
			} else if (!strncmp(kv, "size=",
					sizeof("size=") - 1)) {
				if (!*value) {
					eh->use_size = false;
					continue;
				}
				ret = sscanf(value, "%lld %n", &lln, &n);
				if(ret < 1 || value[n] != '\0') {
					ret = -EIO;
					goto out;
				}
				if (lln < 0) {
					erofs_err("invalid negative size=%lld in PAX header",
						  lln);
					ret = -EFSCORRUPTED;
					goto out;
				}
				eh->st.st_size = lln;
				eh->use_size = true;
			} else if (!strncmp(kv, "uid=", sizeof("uid=") - 1)) {
				if (!*value) {
					eh->use_uid = false;
					continue;
				}
				ret = sscanf(value, "%lld %n", &lln, &n);
				if(ret < 1 || value[n] != '\0') {
					ret = -EIO;
					goto out;
				}
				eh->st.st_uid = lln;
				eh->use_uid = true;
			} else if (!strncmp(kv, "gid=", sizeof("gid=") - 1)) {
				if (!*value) {
					eh->use_gid = false;
					continue;
				}
				ret = sscanf(value, "%lld %n", &lln, &n);
				if(ret < 1 || value[n] != '\0') {
					ret = -EIO;
					goto out;
				}
				eh->st.st_gid = lln;
				eh->use_gid = true;
			} else if (!strncmp(kv, "SCHILY.xattr.",
				   sizeof("SCHILY.xattr.") - 1)) {
				key = kv + sizeof("SCHILY.xattr.") - 1;
				--len; /* p[-1] == '\0' */
				ret = tarerofs_insert_xattr(&eh->xattrs, key,
						value - key - 1,
						len - (key - kv), false);
				if (ret)
					goto out;
			} else if (!strncmp(kv, "LIBARCHIVE.xattr.",
				   sizeof("LIBARCHIVE.xattr.") - 1)) {
				int namelen;

				key = kv + sizeof("LIBARCHIVE.xattr.") - 1;
				namelen = url_decode(key, value - key - 1);
				--len; /* p[-1] == '\0' */
				ret = erofs_base64_decode(value,
						len - (value - kv), (u8 *)value);
				if (ret < 0) {
					ret = -EFSCORRUPTED;
					goto out;
				}

				if (namelen != value - key - 1) {
					key[namelen] = '=';
					memmove(key + namelen + 1, value, ret);
					value = key + namelen + 1;
				}
				ret = tarerofs_insert_xattr(&eh->xattrs, key,
						namelen, namelen + 1 + ret, false);
				if (ret)
					goto out;
			} else {
				erofs_info("unrecognized pax keyword \"%s\", ignoring", kv);
			}
		}
	}
	ret = 0;
out:
	free(buf);
	return ret;
}

void tarerofs_remove_inode(struct erofs_inode *inode)
{
	struct erofs_dentry *d;

	--inode->i_nlink;
	if (!S_ISDIR(inode->i_mode))
		return;

	/* remove all subdirss */
	list_for_each_entry(d, &inode->i_subdirs, d_child) {
		if (!is_dot_dotdot(d->name))
			tarerofs_remove_inode(d->inode);
		erofs_iput(d->inode);
		d->inode = NULL;
	}
	--inode->i_parent->i_nlink;
}

static int tarerofs_write_uncompressed_file(struct erofs_inode *inode,
					    struct erofs_tarfile *tar)
{
	struct erofs_sb_info *sbi = inode->sbi;
	u8 ishare_xattr_prefix_id = sbi->ishare_xattr_prefix_id;
	erofs_blk_t nblocks;
	erofs_off_t pos;
	void *buf;
	int ret;
	struct sha256_state md;
	u8 out[32 + sizeof("sha256:") - 1];

	inode->datalayout = EROFS_INODE_FLAT_PLAIN;
	nblocks = DIV_ROUND_UP(inode->i_size, 1U << sbi->blkszbits);

	ret = erofs_allocate_inode_bh_data(inode, nblocks, 0);
	if (ret)
		return ret;

	if (ishare_xattr_prefix_id)
		erofs_sha256_init(&md);

	for (pos = 0; pos < inode->i_size; pos += ret) {
		ret = erofs_iostream_read(&tar->ios, &buf, inode->i_size - pos);
		if (ret <= 0) {
			if (!ret)
				ret = -EIO;
			break;
		}
		if (erofs_dev_write(sbi, 0, buf,
				    erofs_pos(sbi, inode->u.i_blkaddr) + pos,
				    ret)) {
			ret = -EIO;
			break;
		}
		if (ishare_xattr_prefix_id)
			erofs_sha256_process(&md, buf, ret);
	}
	inode->idata_size = 0;
	inode->datasource = EROFS_INODE_DATA_SOURCE_NONE;
	if (ret < 0)
		return ret;

	if (ishare_xattr_prefix_id) {
		erofs_sha256_done(&md, out + sizeof("sha256:") - 1);
		memcpy(out, "sha256:", sizeof("sha256:") - 1);
		ret = erofs_setxattr(inode, ishare_xattr_prefix_id, "",
				     out, sizeof(out));
		if (ret < 0)
			return ret;
	}

	return 0;
}

static int tarerofs_write_file_data(struct erofs_inode *inode,
				    struct erofs_tarfile *tar)
{
	void *buf;
	int fd, nread;
	u64 off, j;

	if (!inode->i_diskbuf) {
		inode->i_diskbuf = calloc(1, sizeof(*inode->i_diskbuf));
		if (!inode->i_diskbuf)
			return -ENOSPC;
	} else {
		erofs_diskbuf_close(inode->i_diskbuf);
	}

	fd = erofs_diskbuf_reserve(inode->i_diskbuf, 0, &off);
	if (fd < 0)
		return -EBADF;

	j = inode->i_size;
	DBG_BUGON(!j);
	do {
		nread = erofs_iostream_read(&tar->ios, &buf, j);
		if (nread <= 0) {
			if (!nread)
				nread = -EIO;
			break;
		}
		if (erofs_os_pwrite(fd, buf, nread, off) != nread) {
			nread = -EIO;
			break;
		}
		j -= nread;
		off += nread;
	} while (j);
	erofs_diskbuf_commit(inode->i_diskbuf, inode->i_size);
	inode->datasource = EROFS_INODE_DATA_SOURCE_DISKBUF;
	return nread < 0 ? nread : 0;
}

/* skip the data of an entry that nothing reads */
static int tarerofs_skip_data(struct erofs_tarfile *tar, u64 size,
			      const char *path)
{
	int ret;

	/* header-only and ddtaridx streams contain no data blocks to skip */
	if (!size || tar->headeronly_mode || tar->ddtaridx_mode)
		return 0;
	ret = erofs_iostream_lskip(&tar->ios, size);
	if (ret)
		erofs_err("failed to skip %llu bytes of data of %s: %s",
			  (unsigned long long)size, path, erofs_strerror(ret));
	return ret;
}

int tarerofs_parse_tar(struct erofs_importer *im, struct erofs_tarfile *tar)
{
	struct erofs_pax_header eh = tar->global;
	struct erofs_importer_params *params = im->params;
	struct erofs_sb_info *sbi = im->sbi;
	struct erofs_inode *root = im->root;
	bool whout, opq, e = false;
	char path[PATH_MAX];
	erofs_os_stat_t st;
	mode_t mode;
	erofs_off_t tar_offset, dataoff;

	struct tar_header *th;
	struct erofs_dentry *d;
	struct erofs_inode *inode;
	unsigned int csum, cksum;
	int ckksum, ret, rem, j;

	root->dev = tar->dev;
	if (eh.path)
		eh.path = strdup(eh.path);
	if (eh.link)
		eh.link = strdup(eh.link);
	init_list_head(&eh.xattrs);

restart:
	rem = tar->offset & 511;
	if (rem) {
		ret = erofs_iostream_lskip(&tar->ios, 512 - rem);
		if (ret)
			goto out;
		tar->offset += 512 - rem;
	}

	tar_offset = tar->offset;
	ret = erofs_iostream_read(&tar->ios, (void **)&th, sizeof(*th));
	if (ret != sizeof(*th)) {
		/* the input may end between headers, but not inside one */
		if (tar->ios.feof && ret) {
			erofs_err("unexpected end of file in a header @ %llu",
				  tar_offset);
			ret = -EIO;
			goto out;
		}
		if (tar->ios.feof) {
			erofs_warn("unexpected end of file @ %llu (may be non-standard tar without end of archive zeros)", tar_offset);
			ret = 1;
			goto out;
		}
		/* a short read ends these streams, but a failed one does not */
		if (ret >= 0 && (tar->headeronly_mode || tar->ddtaridx_mode)) {
			ret = 1;
			goto out;
		}
		erofs_err("failed to read header block @ %llu", tar_offset);
		ret = -EIO;
		goto out;
	}
	tar->offset += sizeof(*th);

	/* chksum field itself treated as ' ' */
	csum = tarerofs_otoi(th->chksum, sizeof(th->chksum));
	if (errno) {
		if (*th->name == '\0') {
out_eot:
			if (e) {	/* end of tar 2 empty blocks */
				ret = erofs_iostream_finish(&tar->ios) ?: 1;
				goto out;
			}
			e = true;	/* empty jump to next block */
			goto restart;
		}
		erofs_err("invalid chksum @ %llu", tar_offset);
		ret = -EBADMSG;
		goto out;
	}
	cksum = 0;
	for (j = 0; j < 8; ++j)
		cksum += (unsigned int)' ';
	ckksum = cksum;
	for (j = 0; j < 148; ++j) {
		cksum += (unsigned int)((u8*)th)[j];
		ckksum += (int)((char*)th)[j];
	}
	for (j = 156; j < 500; ++j) {
		cksum += (unsigned int)((u8*)th)[j];
		ckksum += (int)((char*)th)[j];
	}
	if (!tar->ddtaridx_mode && csum != cksum && csum != ckksum) {
		/* should not bail out here, just in case */
		if (*th->name == '\0') {
			DBG_BUGON(1);
			goto out_eot;
		}
		erofs_err("chksum mismatch @ %llu", tar_offset);
		ret = -EBADMSG;
		goto out;
	}

	if (th->typeflag == GNUTYPE_VOLHDR) {
		if (th->size[0])
			erofs_warn("GNUTYPE_VOLHDR with non-zeroed size @ %llu",
				   tar_offset);
		/* anyway, strncpy could cause some GCC warning here */
		memcpy(sbi->volume_name, th->name, sizeof(sbi->volume_name));
		goto restart;
	}

	if (memcmp(th->magic, "ustar", 5)) {
		erofs_err("invalid tar magic @ %llu", tar_offset);
		ret = -EIO;
		goto out;
	}

	if (eh.use_size) {
		st.st_size = eh.st.st_size;
	} else {
		st.st_size = tarerofs_parsenum(th->size, sizeof(th->size));
		if (errno)
			goto invalid_tar;
	}

	if ((s64)st.st_size < 0) {
		erofs_err("invalid negative size=%lld @ %lld",
			  (s64)st.st_size, tar_offset);
		ret = -EFSCORRUPTED;
		goto out;
	}

	/*
	 * POSIX stores no data blocks for typeflags '1'-'6', whatever the
	 * size field says.  Only pax lets a hard link carry data: trust a pax
	 * size record there (as GNU tar does), never the ustar size field.
	 */
	if (th->typeflag >= '1' && th->typeflag <= '6' &&
	    (th->typeflag != '1' || !eh.use_size))
		st.st_size = 0;

	if (th->typeflag <= '7' && !eh.path) {
		eh.path = path;
		j = 0;
		if (*th->prefix) {
			memcpy(path, th->prefix, sizeof(th->prefix));
			path[sizeof(th->prefix)] = '\0';
			j = strlen(path);
			if (path[j - 1] != '/') {
				path[j] = '/';
				path[++j] = '\0';
			}
		}
		memcpy(path + j, th->name, sizeof(th->name));
		path[j + sizeof(th->name)] = '\0';
		j = strlen(path);
		if (__erofs_unlikely(!j)) {
			erofs_info("substituting '.' for empty filename");
			path[0] = '.';
			path[1] = '\0';
		}
	}

	dataoff = tar->offset;
	tar->offset += st.st_size;
	st.st_mode = 0;
	switch(th->typeflag) {
	/*
	 * For backwards-compatibility, a typeflag value of binary zero ('\0')
	 * should be recognized as meaning a regular file when extracting files
	 * from the archive.
	 */
	case '\0':	/* AREGTYPE */
		/*
		 * The pre-1988 tar file format did not include a mechanism to
		 * archive directory type files. For this reason, the convention
		 * of using a filename ending with '/' was adopted to specify a
		 * directory on the archive.
		 */
	case '0':	/* REGTYPE */
	case '7':
	case '1':	/* LNKTYPE */
		st.st_mode = S_IFREG;
		if (__erofs_unlikely(th->typeflag == '\0')) {
			j = strlen(eh.path);
			if (j && eh.path[j - 1] == '/')
				st.st_mode = S_IFDIR;
		}
		if (tar->headeronly_mode || tar->ddtaridx_mode)
			tar->offset -= st.st_size;
		break;
	case '2':
		st.st_mode = S_IFLNK;
		break;
	case '3':
		st.st_mode = S_IFCHR;
		break;
	case '4':
		st.st_mode = S_IFBLK;
		break;
	case '5':
		st.st_mode = S_IFDIR;
		break;
	case '6':
		st.st_mode = S_IFIFO;
		break;
	case 'g':
		if ((u64)st.st_size >= UINT_MAX)
			goto invalid_tar;
		ret = tarerofs_parse_pax_header(&tar->ios, &tar->global,
						st.st_size);
		if (ret)
			goto out;
		if (tar->global.path) {
			free(eh.path);
			eh.path = strdup(tar->global.path);
		}
		if (tar->global.link) {
			free(eh.link);
			eh.link = strdup(tar->global.link);
		}
		goto restart;
	case 'x':
		if ((u64)st.st_size >= UINT_MAX)
			goto invalid_tar;
		ret = tarerofs_parse_pax_header(&tar->ios, &eh, st.st_size);
		if (ret)
			goto out;
		goto restart;
	case 'L':
		free(eh.path);
		eh.path = malloc(st.st_size + 1);
		if (!eh.path || st.st_size > PATH_MAX ||
		    st.st_size != erofs_iostream_bread(&tar->ios, eh.path,
						       st.st_size))
			goto invalid_tar;
		eh.path[st.st_size] = '\0';
		goto restart;
	case 'K':
		free(eh.link);
		eh.link = malloc(st.st_size + 1);
		if (!eh.link || st.st_size > PATH_MAX ||
		    st.st_size != erofs_iostream_bread(&tar->ios, eh.link,
						       st.st_size))
			goto invalid_tar;
		eh.link[st.st_size] = '\0';
		goto restart;
	default:
		erofs_info("unrecognized typeflag %xh @ %llu - ignoring",
			   th->typeflag, tar_offset);
		ret = erofs_iostream_lskip(&tar->ios, st.st_size);
		if (ret)
			erofs_err("failed to skip data @ %llu: %s",
				  tar_offset, erofs_strerror(ret));
		goto out;
	}

	/* Preserve the directory marker until the legacy type is decoded. */
	j = strlen(eh.path);
	while (j && eh.path[j - 1] == '/')
		eh.path[--j] = '\0';

	mode = tarerofs_otoi(th->mode, sizeof(th->mode));
	if (errno)
		goto invalid_tar;
	if (__erofs_unlikely(mode & S_IFMT) &&
	    (mode & S_IFMT) != (st.st_mode & S_IFMT))
		erofs_warn("invalid ustar mode %05o @ %llu", mode, tar_offset);
	st.st_mode |= mode & ~S_IFMT;

	if (eh.use_uid) {
		st.st_uid = eh.st.st_uid;
	} else {
		st.st_uid = tarerofs_parsenum(th->uid, sizeof(th->uid));
		if (errno)
			goto invalid_tar;
	}

	if (eh.use_gid) {
		st.st_gid = eh.st.st_gid;
	} else {
		st.st_gid = tarerofs_parsenum(th->gid, sizeof(th->gid));
		if (errno)
			goto invalid_tar;
	}

	if (eh.use_mtime) {
		st.st_mtime = eh.st.st_mtime;
		ST_MTIM_NSEC_SET(&st, ST_MTIM_NSEC(&eh.st));
	} else {
		st.st_mtime = tarerofs_parsenum(th->mtime, sizeof(th->mtime));
		if (errno)
			goto invalid_tar;
		ST_MTIM_NSEC_SET(&st, 0);
	}

	st.st_rdev = 0;
	if (S_ISBLK(st.st_mode) || S_ISCHR(st.st_mode)) {
		int major, minor;

		major = tarerofs_parsenum(th->devmajor, sizeof(th->devmajor));
		if (errno) {
			erofs_err("invalid device major @ %llu", tar_offset);
			ret = -EIO;
			goto out;
		}

		minor = tarerofs_parsenum(th->devminor, sizeof(th->devminor));
		if (errno) {
			erofs_err("invalid device minor @ %llu", tar_offset);
			ret = -EIO;
			goto out;
		}

		st.st_rdev = erofs_os_makedev(major, minor);
	} else if (th->typeflag == '1' || th->typeflag == '2') {
		if (!eh.link)
			eh.link = erofs_os_strndup(th->linkname, sizeof(th->linkname));
	}

	/* EROFS metadata index referring to the original tar data */
	if (tar->index_mode && sbi->extra_devices &&
	    erofs_blkoff(sbi, dataoff)) {
		erofs_err("invalid tar data alignment @ %llu", tar_offset);
		ret = -EIO;
		goto out;
	}

	erofs_dbg("parsing %s (mode %05o)", eh.path, st.st_mode);

	d = erofs_rebuild_get_dentry(root, eh.path, tar->aufs, &whout, &opq, true);
	if (IS_ERR(d)) {
		ret = PTR_ERR(d);
		goto out;
	}

	if (!d) {
		/* some tarballs include '.' which indicates the root directory */
		if (!S_ISDIR(st.st_mode)) {
			ret = -ENOTDIR;
			goto out;
		}
		inode = root;
	} else if (opq) {
		DBG_BUGON(d->type == EROFS_FT_UNKNOWN);
		DBG_BUGON(!d->inode);
		/* an opaque marker only sets an xattr: skip any data it has */
		ret = tarerofs_skip_data(tar, st.st_size, eh.path);
		if (ret)
			goto out;
		/*
		 * needed if the tar tree is used soon, thus we have no chance
		 * to generate it from xattrs.  No impact to mergefs.
		 */
		ret = erofs_set_ovl_xattr(d->inode, EROFS_OVL_XATTR_OPAQUE, "y", 1);
		goto out;
	} else if (th->typeflag == '1') {	/* hard link cases */
		struct erofs_dentry *d2;
		bool dumb;

		/* the link shares its target's data: skip any data it has */
		ret = tarerofs_skip_data(tar, st.st_size, eh.path);
		if (ret)
			goto out;
		if (S_ISDIR(st.st_mode)) {
			ret = -EISDIR;
			goto out;
		}

		d2 = erofs_rebuild_get_dentry(root, eh.link, tar->aufs,
					      &dumb, &dumb, false);
		if (IS_ERR(d2)) {
			ret = PTR_ERR(d2);
			goto out;
		}
		if (!d2) {
			ret = -EISDIR;
			goto out;
		}
		if (d2->type == EROFS_FT_UNKNOWN) {
			ret = -ENOENT;
			goto out;
		}
		if (d == d2) {
			ret = 0;
			goto out;
		}
		if (S_ISDIR(d2->inode->i_mode)) {
			ret = -EISDIR;
			goto out;
		}

		inode = erofs_igrab(d2->inode);
		++inode->i_nlink;
		if (d->type != EROFS_FT_UNKNOWN) {
			tarerofs_remove_inode(d->inode);
			erofs_iput(d->inode);
		}
		d->inode = inode;
		d->type = d2->type;
		ret = 0;
		goto out;
	} else if (d->type != EROFS_FT_UNKNOWN) {
		if (d->type != EROFS_FT_DIR || !S_ISDIR(st.st_mode)) {
			struct erofs_inode *parent = d->inode->i_parent;

			tarerofs_remove_inode(d->inode);
			erofs_iput(d->inode);
			/* Restore the placeholder state while borrowing the parent. */
			d->type = EROFS_FT_UNKNOWN;
			d->inode = parent;
			goto new_inode;
		}
		inode = d->inode;
	} else {
new_inode:
		inode = erofs_new_inode(sbi);
		if (IS_ERR(inode)) {
			ret = PTR_ERR(inode);
			goto out;
		}
		inode->dev = tar->dev;
		inode->i_parent = d->inode;
		d->inode = inode;
		d->type = erofs_mode_to_ftype(st.st_mode);
	}

	if (whout) {
		/* a whiteout is a 0:0 character device: skip any data it has */
		ret = tarerofs_skip_data(tar, st.st_size, eh.path);
		if (ret)
			goto out;
		st.st_size = 0;
		inode->i_mode = (inode->i_mode & ~S_IFMT) | S_IFCHR;
		inode->u.i_rdev = EROFS_WHITEOUT_DEV;
		d->type = EROFS_FT_CHRDEV;

		/*
		 * Mark the parent directory as copied-up to avoid exposing
		 * whiteouts if mounted.  See kernel commit b79e05aaa166
		 * ("ovl: no direct iteration for dir with origin xattr")
		 */
		inode->i_parent->whiteouts = true;
	} else {
		inode->i_mode = st.st_mode;
		if (S_ISBLK(st.st_mode) || S_ISCHR(st.st_mode))
			inode->u.i_rdev = erofs_new_encode_dev(st.st_rdev);
	}

	free(inode->i_srcpath);
	inode->i_srcpath = strdup(eh.path);
	if (!inode->i_srcpath) {
		ret = -ENOMEM;
		goto out;
	}

	ret = __erofs_fill_inode(im, inode, &st, eh.path);
	if (ret)
		goto out;
	inode->i_size = st.st_size;

	if (!S_ISDIR(inode->i_mode)) {
		if (S_ISLNK(inode->i_mode)) {
			inode->i_size = strlen(eh.link);
			inode->i_link = malloc(inode->i_size + 1);
			memcpy(inode->i_link, eh.link, inode->i_size + 1);
		} else if (inode->i_size) {
			if (tar->headeronly_mode) {
				ret = erofs_write_zero_inode(inode);
			} else if (tar->ddtaridx_mode) {
				dataoff = le64_to_cpu(*(__le64 *)(th->devmajor));
				if (tar->rvsp_mode) {
					inode->datasource = EROFS_INODE_DATA_SOURCE_RESVSP;
					inode->i_ino[1] = dataoff;
					ret = 0;
				} else {
					ret = tarerofs_write_chunkes(inode, dataoff);
				}
			} else if (tar->rvsp_mode) {
				inode->datasource = EROFS_INODE_DATA_SOURCE_RESVSP;
				inode->i_ino[1] = dataoff;
				ret = erofs_iostream_lskip(&tar->ios,
							   inode->i_size);
			} else if (tar->index_mode) {
				ret = tarerofs_write_chunkes(inode, dataoff);
				if (!ret)
					ret = erofs_iostream_lskip(&tar->ios,
							inode->i_size);
			} else if (tar->try_no_reorder &&
				   !z_erofs_has_compressors(sbi) &&
				   params->no_datainline) {
				ret = tarerofs_write_uncompressed_file(inode, tar);
			} else {
				ret = tarerofs_write_file_data(inode, tar);
			}
			if (ret)
				goto out;
		}
		inode->i_nlink++;
	} else if (!inode->i_nlink) {
		inode->i_nlink = 2;
	}

	ret = tarerofs_merge_xattrs(&eh.xattrs, &tar->global.xattrs);
	if (ret)
		goto out;

	ret = tarerofs_apply_xattrs(inode, &eh.xattrs);

out:
	/* The final headers and end markers count towards the device size. */
	if (ret == 1 && tar->index_mode && sbi->extra_devices &&
	    BLK_ROUND_UP(sbi, tar->offset) > UINT32_MAX)
		erofs_sb_set_48bit(sbi);

	if (eh.path != path)
		free(eh.path);
	free(eh.link);
	tarerofs_remove_xattrs(&eh.xattrs);
	if (ret < 0)
		erofs_rebuild_cleanup_tree(root);
	return ret;

invalid_tar:
	erofs_err("invalid tar @ %llu", tar_offset);
	ret = -EIO;
	goto out;
}
