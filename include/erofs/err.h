/* SPDX-License-Identifier: GPL-2.0+ OR MIT */
/*
 * Copyright (C) 2018 HUAWEI, Inc.
 *             http://www.huawei.com/
 * Created by Li Guifu <bluce.liguifu@huawei.com>
 */
#ifndef __EROFS_ERR_H
#define __EROFS_ERR_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

#ifndef ENODATA
#define ENODATA ENOATTR
#endif

#define EROFS_STRERROR_BUFSZ	256

static inline const char *__erofs_strerror(int err, char *msg, size_t size)
{
	snprintf(msg, size, "[Error %d] %s", -err, strerror(-err));
	return msg;
}

/*
 * The text of the error @err (a negative errno), formatted into a buffer of
 * the caller's, so that threads may call it at the same time.  In C, the
 * buffer is a compound literal lasting until the end of the enclosing
 * block; in C++, it is a temporary lasting until the end of the full
 * expression.  Use it only as an argument of the call that prints it:
 * never keep the result.
 */
#ifdef __cplusplus
struct erofs_strerror_buf {
	char msg[EROFS_STRERROR_BUFSZ];
};

#define erofs_strerror(err)	__erofs_strerror(err,			\
		erofs_strerror_buf().msg, EROFS_STRERROR_BUFSZ)
#else
#define erofs_strerror(err)	__erofs_strerror(err,			\
		(char [EROFS_STRERROR_BUFSZ]){ 0 }, EROFS_STRERROR_BUFSZ)
#endif

#define MAX_ERRNO (4095)
#define IS_ERR_VALUE(x)                                                        \
	((uintptr_t)(void *)(x) >= (uintptr_t)-MAX_ERRNO)

static inline void *ERR_PTR(long error)
{
	return (void *)(intptr_t)error;
}

static inline int IS_ERR(const void *ptr)
{
	return IS_ERR_VALUE((uintptr_t)ptr);
}

static inline long PTR_ERR(const void *ptr)
{
	return (intptr_t)ptr;
}

static inline void * ERR_CAST(const void *ptr)
{
	/* cast away the const */
	return (void *)ptr;
}

/* EROFS-specific error codes */
#define EROFS_RETVAL_FALLBACK		MAX_ERRNO

#ifdef __cplusplus
}
#endif

#endif
