/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * CTFORGE netlink protocol constants.
 *
 * This header is shared by the daemon (ctforged/netlink.c) and by
 * kernel payloads (kmod backends built out of the kernel tree),
 * so it must stay kernel-safe: plain defines only, no libc types
 * or includes.
 */
#ifndef CTFORGE_NL_H
#define CTFORGE_NL_H

#define NETLINK_CTFORGE 29

#define CTFORGE_NL_CONNECT 0x1001
#define CTFORGE_NL_AUDIT_LOG 0x1002
#define CTFORGE_NL_AUDIT_TEST 0x1003
#define CTFORGE_NL_PING 0x1004
#define CTFORGE_NL_SET_HMAC_TYPE 0x1005
#define CTFORGE_NL_GET_HMAC_TYPE 0x1006
#define CTFORGE_NL_GET_STATUS 0x1007
#define CTFORGE_NL_GET_KFIFO_AVAIL 0x1008
#define CTFORGE_NL_GET_KFIFO_DROP 0x1009
#define CTFORGE_NL_GET_KFIFO_TOTAL 0x100A

#endif /* CTFORGE_NL_H */
