// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * ctforge_nlreg: CTFORGE netlink registrar pilot payload (kmod).
 *
 * Registers the CTFORGE netlink protocol (29) so the daemon's
 * netlink thread can bind: the daemon starts before any kmod
 * payload exists and retries the socket setup until this module
 * (or any other registrar) brings the protocol up.
 *
 * Protocol:
 *   daemon -> kernel: CTFORGE_NL_CONNECT handshake, CTFORGE_NL_PING
 *   kernel -> daemon: reply on the same type, plus periodic
 *                     CTFORGE_NL_AUDIT_LOG heartbeats once the
 *                     daemon portid was learned from CONNECT
 */
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/netlink.h>
#include <linux/skbuff.h>
#include <linux/timer.h>
#include <linux/version.h>

#include <net/netlink.h>
#include <net/sock.h>

#include "ctforge_nl.h"

static struct sock *nlreg_sock;
static u32 daemon_portid;
static u32 heartbeat_nr;
static struct timer_list heartbeat_timer;

static unsigned int interval = 5;
module_param(interval, uint, 0644);
MODULE_PARM_DESC(interval, "heartbeat interval in seconds (0 = off)");

/* the allocation context differs per caller: request replies run in
 * the sender's process context and may sleep (GFP_KERNEL), while
 * heartbeats fire from a timer callback in softirq context and must
 * not sleep (GFP_ATOMIC)
 */
static void nlreg_reply(u32 portid, int type, const char *text, gfp_t gfp)
{
	struct sk_buff *skb;
	struct nlmsghdr *nlh;
	size_t len = strlen(text) + 1;

	skb = nlmsg_new(len, gfp);
	if (!skb)
		return;
	nlh = nlmsg_put(skb, 0, 0, type, len, 0);
	if (!nlh) {
		nlmsg_free(skb);
		return;
	}
	memcpy(nlmsg_data(nlh), text, len);

	/* unicast to the requester: a full send queue only drops this
	 * one reply, it can never block the kernel sender
	 */
	nlmsg_unicast(nlreg_sock, skb, portid);
}

/* runs in the sender's (daemon's) context: keep it tiny */
static void nlreg_input(struct sk_buff *skb)
{
	struct nlmsghdr *nlh = (struct nlmsghdr *)skb->data;
	u32 sender = NETLINK_CB(skb).portid;

	if (skb->len < NLMSG_HDRLEN)
		return;
	if (nlh->nlmsg_len < NLMSG_HDRLEN || nlh->nlmsg_len > skb->len)
		return;
	/* unauthenticated senders must not touch the registrar: an
	 * unprivileged local user could hijack daemon_portid via CONNECT
	 * and silently steal the audit heartbeat channel. Drop silently:
	 * .input has no error channel, and an EPERM ack would only hand
	 * the unauthorized sender a free oracle.
	 */
	if (!netlink_capable(skb, CAP_SYS_ADMIN))
		return;

	switch (nlh->nlmsg_type) {
	case CTFORGE_NL_CONNECT:
		/* remember who to send heartbeats to */
		daemon_portid = sender;
		nlreg_reply(sender, CTFORGE_NL_CONNECT,
			    "ctforge_nlreg: registrar up", GFP_KERNEL);
		break;
	case CTFORGE_NL_PING:
		nlreg_reply(sender, CTFORGE_NL_PING, "ctforge_nlreg: pong",
			    GFP_KERNEL);
		break;
	default:
		nlreg_reply(sender, nlh->nlmsg_type,
			    "ctforge_nlreg: unknown command", GFP_KERNEL);
		break;
	}
}

static void nlreg_heartbeat(struct timer_list *t)
{
	char msg[64];
	unsigned int period = interval ? interval : 60;

	if (daemon_portid && interval) {
		snprintf(msg, sizeof(msg), "ctforge_nlreg: heartbeat %u",
			 heartbeat_nr++);
		nlreg_reply(daemon_portid, CTFORGE_NL_AUDIT_LOG, msg,
			    GFP_ATOMIC);
	}
	mod_timer(&heartbeat_timer, jiffies + period * HZ);
}

static struct netlink_kernel_cfg nlreg_cfg = {
	.input = nlreg_input,
};

static int __init ctforge_nlreg_init(void)
{
	nlreg_sock = netlink_kernel_create(&init_net, NETLINK_CTFORGE,
					   &nlreg_cfg);
	if (IS_ERR_OR_NULL(nlreg_sock)) {
		pr_err("ctforge_nlreg: cannot register netlink protocol %d (already registered?)\n",
		       NETLINK_CTFORGE);
		return IS_ERR(nlreg_sock) ? PTR_ERR(nlreg_sock) : -EBUSY;
	}

	timer_setup(&heartbeat_timer, nlreg_heartbeat, 0);
	mod_timer(&heartbeat_timer, jiffies + interval * HZ);
	pr_info("ctforge_nlreg: netlink protocol %d registered\n",
		NETLINK_CTFORGE);
	return 0;
}

static void __exit ctforge_nlreg_exit(void)
{
	/* 6.15 起 del_timer_sync() 更名为 timer_delete_sync()（6.2 引入新名，
	 * 6.15 移除旧名）；按内核版本择一，两类目标内核（6.6 与 7.x）均可编译。
	 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
	timer_delete_sync(&heartbeat_timer);
#else
	del_timer_sync(&heartbeat_timer);
#endif
	if (nlreg_sock)
		netlink_kernel_release(nlreg_sock);
	pr_info("ctforge_nlreg: netlink protocol %d released\n",
		NETLINK_CTFORGE);
}

module_init(ctforge_nlreg_init);
module_exit(ctforge_nlreg_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("CTFORGE netlink registrar pilot payload");
MODULE_AUTHOR("youyifeng <youyifeng@chinatelecom.cn>");
