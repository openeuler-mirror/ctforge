#include <stdatomic.h>

#include "ctforge.h"

static int netlink_sock_fd;

#define MAX_MSG_SIZE 1024
#define MAX_PAYLOAD 1024

static pthread_t netlink_thread_id;
/* Under netlink_ctl_lock: a joinable thread handle exists. The
 * loop exits on its own after clearing netlink_running (socket
 * or handshake give-up, hard receive error), so the next start
 * must join the old handle before overwriting it -- otherwise
 * every self-exit + restart cycle leaks one joinable thread
 * (its stack stays mapped until process exit).
 */
static int netlink_thread_joinable;
/* Cross-thread stop flag: C11 atomic, so the reader thread's
 * polling loop is a well-defined atomic load
 */
static atomic_int netlink_running;

int create_netlink_socket(int protocol)
{
	struct sockaddr_nl src_addr;
	struct timeval rcv_timeout = { .tv_sec = 1, .tv_usec = 0 };
	int sock_fd = socket(PF_NETLINK, SOCK_RAW, protocol);

	if (sock_fd < 0) {
		pr_err("netlink socket create failed: %s", strerror(errno));
		return -1;
	}
	memset(&src_addr, 0, sizeof(src_addr));
	src_addr.nl_family = AF_NETLINK;
	src_addr.nl_pid = getpid();
	src_addr.nl_groups = 0;
	if (bind(sock_fd, (struct sockaddr *)&src_addr, sizeof(src_addr)) < 0) {
		pr_err("netlink bind failed: %s", strerror(errno));
		close(sock_fd);
		return -1;
	}

	/* Bounded receive so netlink_thread_stop's join does not
	 * depend on the kernel ever sending a message: the loop
	 * wakes at least once per second and rechecks the stop flag
	 */
	if (setsockopt(sock_fd, SOL_SOCKET, SO_RCVTIMEO, &rcv_timeout,
		       sizeof(rcv_timeout)) < 0) {
		pr_err("netlink set SO_RCVTIMEO failed: %s",
		       strerror(errno));
		close(sock_fd);
		return -1;
	}
	return sock_fd;
}

int send_nl_handshake(int sock_fd)
{
	struct nlmsghdr *nlh = NULL;
	struct sockaddr_nl dest_addr;
	struct iovec iov;
	struct msghdr msg;

	memset(&dest_addr, 0, sizeof(dest_addr));
	dest_addr.nl_family = AF_NETLINK;
	dest_addr.nl_pid = 0;
	dest_addr.nl_groups = 0;

	nlh = (struct nlmsghdr *)calloc(1, NLMSG_SPACE(MAX_PAYLOAD));
	if (!nlh) {
		pr_err("netlink handshake malloc failed");
		return -1;
	}

	nlh->nlmsg_len = NLMSG_SPACE(MAX_PAYLOAD);
	nlh->nlmsg_pid = getpid();
	nlh->nlmsg_flags = 0;
	nlh->nlmsg_type = CTFORGE_NL_CONNECT;
	nlh->nlmsg_seq = 0;

	strscpy(NLMSG_DATA(nlh), "1000", 5);

	iov.iov_base = (void *)nlh;
	iov.iov_len = nlh->nlmsg_len;

	memset(&msg, 0, sizeof(msg));
	msg.msg_name = (void *)&dest_addr;
	msg.msg_namelen = sizeof(dest_addr);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	pr_info("Netlink sending handshake to kernel %d", nlh->nlmsg_len);
	if (sendmsg(sock_fd, &msg, 0) < 0) {
		pr_err("netlink handshake sendmsg failed: %s",
		       strerror(errno));
		free(nlh);
		return -1;
	}

	free(nlh);
	return 0;
}

/* Copy the netlink payload into a NUL-terminated buffer: the
 * sender controls nlmsg_len and the payload bytes, and a message
 * that fills the buffer has no terminator, so the raw NLMSG_DATA
 * pointer must never reach strlen()/printf %s directly.
 */
static void nl_payload_str(struct nlmsghdr *nlh, char *out, size_t out_sz)
{
	size_t len;

	if (nlh->nlmsg_len <= NLMSG_HDRLEN) {
		out[0] = '\0';
		return;
	}
	len = nlh->nlmsg_len - NLMSG_HDRLEN;
	if (len > out_sz - 1)
		len = out_sz - 1;
	memcpy(out, NLMSG_DATA(nlh), len);
	out[len] = '\0';
}

void do_ctforge_nl_log(struct nlmsghdr *nlh)
{
	char str[MAX_PAYLOAD + 1];

	nl_payload_str(nlh, str, sizeof(str));
	pr_info("msg:[%s], len:%d", str, nlh->nlmsg_len);
	ctforged_klog_to_file(str);
}

void do_ctforge_nl_ping(struct nlmsghdr *nlh)
{
	char str[MAX_PAYLOAD + 1];

	nl_payload_str(nlh, str, sizeof(str));
	pr_info("msg:[%s], len:%d", str, nlh->nlmsg_len);
	ctforged_klog_to_file(str);
}

/* msg from kernel netlink response */
void tackle_nl_msg(struct nlmsghdr *nlh)
{
	switch (nlh->nlmsg_type) {
	case CTFORGE_NL_CONNECT:
		/* first message from a kernel payload registrar: it
		 * learned our port id from the handshake and now
		 * announces itself (payload text says who)
		 */
		pr_info("kernel netlink registrar connected");
		do_ctforge_nl_log(nlh);
		break;
	case CTFORGE_NL_AUDIT_LOG:
		do_ctforge_nl_log(nlh);
		break;
	case CTFORGE_NL_PING:
		do_ctforge_nl_ping(nlh);
		break;
//	case CTFORGE_NL_SET_HMAC_TYPE:
//		pr_info("receive kernel msg CTFORGE_NL_SET_HMAC_TYPE");
//		do_ctforge_nl_set_hmac_type(nlh);
//		break;
//	case CTFORGE_NL_GET_HMAC_TYPE:
//		pr_info("receive kernel msg CTFORGE_NL_GET_HMAC_TYPE");
//		do_ctforge_nl_get_hmac_type(nlh);
//		break;
//	case CTFORGE_NL_GET_KFIFO_AVAIL:
//		pr_info("receive kernel msg CTFORGE_NL_GET_KFIFO_AVAIL");
//		do_ctforge_nl_get_kfifo_avail(nlh);
//		break;
//	case CTFORGE_NL_GET_KFIFO_DROP:
//		pr_info("receive kernel msg CTFORGE_NL_GET_KFIFO_DROP");
//		do_ctforge_nl_get_kfifo_drop(nlh);
//		break;
//	case CTFORGE_NL_GET_KFIFO_TOTAL:
//		pr_info("receive kernel msg CTFORGE_NL_GET_KFIFO_TOTAL");
//		do_ctforge_nl_get_kfifo_total(nlh);
//		break;
//	case CTFORGE_NL_AUDIT_TEST:
//		pr_info("receive kernel msg CTFORGE_NL_AUDIT_TEST");
//		do_ctforge_nl_audit_test(nlh);
//		break;
//	case CTFORGE_NL_GET_STATUS:
//		pr_info("receive kernel msg CTFORGE_NL_GET_STATUS");
//		do_ctforge_nl_get_status(nlh);
//		break;
	default:
		pr_info("ctforged receive unknown nlmsg_type from kernel");
		/* nlmsg_len already includes the header; dump exactly
		 * that many bytes to stay inside the receive buffer
		 */
		pr_info("dump message %d %d", nlh->nlmsg_len,
			nlh->nlmsg_type);
		hexdump(nlh, nlh->nlmsg_len);
		pr_info("kernel return err");
		break;
	}
}

void netlink_loop(void)
{
	struct nlmsghdr *nlh = NULL;
	struct msghdr msg;
	struct sockaddr_nl dest_addr;
	struct iovec iov;
	int attempts = 0;

	/* The netlink protocol is registered by the first kmod
	 * payload (netlink_kernel_create), so the daemon can start
	 * before the protocol exists: EPROTONOSUPPORT is expected on
	 * a boot with no ko payload loaded yet. Retry briefly before
	 * giving up; a daemon restart re-runs this loop.
	 */
	while (netlink_running) {
		netlink_sock_fd = create_netlink_socket(NETLINK_CTFORGE);
		if (netlink_sock_fd >= 0)
			break;
		if (++attempts == 1)
			pr_err("netlink socket setup failed, will retry (protocol %d)",
			       NETLINK_CTFORGE);
		if (attempts >= 5) {
			pr_err("netlink loop terminated: socket setup failed");
			/* clear the running flag so a later kmod load
			 * can restart the reader instead of seeing a
			 * stale flag and skipping netlink forever
			 */
			netlink_running = 0;
			return;
		}
		sleep(1);
	}
	if (!netlink_running)
		return;
	pr_info("Netlink bind success!");

	attempts = 0;
	while (netlink_running) {
		if (send_nl_handshake(netlink_sock_fd) == 0)
			break;
		if (++attempts == 1)
			pr_err("netlink handshake failed, will retry");
		if (attempts >= 5) {
			pr_err("netlink loop terminated: handshake failed");
			close(netlink_sock_fd);
			netlink_sock_fd = -1;
			netlink_running = 0;
			return;
		}
		sleep(1);
	}
	pr_info("Netlink waiting for messages from the kernel");

	while (netlink_running) {
		nlh = (struct nlmsghdr *)calloc(1, NLMSG_SPACE(MAX_MSG_SIZE));
		if (!nlh) {
			pr_err("netlink malloc failed, retry in 1s");
			sleep(1);
			continue;
		}
		iov.iov_base = (void *)nlh;
		iov.iov_len = NLMSG_SPACE(MAX_MSG_SIZE);

		memset(&msg, 0, sizeof(msg));
		msg.msg_name = (void *)&dest_addr;
		msg.msg_namelen = sizeof(dest_addr);
		msg.msg_iov = &iov;
		msg.msg_iovlen = 1;

		if (recvmsg(netlink_sock_fd, &msg, 0) < 0) {
			if (errno == EINTR || errno == EAGAIN ||
			    errno == EWOULDBLOCK) {
				/* EINTR: a signal; EAGAIN: the 1s receive
				 * timeout expired -- loop around and
				 * recheck the stop flag
				 */
				free(nlh);
				continue;
			}
			pr_err("netlink recvmsg failed: %s",
			       strerror(errno));
			free(nlh);
			break;
		}
		/* the socket nl_pid is guessable from /proc, so any
		 * local process can unicast here; only accept the
		 * kernel as sender (nl_pid 0) before touching the
		 * message contents
		 */
		if (msg.msg_namelen < sizeof(dest_addr)) {
			pr_err("netlink: drop message without sender addr");
			free(nlh);
			continue;
		}
		if (dest_addr.nl_pid != 0) {
			pr_err("netlink: drop message from non-kernel sender pid=%u",
			       dest_addr.nl_pid);
			free(nlh);
			continue;
		}

		pr_debug("netlink msg type: %d, len: %d", nlh->nlmsg_type,
			 nlh->nlmsg_len);

		/* nlmsg_len is sender-chosen: bound it by the actual
		 * receive buffer size (plus MSG_TRUNC) so later readers
		 * such as hexdump stay inside the allocation
		 */
		if (nlh->nlmsg_len <= NLMSG_HDRLEN ||
		    nlh->nlmsg_len > NLMSG_SPACE(MAX_MSG_SIZE) ||
		    (msg.msg_flags & MSG_TRUNC)) {
			pr_err("netlink: invalid message length %d (max %d)",
			       nlh->nlmsg_len,
			       (int)NLMSG_SPACE(MAX_MSG_SIZE));
			free(nlh);
			continue;
		}

		tackle_nl_msg(nlh);
		free(nlh);
	}

	close(netlink_sock_fd);
	netlink_sock_fd = -1;
	/* mark not running on every exit (stop request, hard receive
	 * error) so a later kmod load can restart the reader instead
	 * of seeing a stale running flag
	 */
	netlink_running = 0;
	pr_err("netlink loop exited");
}

static void *netlink_thread(void *arg)
{
	(void)arg;

	netlink_loop();
	return NULL;
}

/*
 * The netlink reader runs on a dedicated thread. It used to sit
 * permanently on one workpool worker, shrinking the pool that
 * module ops now run on. Start/stop mirrors the collector thread:
 * a plain running flag polled between bounded receives, joined at
 * shutdown. Module ops can also flip the reader at runtime (a
 * registrar unload stops it, a registrar load restarts it), so
 * start/stop are serialized: concurrent insmod/rmmod calls must
 * not race pthread_create against pthread_join.
 */
static pthread_mutex_t netlink_ctl_lock = PTHREAD_MUTEX_INITIALIZER;

int netlink_thread_start(void)
{
	pthread_mutex_lock(&netlink_ctl_lock);
	if (netlink_running) {
		pthread_mutex_unlock(&netlink_ctl_lock);
		return 0;
	}

	/* reap a self-exited thread before reusing the handle: the
	 * loop clears netlink_running on its own exit paths, so the
	 * previous handle can still be un-joined here (the join
	 * returns promptly -- that thread cleared the flag on its
	 * way out)
	 */
	if (netlink_thread_joinable) {
		pthread_join(netlink_thread_id, NULL);
		netlink_thread_joinable = 0;
	}

	netlink_running = 1;
	if (pthread_create(&netlink_thread_id, NULL, netlink_thread,
			   NULL) != 0) {
		netlink_running = 0;
		pthread_mutex_unlock(&netlink_ctl_lock);
		pr_err("netlink: failed to start thread");
		return -1;
	}
	netlink_thread_joinable = 1;
	pthread_mutex_unlock(&netlink_ctl_lock);
	pr_info("netlink: thread started");
	return 0;
}

void netlink_thread_stop(void)
{
	pthread_mutex_lock(&netlink_ctl_lock);
	if (!netlink_running) {
		/* the loop may have exited on its own (give-up or hard
		 * receive error): reap it here so stop always leaves
		 * the thread fully joined
		 */
		if (netlink_thread_joinable) {
			pthread_join(netlink_thread_id, NULL);
			netlink_thread_joinable = 0;
		}
		pthread_mutex_unlock(&netlink_ctl_lock);
		return;
	}

	netlink_running = 0;
	pthread_join(netlink_thread_id, NULL);
	netlink_thread_joinable = 0;
	pthread_mutex_unlock(&netlink_ctl_lock);
	pr_info("netlink: thread stopped");
}

/*
 * Called after a kmod payload load: a registrar-class ko registers
 * the netlink protocol, so bring the reader back up without the
 * noisy 5-retry loop a non-registrar kmod would produce. The
 * one-shot probe socket fails when the protocol is not registered.
 */
void netlink_thread_maybe_start(void)
{
	int probe;

	if (netlink_running)
		return;

	probe = socket(PF_NETLINK, SOCK_RAW, NETLINK_CTFORGE);
	if (probe < 0)
		return;
	close(probe);

	netlink_thread_start();
}
