/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (C) 2026 Almanack LLC
 *
 * Clean-room Ethernet ifnet driver for FreeBSD/Wasm (wn0).
 *
 * Provenance: written from scratch solely against the audited MIT host
 * network interface (js/core/kernel.ts netImports():
 * wasm_driver_net_{init,send,rx_len,recv} + WASM_IRQ_NET = 2) and
 * BSD-licensed FreeBSD kernel headers (<net/if.h>, <net/if_var.h>,
 * <net/ethernet.h>, <net/bpf.h>, <sys/taskqueue.h>, <machine/wasm.h>).
 * No GPL or virtio network driver source was read or used.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/epoch.h>
#include <sys/errno.h>
#include <sys/eventhandler.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mbuf.h>
#include <sys/mutex.h>
#include <sys/sockio.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/taskqueue.h>

#include <net/bpf.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <net/if_var.h>

#include <vm/uma.h>

#include <machine/atomic.h>
#include <machine/wasm.h>

#define	WASM_NET_IMPORT(name)						\
	__attribute__((import_module("unkernel"), import_name(#name)))

/*
 * Maximum Ethernet frame size accepted on TX and RX (14-byte Ethernet header +
 * 1500-byte MTU + 4-byte FCS = 1518 bytes). Oversized RX frames are drained
 * and dropped without ever being truncated into the network stack.
 */
#define	WASM_NET_MAX_FRAME	ETHER_MAX_LEN
#define	WASM_NET_RX_BUDGET	64

WASM_NET_IMPORT(wasm_driver_net_init)
extern int64_t wasm_driver_net_init(uint64_t mac_ptr);

WASM_NET_IMPORT(wasm_driver_net_send)
extern int64_t wasm_driver_net_send(uint64_t buf_ptr, uint64_t len);

WASM_NET_IMPORT(wasm_driver_net_rx_len)
extern int64_t wasm_driver_net_rx_len(void);

WASM_NET_IMPORT(wasm_driver_net_recv)
extern int64_t wasm_driver_net_recv(uint64_t buf_ptr, uint64_t max);

struct wasm_net_softc {
	if_t		ifp;
	struct mtx	tx_mtx;
	struct task	rx_task;
	uint8_t		mac[ETHER_ADDR_LEN];
	uint8_t		tx_buf[WASM_NET_MAX_FRAME];
};

static struct wasm_net_softc wasm_net_sc;
static uint32_t wasm_net_attached;
static uint64_t wasm_net_stat_tx;
static uint64_t wasm_net_stat_rx;
static uint64_t wasm_net_stat_drops;
static uint64_t wasm_net_stat_errors;

static SYSCTL_NODE(_dev, OID_AUTO, wasm_net, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "FreeBSD/Wasm clean-room Ethernet driver");
SYSCTL_UINT(_dev_wasm_net, OID_AUTO, attached, CTLFLAG_RD,
    &wasm_net_attached, 0, "1 if wn0 attached to a host NetDevice, else 0");
SYSCTL_UQUAD(_dev_wasm_net, OID_AUTO, tx, CTLFLAG_RD,
    &wasm_net_stat_tx, 0, "Total frames transmitted");
SYSCTL_UQUAD(_dev_wasm_net, OID_AUTO, rx, CTLFLAG_RD,
    &wasm_net_stat_rx, 0, "Total frames received");
SYSCTL_UQUAD(_dev_wasm_net, OID_AUTO, drops, CTLFLAG_RD,
    &wasm_net_stat_drops, 0, "Total frames dropped (oversized, down, or OOM)");
SYSCTL_UQUAD(_dev_wasm_net, OID_AUTO, errors, CTLFLAG_RD,
    &wasm_net_stat_errors, 0, "Total TX/RX driver errors");

static void
wasm_net_init_if(void *arg)
{
	struct wasm_net_softc *sc = arg;
	if_t ifp = sc->ifp;

	if_setdrvflagbits(ifp, IFF_DRV_RUNNING, 0);
	if_link_state_change(ifp, LINK_STATE_UP);
	taskqueue_enqueue(taskqueue_fast, &sc->rx_task);
}

static int
wasm_net_transmit(if_t ifp, struct mbuf *m)
{
	struct wasm_net_softc *sc = if_getsoftc(ifp);
	int len;
	int64_t sent;

	if ((if_getdrvflags(ifp) & IFF_DRV_RUNNING) == 0) {
		atomic_add_64(&wasm_net_stat_drops, 1);
		if_inc_counter(ifp, IFCOUNTER_OQDROPS, 1);
		m_freem(m);
		return (ENETDOWN);
	}

	len = m->m_pkthdr.len;
	if (len <= 0 || len > WASM_NET_MAX_FRAME) {
		atomic_add_64(&wasm_net_stat_drops, 1);
		atomic_add_64(&wasm_net_stat_errors, 1);
		if_inc_counter(ifp, IFCOUNTER_OERRORS, 1);
		m_freem(m);
		return (EMSGSIZE);
	}

	/* Hold tx_mtx ONLY around the bounce-buffer copy and host send. */
	mtx_lock(&sc->tx_mtx);
	m_copydata(m, 0, len, (caddr_t)sc->tx_buf);
	sent = wasm_driver_net_send((uint64_t)(uintptr_t)sc->tx_buf,
	    (uint64_t)len);
	mtx_unlock(&sc->tx_mtx);

	if (sent < 0 || sent != len) {
		atomic_add_64(&wasm_net_stat_errors, 1);
		if_inc_counter(ifp, IFCOUNTER_OERRORS, 1);
		m_freem(m);
		return (EIO);
	}

	BPF_MTAP(ifp, m);
	if_inc_counter(ifp, IFCOUNTER_OPACKETS, 1);
	if_inc_counter(ifp, IFCOUNTER_OBYTES, len);
	atomic_add_64(&wasm_net_stat_tx, 1);
	m_freem(m);
	return (0);
}

static void
wasm_net_qflush(if_t ifp __unused)
{
	/* Synchronous transmit path; no driver-private TX queue to flush. */
}

static int
wasm_net_ioctl(if_t ifp, u_long cmd, caddr_t data)
{
	struct wasm_net_softc *sc = if_getsoftc(ifp);
	struct ifreq *ifr = (struct ifreq *)data;

	switch (cmd) {
	case SIOCSIFFLAGS:
		if ((if_getflags(ifp) & IFF_UP) != 0) {
			if ((if_getdrvflags(ifp) & IFF_DRV_RUNNING) == 0)
				wasm_net_init_if(sc);
		} else {
			if ((if_getdrvflags(ifp) & IFF_DRV_RUNNING) != 0) {
				if_setdrvflagbits(ifp, 0, IFF_DRV_RUNNING);
				if_link_state_change(ifp, LINK_STATE_DOWN);
			}
		}
		return (0);
	case SIOCSIFMTU:
		if (ifr->ifr_mtu < ETHERMIN || ifr->ifr_mtu > ETHERMTU)
			return (EINVAL);
		if_setmtu(ifp, ifr->ifr_mtu);
		return (0);
	case SIOCADDMULTI:
	case SIOCDELMULTI:
		return (0);
	default:
		return (ether_ioctl(ifp, cmd, data));
	}
}

static void
wasm_net_intr(void *arg)
{
	struct wasm_net_softc *sc = arg;

	taskqueue_enqueue(taskqueue_fast, &sc->rx_task);
}

static void
wasm_net_rx_fn(void *ctx, int pending __unused)
{
	struct wasm_net_softc *sc = ctx;
	if_t ifp = sc->ifp;
	struct epoch_tracker et;
	struct mbuf *m;
	int64_t flen, got;
	int n;
	bool running;

	running = (if_getdrvflags(ifp) & IFF_DRV_RUNNING) != 0;
	NET_EPOCH_ENTER(et);
	for (n = 0; n < WASM_NET_RX_BUDGET; n++) {
		flen = wasm_driver_net_rx_len();
		if (flen <= 0)
			break;

		if (!running) {
			/* Interface is down: drain and count as dropped. */
			(void)wasm_driver_net_recv(0, 0);
			atomic_add_64(&wasm_net_stat_drops, 1);
			if_inc_counter(ifp, IFCOUNTER_IQDROPS, 1);
			continue;
		}

		if (flen > WASM_NET_MAX_FRAME) {
			/* Oversized frame: drop without truncating into stack. */
			(void)wasm_driver_net_recv(0, 0);
			atomic_add_64(&wasm_net_stat_drops, 1);
			if_inc_counter(ifp, IFCOUNTER_IERRORS, 1);
			continue;
		}

		m = m_get2((int)flen + ETHER_ALIGN, M_NOWAIT, MT_DATA,
		    M_PKTHDR);
		if (m == NULL) {
			(void)wasm_driver_net_recv(0, 0);
			atomic_add_64(&wasm_net_stat_drops, 1);
			atomic_add_64(&wasm_net_stat_errors, 1);
			if_inc_counter(ifp, IFCOUNTER_IQDROPS, 1);
			continue;
		}

		m_adj(m, ETHER_ALIGN);
		got = wasm_driver_net_recv(
		    (uint64_t)(uintptr_t)mtod(m, void *), (uint64_t)flen);
		if (got <= 0 || got > flen) {
			m_freem(m);
			atomic_add_64(&wasm_net_stat_drops, 1);
			atomic_add_64(&wasm_net_stat_errors, 1);
			if_inc_counter(ifp, IFCOUNTER_IERRORS, 1);
			continue;
		}

		m->m_len = m->m_pkthdr.len = (int)got;
		m->m_pkthdr.rcvif = ifp;
		if_inc_counter(ifp, IFCOUNTER_IPACKETS, 1);
		if_inc_counter(ifp, IFCOUNTER_IBYTES, got);
		atomic_add_64(&wasm_net_stat_rx, 1);
		if_input(ifp, m);
	}
	NET_EPOCH_EXIT(et);

	/* Bounded RX budget: re-enqueue if more frames are queued on host. */
	if (wasm_driver_net_rx_len() > 0)
		taskqueue_enqueue(taskqueue_fast, &sc->rx_task);
}

static void
wasm_net_shutdown(void *arg __unused, int howto __unused)
{
	if (!wasm_net_attached)
		return;
	uma_zone_reclaim(zone_pack, UMA_RECLAIM_DRAIN);
	uma_zone_reclaim(zone_clust, UMA_RECLAIM_DRAIN);
	printf("wasm_net: tx=%ju rx=%ju drops=%ju errors=%ju mbuf_cur=%d pack_cur=%d clust_cur=%d\n",
	    (uintmax_t)wasm_net_stat_tx,
	    (uintmax_t)wasm_net_stat_rx,
	    (uintmax_t)wasm_net_stat_drops,
	    (uintmax_t)wasm_net_stat_errors,
	    uma_zone_get_cur(zone_mbuf),
	    uma_zone_get_cur(zone_pack),
	    uma_zone_get_cur(zone_clust));
}

static void
wasm_net_sysinit(void *dummy __unused)
{
	struct wasm_net_softc *sc = &wasm_net_sc;
	if_t ifp;

	memset(sc, 0, sizeof(*sc));
	if (wasm_driver_net_init((uint64_t)(uintptr_t)sc->mac) < 0)
		return;

	mtx_init(&sc->tx_mtx, "wasm_net_tx", NULL, MTX_DEF);
	TASK_INIT(&sc->rx_task, 0, wasm_net_rx_fn, sc);

	ifp = if_alloc(IFT_ETHER);
	if (ifp == NULL) {
		printf("wn0: failed to allocate ifnet\n");
		return;
	}
	sc->ifp = ifp;

	if_initname(ifp, "wn", 0);
	if_setsoftc(ifp, sc);
	if_setflags(ifp, IFF_BROADCAST | IFF_SIMPLEX | IFF_MULTICAST);
	if_setcapabilities(ifp, 0);
	if_setcapenable(ifp, 0);
	if_setmtu(ifp, ETHERMTU);
	if_setinitfn(ifp, wasm_net_init_if);
	if_settransmitfn(ifp, wasm_net_transmit);
	if_setqflushfn(ifp, wasm_net_qflush);
	if_setioctlfn(ifp, wasm_net_ioctl);

	ether_ifattach(ifp, sc->mac);
	wasm_intr_establish(WASM_IRQ_NET, wasm_net_intr, sc);
	EVENTHANDLER_REGISTER(shutdown_post_sync, wasm_net_shutdown, NULL,
	    SHUTDOWN_PRI_LAST);
	wasm_net_attached = 1;

	printf("wn0: <wasm-net> MAC %02x:%02x:%02x:%02x:%02x:%02x MTU %d\n",
	    sc->mac[0], sc->mac[1], sc->mac[2],
	    sc->mac[3], sc->mac[4], sc->mac[5], ETHERMTU);
}

SYSINIT(wasm_net, SI_SUB_DRIVERS, SI_ORDER_ANY, wasm_net_sysinit, NULL);
