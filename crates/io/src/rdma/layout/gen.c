/*
 * Prints the sizes, field offsets and constants of the verbs header that the
 * binding keeps by hand in sys.rs, so that its test compares them with the
 * release's own header rather than with a second copy made by the same hand.
 *
 * Never part of the build. gen.sh compiles and runs it against an rdma-core
 * source tree and writes its output, with a header, as v50.txt.
 *
 * Output lines:
 *   size <type> <bytes>
 *   offset <type> <field> <bytes>
 *   enum <name> <value>
 *   signed <type> <1 if the type is signed, else 0>
 * where <type> is two words: struct, union or enum, and the C name.
 */
#include <stddef.h>
#include <stdio.h>
#include <infiniband/verbs.h>
#include "compat_port_attr.h"

#define SIZE(T) printf("size %s %zu\n", #T, sizeof(T))
#define OFF(T, f) printf("offset %s %s %zu\n", #T, #f, offsetof(T, f))
#define ENUM(e) printf("enum %s %lld\n", #e, (long long)(e))
/* Against 1, not 0: -Wtype-limits rejects an unsigned type's "< 0". */
#define SIGNED(T) printf("signed %s %d\n", #T, ((T)-1) < (T)1)

int main(void)
{
	printf("pointer %zu\n", sizeof(void *));

	/* Owned by the library: read only before the first pthread field. */
	OFF(struct ibv_device, node_type);
	OFF(struct ibv_device, transport_type);
	OFF(struct ibv_device, name);
	OFF(struct ibv_device, dev_name);

	OFF(struct ibv_context, device);
	OFF(struct ibv_context, ops);
	OFF(struct ibv_context, cmd_fd);
	OFF(struct ibv_context, async_fd);
	OFF(struct ibv_context, num_comp_vectors);
	OFF(struct ibv_context, mutex);
	OFF(struct ibv_context, ops.poll_cq);
	OFF(struct ibv_context, ops.req_notify_cq);
	OFF(struct ibv_context, ops.post_send);
	OFF(struct ibv_context, ops.post_recv);

	SIZE(struct ibv_context_ops);
	OFF(struct ibv_context_ops, poll_cq);
	OFF(struct ibv_context_ops, req_notify_cq);
	OFF(struct ibv_context_ops, post_send);
	OFF(struct ibv_context_ops, post_recv);

	SIZE(struct ibv_comp_channel);
	OFF(struct ibv_comp_channel, context);
	OFF(struct ibv_comp_channel, fd);
	OFF(struct ibv_comp_channel, refcnt);

	OFF(struct ibv_cq, context);
	OFF(struct ibv_cq, channel);
	OFF(struct ibv_cq, cq_context);
	OFF(struct ibv_cq, handle);
	OFF(struct ibv_cq, cqe);
	OFF(struct ibv_cq, mutex);

	OFF(struct ibv_qp, context);
	OFF(struct ibv_qp, qp_context);
	OFF(struct ibv_qp, pd);
	OFF(struct ibv_qp, send_cq);
	OFF(struct ibv_qp, recv_cq);
	OFF(struct ibv_qp, srq);
	OFF(struct ibv_qp, handle);
	OFF(struct ibv_qp, qp_num);
	OFF(struct ibv_qp, state);
	OFF(struct ibv_qp, qp_type);
	OFF(struct ibv_qp, mutex);

	SIZE(struct ibv_mr);
	OFF(struct ibv_mr, context);
	OFF(struct ibv_mr, pd);
	OFF(struct ibv_mr, addr);
	OFF(struct ibv_mr, length);
	OFF(struct ibv_mr, handle);
	OFF(struct ibv_mr, lkey);
	OFF(struct ibv_mr, rkey);

	/* Allocated by the binding and filled or read by the library. */
	SIZE(struct ibv_device_attr);
	OFF(struct ibv_device_attr, fw_ver);
	OFF(struct ibv_device_attr, node_guid);
	OFF(struct ibv_device_attr, sys_image_guid);
	OFF(struct ibv_device_attr, max_mr_size);
	OFF(struct ibv_device_attr, page_size_cap);
	OFF(struct ibv_device_attr, vendor_id);
	OFF(struct ibv_device_attr, vendor_part_id);
	OFF(struct ibv_device_attr, hw_ver);
	OFF(struct ibv_device_attr, max_qp);
	OFF(struct ibv_device_attr, max_qp_wr);
	OFF(struct ibv_device_attr, device_cap_flags);
	OFF(struct ibv_device_attr, max_sge);
	OFF(struct ibv_device_attr, max_cq);
	OFF(struct ibv_device_attr, max_cqe);
	OFF(struct ibv_device_attr, max_mr);
	OFF(struct ibv_device_attr, max_pd);
	OFF(struct ibv_device_attr, atomic_cap);
	OFF(struct ibv_device_attr, max_srq_sge);
	OFF(struct ibv_device_attr, max_pkeys);
	OFF(struct ibv_device_attr, local_ca_ack_delay);
	OFF(struct ibv_device_attr, phys_port_cnt);

	SIZE(struct ibv_port_attr);
	OFF(struct ibv_port_attr, state);
	OFF(struct ibv_port_attr, max_mtu);
	OFF(struct ibv_port_attr, active_mtu);
	OFF(struct ibv_port_attr, gid_tbl_len);
	OFF(struct ibv_port_attr, lid);
	OFF(struct ibv_port_attr, phys_state);
	OFF(struct ibv_port_attr, link_layer);
	OFF(struct ibv_port_attr, flags);
	OFF(struct ibv_port_attr, port_cap_flags2);
	OFF(struct ibv_port_attr, active_speed_ex);

	SIZE(struct _compat_ibv_port_attr);
	OFF(struct _compat_ibv_port_attr, state);
	OFF(struct _compat_ibv_port_attr, max_mtu);
	OFF(struct _compat_ibv_port_attr, active_mtu);
	OFF(struct _compat_ibv_port_attr, gid_tbl_len);
	OFF(struct _compat_ibv_port_attr, lid);
	OFF(struct _compat_ibv_port_attr, phys_state);
	OFF(struct _compat_ibv_port_attr, link_layer);
	OFF(struct _compat_ibv_port_attr, flags);

	SIZE(union ibv_gid);
	OFF(union ibv_gid, raw);

	SIZE(struct ibv_gid_entry);
	OFF(struct ibv_gid_entry, gid);
	OFF(struct ibv_gid_entry, gid_index);
	OFF(struct ibv_gid_entry, port_num);
	OFF(struct ibv_gid_entry, gid_type);
	OFF(struct ibv_gid_entry, ndev_ifindex);

	SIZE(struct ibv_async_event);
	OFF(struct ibv_async_event, element);
	OFF(struct ibv_async_event, event_type);

	SIZE(struct ibv_qp_cap);
	OFF(struct ibv_qp_cap, max_send_wr);
	OFF(struct ibv_qp_cap, max_recv_wr);
	OFF(struct ibv_qp_cap, max_send_sge);
	OFF(struct ibv_qp_cap, max_recv_sge);
	OFF(struct ibv_qp_cap, max_inline_data);

	SIZE(struct ibv_qp_init_attr);
	OFF(struct ibv_qp_init_attr, qp_context);
	OFF(struct ibv_qp_init_attr, send_cq);
	OFF(struct ibv_qp_init_attr, recv_cq);
	OFF(struct ibv_qp_init_attr, srq);
	OFF(struct ibv_qp_init_attr, cap);
	OFF(struct ibv_qp_init_attr, qp_type);
	OFF(struct ibv_qp_init_attr, sq_sig_all);

	SIZE(struct ibv_global_route);
	OFF(struct ibv_global_route, dgid);
	OFF(struct ibv_global_route, flow_label);
	OFF(struct ibv_global_route, sgid_index);
	OFF(struct ibv_global_route, hop_limit);
	OFF(struct ibv_global_route, traffic_class);

	SIZE(struct ibv_ah_attr);
	OFF(struct ibv_ah_attr, grh);
	OFF(struct ibv_ah_attr, dlid);
	OFF(struct ibv_ah_attr, sl);
	OFF(struct ibv_ah_attr, src_path_bits);
	OFF(struct ibv_ah_attr, static_rate);
	OFF(struct ibv_ah_attr, is_global);
	OFF(struct ibv_ah_attr, port_num);

	SIZE(struct ibv_qp_attr);
	OFF(struct ibv_qp_attr, qp_state);
	OFF(struct ibv_qp_attr, cur_qp_state);
	OFF(struct ibv_qp_attr, path_mtu);
	OFF(struct ibv_qp_attr, path_mig_state);
	OFF(struct ibv_qp_attr, qkey);
	OFF(struct ibv_qp_attr, rq_psn);
	OFF(struct ibv_qp_attr, sq_psn);
	OFF(struct ibv_qp_attr, dest_qp_num);
	OFF(struct ibv_qp_attr, qp_access_flags);
	OFF(struct ibv_qp_attr, cap);
	OFF(struct ibv_qp_attr, ah_attr);
	OFF(struct ibv_qp_attr, alt_ah_attr);
	OFF(struct ibv_qp_attr, pkey_index);
	OFF(struct ibv_qp_attr, alt_pkey_index);
	OFF(struct ibv_qp_attr, en_sqd_async_notify);
	OFF(struct ibv_qp_attr, sq_draining);
	OFF(struct ibv_qp_attr, max_rd_atomic);
	OFF(struct ibv_qp_attr, max_dest_rd_atomic);
	OFF(struct ibv_qp_attr, min_rnr_timer);
	OFF(struct ibv_qp_attr, port_num);
	OFF(struct ibv_qp_attr, timeout);
	OFF(struct ibv_qp_attr, retry_cnt);
	OFF(struct ibv_qp_attr, rnr_retry);
	OFF(struct ibv_qp_attr, alt_port_num);
	OFF(struct ibv_qp_attr, alt_timeout);
	OFF(struct ibv_qp_attr, rate_limit);

	SIZE(struct ibv_sge);
	OFF(struct ibv_sge, addr);
	OFF(struct ibv_sge, length);
	OFF(struct ibv_sge, lkey);

	SIZE(struct ibv_send_wr);
	OFF(struct ibv_send_wr, wr_id);
	OFF(struct ibv_send_wr, next);
	OFF(struct ibv_send_wr, sg_list);
	OFF(struct ibv_send_wr, num_sge);
	OFF(struct ibv_send_wr, opcode);
	OFF(struct ibv_send_wr, send_flags);
	OFF(struct ibv_send_wr, imm_data);
	OFF(struct ibv_send_wr, wr);
	OFF(struct ibv_send_wr, qp_type);
	OFF(struct ibv_send_wr, bind_mw);

	SIZE(struct ibv_recv_wr);
	OFF(struct ibv_recv_wr, wr_id);
	OFF(struct ibv_recv_wr, next);
	OFF(struct ibv_recv_wr, sg_list);
	OFF(struct ibv_recv_wr, num_sge);

	SIZE(struct ibv_wc);
	OFF(struct ibv_wc, wr_id);
	OFF(struct ibv_wc, status);
	OFF(struct ibv_wc, opcode);
	OFF(struct ibv_wc, vendor_err);
	OFF(struct ibv_wc, byte_len);
	OFF(struct ibv_wc, imm_data);
	OFF(struct ibv_wc, qp_num);
	OFF(struct ibv_wc, src_qp);
	OFF(struct ibv_wc, wc_flags);
	OFF(struct ibv_wc, pkey_index);
	OFF(struct ibv_wc, slid);
	OFF(struct ibv_wc, sl);
	OFF(struct ibv_wc, dlid_path_bits);

	SIGNED(enum ibv_fork_status);
	SIGNED(enum ibv_node_type);
	SIGNED(enum ibv_transport_type);

	ENUM(IBV_NODE_CA);
	ENUM(IBV_TRANSPORT_IB);
	ENUM(IBV_TRANSPORT_IWARP);
	ENUM(IBV_FORK_DISABLED);
	ENUM(IBV_FORK_ENABLED);
	ENUM(IBV_FORK_UNNEEDED);
	ENUM(IBV_PORT_ACTIVE);
	ENUM(IBV_LINK_LAYER_UNSPECIFIED);
	ENUM(IBV_LINK_LAYER_INFINIBAND);
	ENUM(IBV_LINK_LAYER_ETHERNET);
	ENUM(IBV_GID_TYPE_IB);
	ENUM(IBV_GID_TYPE_ROCE_V1);
	ENUM(IBV_GID_TYPE_ROCE_V2);
	ENUM(IBV_MTU_256);
	ENUM(IBV_MTU_512);
	ENUM(IBV_MTU_1024);
	ENUM(IBV_MTU_2048);
	ENUM(IBV_MTU_4096);
	ENUM(IBV_ACCESS_LOCAL_WRITE);
	ENUM(IBV_QPT_RC);
	ENUM(IBV_QPS_RESET);
	ENUM(IBV_QPS_INIT);
	ENUM(IBV_QPS_RTR);
	ENUM(IBV_QPS_RTS);
	ENUM(IBV_QPS_ERR);
	ENUM(IBV_QP_STATE);
	ENUM(IBV_QP_ACCESS_FLAGS);
	ENUM(IBV_QP_PKEY_INDEX);
	ENUM(IBV_QP_PORT);
	ENUM(IBV_QP_AV);
	ENUM(IBV_QP_PATH_MTU);
	ENUM(IBV_QP_TIMEOUT);
	ENUM(IBV_QP_RETRY_CNT);
	ENUM(IBV_QP_RNR_RETRY);
	ENUM(IBV_QP_RQ_PSN);
	ENUM(IBV_QP_MAX_QP_RD_ATOMIC);
	ENUM(IBV_QP_MIN_RNR_TIMER);
	ENUM(IBV_QP_SQ_PSN);
	ENUM(IBV_QP_MAX_DEST_RD_ATOMIC);
	ENUM(IBV_QP_CAP);
	ENUM(IBV_QP_DEST_QPN);
	ENUM(IBV_WR_SEND);
	ENUM(IBV_WR_SEND_WITH_IMM);
	ENUM(IBV_SEND_SIGNALED);
	ENUM(IBV_SEND_INLINE);
	ENUM(IBV_WC_SUCCESS);
	ENUM(IBV_WC_LOC_LEN_ERR);
	ENUM(IBV_WC_WR_FLUSH_ERR);
	ENUM(IBV_WC_RETRY_EXC_ERR);
	ENUM(IBV_WC_RNR_RETRY_EXC_ERR);
	ENUM(IBV_WC_SEND);
	ENUM(IBV_WC_RECV);
	ENUM(IBV_WC_WITH_IMM);
	ENUM(IBV_EVENT_CQ_ERR);
	ENUM(IBV_EVENT_QP_FATAL);
	ENUM(IBV_EVENT_QP_REQ_ERR);
	ENUM(IBV_EVENT_QP_ACCESS_ERR);
	ENUM(IBV_EVENT_COMM_EST);
	ENUM(IBV_EVENT_SQ_DRAINED);
	ENUM(IBV_EVENT_PATH_MIG);
	ENUM(IBV_EVENT_PATH_MIG_ERR);
	ENUM(IBV_EVENT_DEVICE_FATAL);
	ENUM(IBV_EVENT_PORT_ACTIVE);
	ENUM(IBV_EVENT_PORT_ERR);
	ENUM(IBV_EVENT_LID_CHANGE);
	ENUM(IBV_EVENT_PKEY_CHANGE);
	ENUM(IBV_EVENT_SM_CHANGE);
	ENUM(IBV_EVENT_SRQ_ERR);
	ENUM(IBV_EVENT_SRQ_LIMIT_REACHED);
	ENUM(IBV_EVENT_QP_LAST_WQE_REACHED);
	ENUM(IBV_EVENT_CLIENT_REREGISTER);
	ENUM(IBV_EVENT_GID_CHANGE);
	ENUM(IBV_EVENT_WQ_FATAL);
	return 0;
}
