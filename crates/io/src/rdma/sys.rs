//! The verbs library's structures and constants, kept by hand, and the type of
//! every call the binding makes into it.
//!
//! Nothing here is generated at build time and no header is needed. The
//! expectations come from the release's own header instead: `layout/gen.sh`
//! compiles `layout/gen.c` against rdma-core v50.0 and writes `layout/v50.txt`,
//! and `layouts_match_the_v50_header` compares every size, offset and constant
//! below with it; `signatures_match_the_call_list` compares every call type
//! with `layout/calls.txt`, whose C side `gen.sh` compiles with `-Werror`
//! against the same headers.
//!
//! Structures the library owns (the context, a completion queue, a queue pair)
//! are kept only up to their first `pthread_mutex_t`, whose size differs
//! between targets, and are never read past it. Structures this code allocates
//! hold no pthread type and are kept whole.

use core::ffi::{CStr, c_char, c_int, c_uint, c_void};
use core::marker::{PhantomData, PhantomPinned};
use core::ptr;
use core::ptr::NonNull;

use super::loader::Resolve;

/// A type whose values only the library makes, and which this code only
/// points at.
macro_rules! opaque {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[repr(C)]
        pub(crate) struct $name {
            _opaque: [u8; 0],
            _not_send_sync_unpin: PhantomData<(*mut u8, PhantomPinned)>,
        }
    };
}

opaque!(
    /// `struct ibv_pd`.
    IbvPd
);

/// `struct ibv_device`, up to its name. Owned by the library; read only.
#[repr(C)]
pub(crate) struct IbvDevice {
    _ops: [*mut c_void; 2],
    pub(crate) node_type: c_int,
    pub(crate) transport_type: c_int,
    pub(crate) name: [c_char; 64],
}

/// `struct ibv_context_ops`: 32 pointers, of which the binding calls the
/// 12th, 13th, 26th and 27th, the data path's four inline functions of the
/// header. Each is `None` where the library left it null, which the checks
/// at open refuse.
#[repr(C)]
pub(crate) struct IbvContextOps {
    _first: [*mut c_void; 11],
    pub(crate) poll_cq: Option<PollCq>,
    pub(crate) req_notify_cq: Option<ReqNotifyCq>,
    _middle: [*mut c_void; 12],
    pub(crate) post_send: Option<PostSend>,
    pub(crate) post_recv: Option<PostRecv>,
    _last: [*mut c_void; 5],
}

impl IbvContextOps {
    /// A table whose every entry is null: for a context a test or a
    /// stand-in builds, with the entries it needs filled in.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "used only by the tests' fakes until the stand-in uses it"
        )
    )]
    pub(crate) const NULL: Self = Self {
        _first: [ptr::null_mut(); 11],
        poll_cq: None,
        req_notify_cq: None,
        _middle: [ptr::null_mut(); 12],
        post_send: None,
        post_recv: None,
        _last: [ptr::null_mut(); 5],
    };
}

/// `struct ibv_context`, up to its mutex. Owned by the library.
#[repr(C)]
pub(crate) struct IbvContext {
    pub(crate) device: *mut IbvDevice,
    pub(crate) ops: IbvContextOps,
    pub(crate) cmd_fd: c_int,
    pub(crate) async_fd: c_int,
    pub(crate) num_comp_vectors: c_int,
}

/// `struct ibv_comp_channel`. Owned by the library.
#[repr(C)]
pub(crate) struct IbvCompChannel {
    pub(crate) context: *mut IbvContext,
    pub(crate) fd: c_int,
    pub(crate) refcnt: c_int,
}

/// `struct ibv_cq`, up to its mutex. Owned by the library.
#[repr(C)]
pub(crate) struct IbvCq {
    pub(crate) context: *mut IbvContext,
    pub(crate) channel: *mut IbvCompChannel,
    pub(crate) cq_context: *mut c_void,
    pub(crate) handle: u32,
    pub(crate) cqe: c_int,
}

/// `struct ibv_qp`, up to its mutex. Owned by the library.
#[repr(C)]
pub(crate) struct IbvQp {
    pub(crate) context: *mut IbvContext,
    pub(crate) qp_context: *mut c_void,
    pub(crate) pd: *mut IbvPd,
    pub(crate) send_cq: *mut IbvCq,
    pub(crate) recv_cq: *mut IbvCq,
    pub(crate) srq: *mut c_void,
    pub(crate) handle: u32,
    pub(crate) qp_num: u32,
    pub(crate) state: u32,
    pub(crate) qp_type: u32,
}

/// `struct ibv_mr`. Owned by the library.
#[repr(C)]
pub(crate) struct IbvMr {
    pub(crate) context: *mut IbvContext,
    pub(crate) pd: *mut IbvPd,
    pub(crate) addr: *mut c_void,
    pub(crate) length: usize,
    pub(crate) handle: u32,
    pub(crate) lkey: u32,
    pub(crate) rkey: u32,
}

/// `struct ibv_device_attr`, whole: the library fills all of it.
#[repr(C)]
pub(crate) struct IbvDeviceAttr {
    pub(crate) fw_ver: [c_char; 64],
    pub(crate) node_guid: u64,
    pub(crate) sys_image_guid: u64,
    pub(crate) max_mr_size: u64,
    pub(crate) page_size_cap: u64,
    pub(crate) vendor_id: u32,
    pub(crate) vendor_part_id: u32,
    pub(crate) hw_ver: u32,
    pub(crate) max_qp: c_int,
    pub(crate) max_qp_wr: c_int,
    pub(crate) device_cap_flags: c_uint,
    pub(crate) max_sge: c_int,
    pub(crate) max_sge_rd: c_int,
    pub(crate) max_cq: c_int,
    pub(crate) max_cqe: c_int,
    pub(crate) max_mr: c_int,
    pub(crate) max_pd: c_int,
    pub(crate) max_qp_rd_atom: c_int,
    pub(crate) max_ee_rd_atom: c_int,
    pub(crate) max_res_rd_atom: c_int,
    pub(crate) max_qp_init_rd_atom: c_int,
    pub(crate) max_ee_init_rd_atom: c_int,
    pub(crate) atomic_cap: u32,
    pub(crate) max_ee: c_int,
    pub(crate) max_rdd: c_int,
    pub(crate) max_mw: c_int,
    pub(crate) max_raw_ipv6_qp: c_int,
    pub(crate) max_raw_ethy_qp: c_int,
    pub(crate) max_mcast_grp: c_int,
    pub(crate) max_mcast_qp_attach: c_int,
    pub(crate) max_total_mcast_qp_attach: c_int,
    pub(crate) max_ah: c_int,
    pub(crate) max_fmr: c_int,
    pub(crate) max_map_per_fmr: c_int,
    pub(crate) max_srq: c_int,
    pub(crate) max_srq_wr: c_int,
    pub(crate) max_srq_sge: c_int,
    pub(crate) max_pkeys: u16,
    pub(crate) local_ca_ack_delay: u8,
    pub(crate) phys_port_cnt: u8,
}

impl IbvDeviceAttr {
    pub(crate) const ZERO: Self = Self {
        fw_ver: [0; 64],
        node_guid: 0,
        sys_image_guid: 0,
        max_mr_size: 0,
        page_size_cap: 0,
        vendor_id: 0,
        vendor_part_id: 0,
        hw_ver: 0,
        max_qp: 0,
        max_qp_wr: 0,
        device_cap_flags: 0,
        max_sge: 0,
        max_sge_rd: 0,
        max_cq: 0,
        max_cqe: 0,
        max_mr: 0,
        max_pd: 0,
        max_qp_rd_atom: 0,
        max_ee_rd_atom: 0,
        max_res_rd_atom: 0,
        max_qp_init_rd_atom: 0,
        max_ee_init_rd_atom: 0,
        atomic_cap: 0,
        max_ee: 0,
        max_rdd: 0,
        max_mw: 0,
        max_raw_ipv6_qp: 0,
        max_raw_ethy_qp: 0,
        max_mcast_grp: 0,
        max_mcast_qp_attach: 0,
        max_total_mcast_qp_attach: 0,
        max_ah: 0,
        max_fmr: 0,
        max_map_per_fmr: 0,
        max_srq: 0,
        max_srq_wr: 0,
        max_srq_sge: 0,
        max_pkeys: 0,
        local_ca_ack_delay: 0,
        phys_port_cnt: 0,
    };
}

/// `struct ibv_port_attr`, whole. The binding passes a zeroed one of these
/// to the exported `ibv_query_port`, which fills its first part, the layout
/// of [`CompatIbvPortAttr`], as the header's inline wrapper does.
#[repr(C)]
pub(crate) struct IbvPortAttr {
    pub(crate) state: u32,
    pub(crate) max_mtu: u32,
    pub(crate) active_mtu: u32,
    pub(crate) gid_tbl_len: c_int,
    pub(crate) port_cap_flags: u32,
    pub(crate) max_msg_sz: u32,
    pub(crate) bad_pkey_cntr: u32,
    pub(crate) qkey_viol_cntr: u32,
    pub(crate) pkey_tbl_len: u16,
    pub(crate) lid: u16,
    pub(crate) sm_lid: u16,
    pub(crate) lmc: u8,
    pub(crate) max_vl_num: u8,
    pub(crate) sm_sl: u8,
    pub(crate) subnet_timeout: u8,
    pub(crate) init_type_reply: u8,
    pub(crate) active_width: u8,
    pub(crate) active_speed: u8,
    pub(crate) phys_state: u8,
    pub(crate) link_layer: u8,
    pub(crate) flags: u8,
    pub(crate) port_cap_flags2: u16,
    pub(crate) active_speed_ex: u32,
}

impl IbvPortAttr {
    pub(crate) const ZERO: Self = Self {
        state: 0,
        max_mtu: 0,
        active_mtu: 0,
        gid_tbl_len: 0,
        port_cap_flags: 0,
        max_msg_sz: 0,
        bad_pkey_cntr: 0,
        qkey_viol_cntr: 0,
        pkey_tbl_len: 0,
        lid: 0,
        sm_lid: 0,
        lmc: 0,
        max_vl_num: 0,
        sm_sl: 0,
        subnet_timeout: 0,
        init_type_reply: 0,
        active_width: 0,
        active_speed: 0,
        phys_state: 0,
        link_layer: 0,
        flags: 0,
        port_cap_flags2: 0,
        active_speed_ex: 0,
    };
}

/// `struct _compat_ibv_port_attr`, which the exported `ibv_query_port` fills
/// (defined in rdma-core's `libibverbs/verbs.c`, not in the header). Only its
/// type is used: the binding passes an [`IbvPortAttr`], of which it is the
/// first part.
#[repr(C)]
pub(crate) struct CompatIbvPortAttr {
    pub(crate) state: u32,
    pub(crate) max_mtu: u32,
    pub(crate) active_mtu: u32,
    pub(crate) gid_tbl_len: c_int,
    pub(crate) port_cap_flags: u32,
    pub(crate) max_msg_sz: u32,
    pub(crate) bad_pkey_cntr: u32,
    pub(crate) qkey_viol_cntr: u32,
    pub(crate) pkey_tbl_len: u16,
    pub(crate) lid: u16,
    pub(crate) sm_lid: u16,
    pub(crate) lmc: u8,
    pub(crate) max_vl_num: u8,
    pub(crate) sm_sl: u8,
    pub(crate) subnet_timeout: u8,
    pub(crate) init_type_reply: u8,
    pub(crate) active_width: u8,
    pub(crate) active_speed: u8,
    pub(crate) phys_state: u8,
    pub(crate) link_layer: u8,
    pub(crate) flags: u8,
}

/// `union ibv_gid`, kept as its 16 bytes, with the union's alignment.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub(crate) struct IbvGid {
    pub(crate) raw: [u8; 16],
}

impl IbvGid {
    pub(crate) const ZERO: Self = Self { raw: [0; 16] };
}

/// `struct ibv_gid_entry`, filled by `_ibv_query_gid_table`.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct IbvGidEntry {
    pub(crate) gid: IbvGid,
    pub(crate) gid_index: u32,
    pub(crate) port_num: u32,
    pub(crate) gid_type: u32,
    pub(crate) ndev_ifindex: u32,
}

impl IbvGidEntry {
    pub(crate) const ZERO: Self = Self {
        gid: IbvGid::ZERO,
        gid_index: 0,
        port_num: 0,
        gid_type: 0,
        ndev_ifindex: 0,
    };
}

/// The `element` of `struct ibv_async_event`: which member is written
/// depends on the event's type.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) union IbvAsyncElement {
    pub(crate) cq: *mut IbvCq,
    pub(crate) qp: *mut IbvQp,
    pub(crate) srq: *mut c_void,
    pub(crate) wq: *mut c_void,
    pub(crate) port_num: c_int,
}

/// `struct ibv_async_event`.
#[repr(C)]
pub(crate) struct IbvAsyncEvent {
    pub(crate) element: IbvAsyncElement,
    pub(crate) event_type: u32,
}

impl IbvAsyncEvent {
    pub(crate) const ZERO: Self = Self {
        element: IbvAsyncElement {
            srq: ptr::null_mut(),
        },
        event_type: 0,
    };
}

/// `struct ibv_qp_cap`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct IbvQpCap {
    pub(crate) max_send_wr: u32,
    pub(crate) max_recv_wr: u32,
    pub(crate) max_send_sge: u32,
    pub(crate) max_recv_sge: u32,
    pub(crate) max_inline_data: u32,
}

/// `struct ibv_qp_init_attr`.
#[repr(C)]
pub(crate) struct IbvQpInitAttr {
    pub(crate) qp_context: *mut c_void,
    pub(crate) send_cq: *mut IbvCq,
    pub(crate) recv_cq: *mut IbvCq,
    pub(crate) srq: *mut c_void,
    pub(crate) cap: IbvQpCap,
    pub(crate) qp_type: u32,
    pub(crate) sq_sig_all: c_int,
}

impl IbvQpInitAttr {
    pub(crate) const ZERO: Self = Self {
        qp_context: ptr::null_mut(),
        send_cq: ptr::null_mut(),
        recv_cq: ptr::null_mut(),
        srq: ptr::null_mut(),
        cap: IbvQpCap {
            max_send_wr: 0,
            max_recv_wr: 0,
            max_send_sge: 0,
            max_recv_sge: 0,
            max_inline_data: 0,
        },
        qp_type: 0,
        sq_sig_all: 0,
    };
}

/// `struct ibv_global_route`.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct IbvGlobalRoute {
    pub(crate) dgid: IbvGid,
    pub(crate) flow_label: u32,
    pub(crate) sgid_index: u8,
    pub(crate) hop_limit: u8,
    pub(crate) traffic_class: u8,
}

/// `struct ibv_ah_attr`.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct IbvAhAttr {
    pub(crate) grh: IbvGlobalRoute,
    pub(crate) dlid: u16,
    pub(crate) sl: u8,
    pub(crate) src_path_bits: u8,
    pub(crate) static_rate: u8,
    pub(crate) is_global: u8,
    pub(crate) port_num: u8,
}

impl IbvAhAttr {
    pub(crate) const ZERO: Self = Self {
        grh: IbvGlobalRoute {
            dgid: IbvGid::ZERO,
            flow_label: 0,
            sgid_index: 0,
            hop_limit: 0,
            traffic_class: 0,
        },
        dlid: 0,
        sl: 0,
        src_path_bits: 0,
        static_rate: 0,
        is_global: 0,
        port_num: 0,
    };
}

/// `struct ibv_qp_attr`.
#[repr(C)]
pub(crate) struct IbvQpAttr {
    pub(crate) qp_state: u32,
    pub(crate) cur_qp_state: u32,
    pub(crate) path_mtu: u32,
    pub(crate) path_mig_state: u32,
    pub(crate) qkey: u32,
    pub(crate) rq_psn: u32,
    pub(crate) sq_psn: u32,
    pub(crate) dest_qp_num: u32,
    pub(crate) qp_access_flags: c_uint,
    pub(crate) cap: IbvQpCap,
    pub(crate) ah_attr: IbvAhAttr,
    pub(crate) alt_ah_attr: IbvAhAttr,
    pub(crate) pkey_index: u16,
    pub(crate) alt_pkey_index: u16,
    pub(crate) en_sqd_async_notify: u8,
    pub(crate) sq_draining: u8,
    pub(crate) max_rd_atomic: u8,
    pub(crate) max_dest_rd_atomic: u8,
    pub(crate) min_rnr_timer: u8,
    pub(crate) port_num: u8,
    pub(crate) timeout: u8,
    pub(crate) retry_cnt: u8,
    pub(crate) rnr_retry: u8,
    pub(crate) alt_port_num: u8,
    pub(crate) alt_timeout: u8,
    pub(crate) rate_limit: u32,
}

impl IbvQpAttr {
    pub(crate) const ZERO: Self = Self {
        qp_state: 0,
        cur_qp_state: 0,
        path_mtu: 0,
        path_mig_state: 0,
        qkey: 0,
        rq_psn: 0,
        sq_psn: 0,
        dest_qp_num: 0,
        qp_access_flags: 0,
        cap: IbvQpInitAttr::ZERO.cap,
        ah_attr: IbvAhAttr::ZERO,
        alt_ah_attr: IbvAhAttr::ZERO,
        pkey_index: 0,
        alt_pkey_index: 0,
        en_sqd_async_notify: 0,
        sq_draining: 0,
        max_rd_atomic: 0,
        max_dest_rd_atomic: 0,
        min_rnr_timer: 0,
        port_num: 0,
        timeout: 0,
        retry_cnt: 0,
        rnr_retry: 0,
        alt_port_num: 0,
        alt_timeout: 0,
        rate_limit: 0,
    };
}

/// `struct ibv_sge`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IbvSge {
    pub(crate) addr: u64,
    pub(crate) length: u32,
    pub(crate) lkey: u32,
}

/// `struct ibv_send_wr`. The unions after the immediate value are kept as
/// zeroed space of their size: a SEND reads none of them.
#[repr(C)]
pub(crate) struct IbvSendWr {
    pub(crate) wr_id: u64,
    pub(crate) next: *mut IbvSendWr,
    pub(crate) sg_list: *mut IbvSge,
    pub(crate) num_sge: c_int,
    pub(crate) opcode: u32,
    pub(crate) send_flags: c_uint,
    /// In network order, as the header says.
    pub(crate) imm_data: u32,
    pub(crate) wr: [u64; 4],
    pub(crate) qp_type: u32,
    pub(crate) bind_mw: [u64; 6],
}

/// `struct ibv_recv_wr`.
#[repr(C)]
pub(crate) struct IbvRecvWr {
    pub(crate) wr_id: u64,
    pub(crate) next: *mut IbvRecvWr,
    pub(crate) sg_list: *mut IbvSge,
    pub(crate) num_sge: c_int,
}

/// `struct ibv_wc`, a completion as the provider writes it.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IbvWc {
    pub(crate) wr_id: u64,
    pub(crate) status: u32,
    pub(crate) opcode: u32,
    pub(crate) vendor_err: u32,
    pub(crate) byte_len: u32,
    /// In network order, as the header says.
    pub(crate) imm_data: u32,
    pub(crate) qp_num: u32,
    pub(crate) src_qp: u32,
    pub(crate) wc_flags: c_uint,
    pub(crate) pkey_index: u16,
    pub(crate) slid: u16,
    pub(crate) sl: u8,
    pub(crate) dlid_path_bits: u8,
}

impl IbvWc {
    pub(crate) const ZERO: Self = Self {
        wr_id: 0,
        status: 0,
        opcode: 0,
        vendor_err: 0,
        byte_len: 0,
        imm_data: 0,
        qp_num: 0,
        src_qp: 0,
        wc_flags: 0,
        pkey_index: 0,
        slid: 0,
        sl: 0,
        dlid_path_bits: 0,
    };
}

/// Declares constants of the header and a table of them for the layout test.
/// One marked `#[cfg(test)]` is read by that test alone: the binding does not
/// use it, and it is kept so that the test checks the enumeration around the
/// values the binding does use.
macro_rules! constants {
    ($($(#[$attr:meta])* $name:ident: $ty:ty = $value:expr;)*) => {
        $($(#[$attr])* pub(crate) const $name: $ty = $value;)*
        #[cfg(test)]
        pub(crate) const CONSTANTS: &[(&str, i64)] = &[$((stringify!($name), $name as i64)),*];
    };
}

constants! {
    #[cfg(test)]
    IBV_NODE_CA: c_int = 1;
    #[cfg(test)]
    IBV_TRANSPORT_IB: c_int = 0;
    IBV_TRANSPORT_IWARP: c_int = 1;
    #[cfg(test)]
    IBV_FORK_DISABLED: c_uint = 0;
    #[cfg(test)]
    IBV_FORK_ENABLED: c_uint = 1;
    IBV_FORK_UNNEEDED: c_uint = 2;
    IBV_PORT_ACTIVE: u32 = 4;
    #[cfg(test)]
    IBV_LINK_LAYER_UNSPECIFIED: u8 = 0;
    IBV_LINK_LAYER_INFINIBAND: u8 = 1;
    IBV_LINK_LAYER_ETHERNET: u8 = 2;
    IBV_GID_TYPE_IB: u32 = 0;
    IBV_GID_TYPE_ROCE_V1: u32 = 1;
    IBV_GID_TYPE_ROCE_V2: u32 = 2;
    IBV_MTU_256: u32 = 1;
    #[cfg(test)]
    IBV_MTU_512: u32 = 2;
    #[cfg(test)]
    IBV_MTU_1024: u32 = 3;
    #[cfg(test)]
    IBV_MTU_2048: u32 = 4;
    IBV_MTU_4096: u32 = 5;
    IBV_ACCESS_LOCAL_WRITE: c_int = 1;
    IBV_QPT_RC: u32 = 2;
    #[cfg(test)]
    IBV_QPS_RESET: u32 = 0;
    IBV_QPS_INIT: u32 = 1;
    IBV_QPS_RTR: u32 = 2;
    IBV_QPS_RTS: u32 = 3;
    IBV_QPS_ERR: u32 = 6;
    IBV_QP_STATE: c_int = 1;
    IBV_QP_ACCESS_FLAGS: c_int = 1 << 3;
    IBV_QP_PKEY_INDEX: c_int = 1 << 4;
    IBV_QP_PORT: c_int = 1 << 5;
    IBV_QP_AV: c_int = 1 << 7;
    IBV_QP_PATH_MTU: c_int = 1 << 8;
    IBV_QP_TIMEOUT: c_int = 1 << 9;
    IBV_QP_RETRY_CNT: c_int = 1 << 10;
    IBV_QP_RNR_RETRY: c_int = 1 << 11;
    IBV_QP_RQ_PSN: c_int = 1 << 12;
    IBV_QP_MAX_QP_RD_ATOMIC: c_int = 1 << 13;
    IBV_QP_MIN_RNR_TIMER: c_int = 1 << 15;
    IBV_QP_SQ_PSN: c_int = 1 << 16;
    IBV_QP_MAX_DEST_RD_ATOMIC: c_int = 1 << 17;
    IBV_QP_CAP: c_int = 1 << 19;
    IBV_QP_DEST_QPN: c_int = 1 << 20;
    IBV_WR_SEND: u32 = 2;
    IBV_WR_SEND_WITH_IMM: u32 = 3;
    IBV_SEND_SIGNALED: c_uint = 1 << 1;
    IBV_SEND_INLINE: c_uint = 1 << 3;
    IBV_WC_SUCCESS: u32 = 0;
    #[cfg(test)]
    IBV_WC_LOC_LEN_ERR: u32 = 1;
    IBV_WC_WR_FLUSH_ERR: u32 = 5;
    #[cfg(test)]
    IBV_WC_RETRY_EXC_ERR: u32 = 12;
    #[cfg(test)]
    IBV_WC_RNR_RETRY_EXC_ERR: u32 = 13;
    #[cfg(test)]
    IBV_WC_SEND: u32 = 0;
    IBV_WC_RECV: u32 = 1 << 7;
    IBV_WC_WITH_IMM: c_uint = 1 << 1;
    IBV_EVENT_CQ_ERR: u32 = 0;
    IBV_EVENT_QP_FATAL: u32 = 1;
    IBV_EVENT_QP_REQ_ERR: u32 = 2;
    IBV_EVENT_QP_ACCESS_ERR: u32 = 3;
    IBV_EVENT_COMM_EST: u32 = 4;
    IBV_EVENT_SQ_DRAINED: u32 = 5;
    IBV_EVENT_PATH_MIG: u32 = 6;
    IBV_EVENT_PATH_MIG_ERR: u32 = 7;
    #[cfg(test)]
    IBV_EVENT_DEVICE_FATAL: u32 = 8;
    IBV_EVENT_PORT_ACTIVE: u32 = 9;
    IBV_EVENT_PORT_ERR: u32 = 10;
    IBV_EVENT_LID_CHANGE: u32 = 11;
    IBV_EVENT_PKEY_CHANGE: u32 = 12;
    IBV_EVENT_SM_CHANGE: u32 = 13;
    #[cfg(test)]
    IBV_EVENT_SRQ_ERR: u32 = 14;
    #[cfg(test)]
    IBV_EVENT_SRQ_LIMIT_REACHED: u32 = 15;
    IBV_EVENT_QP_LAST_WQE_REACHED: u32 = 16;
    IBV_EVENT_CLIENT_REREGISTER: u32 = 17;
    IBV_EVENT_GID_CHANGE: u32 = 18;
    #[cfg(test)]
    IBV_EVENT_WQ_FATAL: u32 = 19;
}

/// One call of `layout/calls.txt` as this file declares it.
#[cfg(test)]
pub(crate) struct Declared {
    pub(crate) name: &'static str,
    /// Whether loading fails without it: false for the optional symbols and
    /// the entries of the table.
    pub(crate) required: bool,
    pub(crate) version: &'static str,
    pub(crate) rust_type: &'static str,
}

/// Declares, from one list, the type of every call the binding makes into
/// the library; the table of resolved symbols and how it is filled; and,
/// for tests, the list as declared and a stand-in function of each type that
/// stops the process if it is ever called.
macro_rules! calls {
    (
        required { $($r_field:ident: $r_alias:ident = $r_name:literal @ $r_version:literal,
            fn($($r_arg:ty),*) $(-> $r_ret:ty)?;)* }
        optional { $($o_field:ident: $o_alias:ident = $o_name:literal @ $o_version:literal,
            fn($($o_arg:ty),*) $(-> $o_ret:ty)?;)* }
        table { $($t_field:ident: $t_alias:ident, fn($($t_arg:ty),*) $(-> $t_ret:ty)?;)* }
    ) => {
        $(pub(crate) type $r_alias = unsafe extern "C" fn($($r_arg),*) $(-> $r_ret)?;)*
        $(pub(crate) type $o_alias = unsafe extern "C" fn($($o_arg),*) $(-> $o_ret)?;)*
        $(pub(crate) type $t_alias = unsafe extern "C" fn($($t_arg),*) $(-> $t_ret)?;)*

        /// Every exported function the binding calls, resolved at its version.
        pub(crate) struct Symbols {
            $(pub(crate) $r_field: $r_alias,)*
            $(pub(crate) $o_field: Option<$o_alias>,)*
        }

        impl Symbols {
            /// Resolves every symbol of the list. A required one that is
            /// missing is returned as `Err` with its name and version.
            pub(crate) fn resolve(
                resolver: &dyn Resolve,
            ) -> Result<Self, (&'static str, &'static str)> {
                Ok(Self {
                    $($r_field: {
                        let address: NonNull<c_void> = resolver
                            .resolve(concat_c!($r_name), concat_c!($r_version))
                            .ok_or(($r_name, $r_version))?;
                        // SAFETY: `Resolve`'s contract: the address is that of
                        // the library's function of this name at this version,
                        // whose C type is the one `layout/calls.txt` gives for it
                        // (compiled against the release's header with -Werror by
                        // `gen.sh`), of which this alias is the translation
                        // (checked by `signatures_match_the_call_list`). A function
                        // pointer and a data pointer have the same size and
                        // representation on every target this module compiles for.
                        unsafe { core::mem::transmute::<*mut c_void, $r_alias>(address.as_ptr()) }
                    },)*
                    $($o_field: resolver
                        .resolve(concat_c!($o_name), concat_c!($o_version))
                        .map(|address: NonNull<c_void>| {
                            // SAFETY: as for the required symbols above.
                            unsafe { core::mem::transmute::<*mut c_void, $o_alias>(address.as_ptr()) }
                        }),)*
                })
            }
        }

        /// Every call as this file declares it, for the layout test.
        #[cfg(test)]
        pub(crate) const DECLARED: &[Declared] = &[
            $(Declared {
                name: $r_name,
                required: true,
                version: $r_version,
                rust_type: concat!("unsafe extern \"C\" fn(", stringify!($($r_arg),*), ")"
                    $(, " -> ", stringify!($r_ret))?),
            },)*
            $(Declared {
                name: $o_name,
                required: false,
                version: $o_version,
                rust_type: concat!("unsafe extern \"C\" fn(", stringify!($($o_arg),*), ")"
                    $(, " -> ", stringify!($o_ret))?),
            },)*
            $(Declared {
                name: stringify!($t_field),
                required: false,
                version: "table",
                rust_type: concat!("unsafe extern \"C\" fn(", stringify!($($t_arg),*), ")"
                    $(, " -> ", stringify!($t_ret))?),
            },)*
        ];

        /// For tests: a function of each exported symbol's type that stops
        /// the process if called, so that a resolver can hand out a valid
        /// address of the right type for a symbol a test never calls.
        #[cfg(test)]
        pub(crate) mod traps {
            use super::*;
            $(pub(crate) unsafe extern "C" fn $r_field($(_: $r_arg),*) $(-> $r_ret)? {
                panic!(concat!($r_name, " was called through a trap"))
            })*
            $(pub(crate) unsafe extern "C" fn $o_field($(_: $o_arg),*) $(-> $o_ret)? {
                panic!(concat!($o_name, " was called through a trap"))
            })*

            /// The address of the trap for `name`, if it is a symbol of the list.
            pub(crate) fn address(name: &str) -> Option<NonNull<c_void>> {
                match name {
                    $($r_name => NonNull::new($r_field as $r_alias as *mut c_void),)*
                    $($o_name => NonNull::new($o_field as $o_alias as *mut c_void),)*
                    _ => None,
                }
            }
        }
    };
}

/// The `&'static CStr` of a string literal, made when the program is compiled.
macro_rules! concat_c {
    ($text:literal) => {{
        const TEXT: &CStr = match CStr::from_bytes_with_nul(concat!($text, "\0").as_bytes()) {
            Ok(text) => text,
            Err(_) => panic!("a name with a NUL byte"),
        };
        TEXT
    }};
}

calls! {
    required {
        get_device_list: GetDeviceList = "ibv_get_device_list" @ "IBVERBS_1.1",
            fn(*mut c_int) -> *mut *mut IbvDevice;
        free_device_list: FreeDeviceList = "ibv_free_device_list" @ "IBVERBS_1.1",
            fn(*mut *mut IbvDevice);
        get_device_name: GetDeviceName = "ibv_get_device_name" @ "IBVERBS_1.1",
            fn(*mut IbvDevice) -> *const c_char;
        open_device: OpenDevice = "ibv_open_device" @ "IBVERBS_1.1",
            fn(*mut IbvDevice) -> *mut IbvContext;
        close_device: CloseDevice = "ibv_close_device" @ "IBVERBS_1.1",
            fn(*mut IbvContext) -> c_int;
        query_device: QueryDevice = "ibv_query_device" @ "IBVERBS_1.1",
            fn(*mut IbvContext, *mut IbvDeviceAttr) -> c_int;
        query_port: QueryPort = "ibv_query_port" @ "IBVERBS_1.1",
            fn(*mut IbvContext, u8, *mut CompatIbvPortAttr) -> c_int;
        query_gid: QueryGid = "ibv_query_gid" @ "IBVERBS_1.1",
            fn(*mut IbvContext, u8, c_int, *mut IbvGid) -> c_int;
        alloc_pd: AllocPd = "ibv_alloc_pd" @ "IBVERBS_1.1",
            fn(*mut IbvContext) -> *mut IbvPd;
        dealloc_pd: DeallocPd = "ibv_dealloc_pd" @ "IBVERBS_1.1",
            fn(*mut IbvPd) -> c_int;
        reg_mr: RegMr = "ibv_reg_mr" @ "IBVERBS_1.1",
            fn(*mut IbvPd, *mut c_void, usize, c_int) -> *mut IbvMr;
        dereg_mr: DeregMr = "ibv_dereg_mr" @ "IBVERBS_1.1",
            fn(*mut IbvMr) -> c_int;
        create_cq: CreateCq = "ibv_create_cq" @ "IBVERBS_1.1",
            fn(*mut IbvContext, c_int, *mut c_void, *mut IbvCompChannel, c_int) -> *mut IbvCq;
        destroy_cq: DestroyCq = "ibv_destroy_cq" @ "IBVERBS_1.1",
            fn(*mut IbvCq) -> c_int;
        get_cq_event: GetCqEvent = "ibv_get_cq_event" @ "IBVERBS_1.1",
            fn(*mut IbvCompChannel, *mut *mut IbvCq, *mut *mut c_void) -> c_int;
        ack_cq_events: AckCqEvents = "ibv_ack_cq_events" @ "IBVERBS_1.1",
            fn(*mut IbvCq, c_uint);
        create_qp: CreateQp = "ibv_create_qp" @ "IBVERBS_1.1",
            fn(*mut IbvPd, *mut IbvQpInitAttr) -> *mut IbvQp;
        modify_qp: ModifyQp = "ibv_modify_qp" @ "IBVERBS_1.1",
            fn(*mut IbvQp, *mut IbvQpAttr, c_int) -> c_int;
        query_qp: QueryQp = "ibv_query_qp" @ "IBVERBS_1.1",
            fn(*mut IbvQp, *mut IbvQpAttr, c_int, *mut IbvQpInitAttr) -> c_int;
        destroy_qp: DestroyQp = "ibv_destroy_qp" @ "IBVERBS_1.1",
            fn(*mut IbvQp) -> c_int;
        get_async_event: GetAsyncEvent = "ibv_get_async_event" @ "IBVERBS_1.1",
            fn(*mut IbvContext, *mut IbvAsyncEvent) -> c_int;
        ack_async_event: AckAsyncEvent = "ibv_ack_async_event" @ "IBVERBS_1.1",
            fn(*mut IbvAsyncEvent);
        fork_init: ForkInit = "ibv_fork_init" @ "IBVERBS_1.1",
            fn() -> c_int;
        create_comp_channel: CreateCompChannel = "ibv_create_comp_channel" @ "IBVERBS_1.0",
            fn(*mut IbvContext) -> *mut IbvCompChannel;
        destroy_comp_channel: DestroyCompChannel = "ibv_destroy_comp_channel" @ "IBVERBS_1.0",
            fn(*mut IbvCompChannel) -> c_int;
    }
    optional {
        query_gid_table: QueryGidTable = "_ibv_query_gid_table" @ "IBVERBS_1.11",
            fn(*mut IbvContext, *mut IbvGidEntry, usize, u32, usize) -> isize;
        is_fork_initialized: IsForkInitialized = "ibv_is_fork_initialized" @ "IBVERBS_1.13",
            fn() -> c_uint;
    }
    table {
        poll_cq: PollCq, fn(*mut IbvCq, c_int, *mut IbvWc) -> c_int;
        req_notify_cq: ReqNotifyCq, fn(*mut IbvCq, c_int) -> c_int;
        post_send: PostSend, fn(*mut IbvQp, *mut IbvSendWr, *mut *mut IbvSendWr) -> c_int;
        post_recv: PostRecv, fn(*mut IbvQp, *mut IbvRecvWr, *mut *mut IbvRecvWr) -> c_int;
    }
}

#[cfg(test)]
mod tests {
    use core::mem::offset_of;
    use std::collections::BTreeMap;

    use super::*;

    /// What `layout/gen.sh` printed from rdma-core v50.0's headers.
    const V50: &str = include_str!("layout/v50.txt");
    /// The list of calls, which `gen.sh` compiled against the same headers.
    const CALLS: &str = include_str!("layout/calls.txt");
    /// The release archive `v50.txt` was made from.
    const ARCHIVE: &str = "rdma-core-50.0.tar.gz, sha256 \
        405b9dd551120da9d1b8944c5ad24ab1f478fb13caedf5bf0d47053a6d6e20cc";

    /// A structure kept by hand, as Rust lays it out.
    struct Kept {
        rust: &'static str,
        /// Kept whole, so its size is the header's; or only up to a field the
        /// library owns past it (a pthread type, or what is never read).
        whole: bool,
        size: usize,
        fields: &'static [(&'static str, usize)],
    }

    macro_rules! kept {
        ($($ty:ident $whole:literal { $($($field:ident).+),* $(,)? })*) => {
            &[$(Kept {
                rust: stringify!($ty),
                whole: $whole,
                size: size_of::<$ty>(),
                fields: &[$((stringify!($($field).+), offset_of!($ty, $($field).+))),*],
            }),*]
        };
    }

    /// Every structure of this file and every field the binding reads or
    /// writes. `true` marks one kept whole.
    const KEPT: &[Kept] = kept! {
        IbvDevice false { node_type, transport_type, name }
        IbvContext false {
            device, ops, cmd_fd, async_fd, num_comp_vectors,
            ops.poll_cq, ops.req_notify_cq, ops.post_send, ops.post_recv,
        }
        IbvContextOps true { poll_cq, req_notify_cq, post_send, post_recv }
        IbvCompChannel true { context, fd, refcnt }
        IbvCq false { context, channel, cq_context, handle, cqe }
        IbvQp false {
            context, qp_context, pd, send_cq, recv_cq, srq, handle, qp_num, state, qp_type,
        }
        IbvMr true { context, pd, addr, length, handle, lkey, rkey }
        IbvDeviceAttr true {
            fw_ver, node_guid, sys_image_guid, max_mr_size, page_size_cap, vendor_id,
            vendor_part_id, hw_ver, max_qp, max_qp_wr, device_cap_flags, max_sge, max_cq,
            max_cqe, max_mr, max_pd, atomic_cap, max_srq_sge, max_pkeys, local_ca_ack_delay,
            phys_port_cnt,
        }
        IbvPortAttr true {
            state, max_mtu, active_mtu, gid_tbl_len, lid, phys_state, link_layer, flags,
            port_cap_flags2, active_speed_ex,
        }
        CompatIbvPortAttr true {
            state, max_mtu, active_mtu, gid_tbl_len, lid, phys_state, link_layer, flags,
        }
        IbvGid true { raw }
        IbvGidEntry true { gid, gid_index, port_num, gid_type, ndev_ifindex }
        IbvAsyncEvent true { element, event_type }
        IbvQpCap true { max_send_wr, max_recv_wr, max_send_sge, max_recv_sge, max_inline_data }
        IbvQpInitAttr true { qp_context, send_cq, recv_cq, srq, cap, qp_type, sq_sig_all }
        IbvGlobalRoute true { dgid, flow_label, sgid_index, hop_limit, traffic_class }
        IbvAhAttr true { grh, dlid, sl, src_path_bits, static_rate, is_global, port_num }
        IbvQpAttr true {
            qp_state, cur_qp_state, path_mtu, path_mig_state, qkey, rq_psn, sq_psn,
            dest_qp_num, qp_access_flags, cap, ah_attr, alt_ah_attr, pkey_index,
            alt_pkey_index, en_sqd_async_notify, sq_draining, max_rd_atomic,
            max_dest_rd_atomic, min_rnr_timer, port_num, timeout, retry_cnt, rnr_retry,
            alt_port_num, alt_timeout, rate_limit,
        }
        IbvSge true { addr, length, lkey }
        IbvSendWr true {
            wr_id, next, sg_list, num_sge, opcode, send_flags, imm_data, wr, qp_type, bind_mw,
        }
        IbvRecvWr true { wr_id, next, sg_list, num_sge }
        IbvWc true {
            wr_id, status, opcode, vendor_err, byte_len, imm_data, qp_num, src_qp, wc_flags,
            pkey_index, slid, sl, dlid_path_bits,
        }
    };

    /// The Rust name of a C structure, union or enum: the words of its name
    /// without the leading underscores, each with a capital.
    /// `struct _compat_ibv_port_attr` is `CompatIbvPortAttr`.
    fn rust_name(c: &str) -> String {
        let name = c.rsplit(' ').next().unwrap_or(c).trim_start_matches('_');
        name.split('_')
            .map(|word| {
                let mut chars = word.chars();
                chars.next().map_or_else(String::new, |first| {
                    first.to_ascii_uppercase().to_string() + chars.as_str()
                })
            })
            .collect()
    }

    /// What `v50.txt` says, by kind of line.
    #[derive(Default)]
    struct Header {
        header: Vec<&'static str>,
        pointer: Option<usize>,
        sizes: BTreeMap<String, usize>,
        offsets: BTreeMap<String, BTreeMap<String, usize>>,
        enums: BTreeMap<&'static str, i64>,
        signed: BTreeMap<String, bool>,
    }

    fn v50() -> Header {
        let mut header = Header::default();
        for line in V50.lines() {
            if let Some(comment) = line.strip_prefix("# ") {
                header.header.push(comment);
                continue;
            }
            let words: Vec<&'static str> = line.split(' ').collect();
            let number = |text: &str| -> i64 {
                text.parse()
                    .unwrap_or_else(|_| panic!("not a number in {line:?}"))
            };
            let count = |text: &str| -> usize {
                usize::try_from(number(text)).unwrap_or_else(|_| panic!("negative in {line:?}"))
            };
            match words.as_slice() {
                ["pointer", bytes] => header.pointer = Some(count(bytes)),
                ["size", _, c, bytes] => {
                    header.sizes.insert(rust_name(c), count(bytes));
                }
                ["offset", _, c, field, bytes] => {
                    let fields = header.offsets.entry(rust_name(c)).or_default();
                    fields.insert((*field).to_owned(), count(bytes));
                }
                ["enum", name, value] => {
                    header.enums.insert(*name, number(value));
                }
                ["signed", kind, c, flag] => {
                    header
                        .signed
                        .insert(format!("{kind} {c}"), number(flag) == 1);
                }
                _ => panic!("a line of v50.txt not understood: {line:?}"),
            }
        }
        header
    }

    #[test]
    fn layouts_match_the_v50_header() {
        let header = v50();
        assert!(
            header
                .header
                .iter()
                .any(|line| *line == format!("Archive: {ARCHIVE}")),
            "v50.txt was made from the v50.0 archive"
        );
        assert_eq!(
            header.pointer,
            Some(size_of::<*mut c_void>()),
            "pointer size"
        );

        // Every structure kept by hand is in the header, field by field.
        let mut checked = 0;
        for kept in KEPT {
            let offsets = header.offsets.get(kept.rust).unwrap_or_else(|| {
                panic!(
                    "{} is kept by hand but has no offsets in v50.txt",
                    kept.rust
                )
            });
            for (field, offset) in kept.fields {
                let field = field.replace(' ', "");
                assert_eq!(
                    offsets.get(&field),
                    Some(offset),
                    "{}.{field}: the header's offset, then Rust's",
                    kept.rust
                );
                checked += 1;
            }
            // A field the header lists that Rust does not keep must lie past
            // the end of what Rust keeps, and only a prefix may leave one out.
            for (field, offset) in offsets {
                if kept
                    .fields
                    .iter()
                    .any(|(kept, _)| kept.replace(' ', "") == *field)
                {
                    continue;
                }
                assert!(
                    !kept.whole,
                    "{}.{field} is not kept, in a structure kept whole",
                    kept.rust
                );
                assert!(
                    kept.size <= *offset,
                    "{} ends at {} bytes, past the library's own {field} at {offset}",
                    kept.rust,
                    kept.size
                );
            }
            match header.sizes.get(kept.rust) {
                Some(size) => {
                    assert!(
                        kept.whole,
                        "{} has a size in v50.txt but is kept as a prefix",
                        kept.rust
                    );
                    assert_eq!(
                        *size, kept.size,
                        "the size of {}: the header's, then Rust's",
                        kept.rust
                    );
                }
                None => assert!(
                    !kept.whole,
                    "{} is kept whole but v50.txt has no size",
                    kept.rust
                ),
            }
        }
        // And nothing in the header is left without its structure in Rust.
        for name in header.offsets.keys().chain(header.sizes.keys()) {
            assert!(
                KEPT.iter().any(|kept| kept.rust == name.as_str()),
                "v50.txt has {name}, which nothing in Rust keeps"
            );
        }

        // Every constant, both ways.
        let rust: BTreeMap<&str, i64> = CONSTANTS.iter().copied().collect();
        assert_eq!(rust.len(), CONSTANTS.len(), "a constant declared twice");
        for (name, value) in &header.enums {
            assert_eq!(
                rust.get(name),
                Some(value),
                "{name}: the header's value, then Rust's"
            );
        }
        for name in rust.keys() {
            assert!(header.enums.contains_key(name), "{name} is not in v50.txt");
        }

        // The enums the binding passes or returns by value have the
        // header's signedness in Rust.
        let rust_signed = [
            ("enum ibv_fork_status", is_signed(&IBV_FORK_UNNEEDED)),
            ("enum ibv_node_type", is_signed(&IBV_NODE_CA)),
            ("enum ibv_transport_type", is_signed(&IBV_TRANSPORT_IB)),
        ];
        assert_eq!(header.signed.len(), rust_signed.len());
        for (c, signed) in rust_signed {
            assert_eq!(header.signed.get(c), Some(&signed), "the signedness of {c}");
        }
        assert!(checked > 150, "only {checked} fields were compared");
        assert_eq!(
            call_list().len(),
            calls_compiled(&header),
            "v50.txt's call list check counted another number of calls"
        );
    }

    #[test]
    fn signatures_match_the_call_list() {
        let header = v50();
        let lines = call_list();
        assert_eq!(lines.len(), 31, "27 symbols and 4 entries of the table");
        assert_eq!(
            calls_compiled(&header),
            lines.len(),
            "gen.sh compiled every line"
        );
        assert_eq!(DECLARED.len(), lines.len(), "one declaration for each line");
        for line in &lines {
            let declared = DECLARED
                .iter()
                .find(|declared| declared.name == line.name)
                .unwrap_or_else(|| panic!("{} has no declaration in sys.rs", line.name));
            assert_eq!(
                declared.version, line.version,
                "the version of {}",
                line.name
            );
            assert_eq!(
                squeeze(declared.rust_type),
                squeeze(line.rust_type),
                "the Rust type of {}: sys.rs's, then calls.txt's",
                line.name
            );
            assert_eq!(
                squeeze(&translate_function(line.c_type, &header.signed)),
                squeeze(line.rust_type),
                "the Rust type of {} is not the translation of its C type {:?}",
                line.name,
                line.c_type
            );
        }
        let required = DECLARED.iter().filter(|declared| declared.required).count();
        let table = DECLARED
            .iter()
            .filter(|declared| declared.version == "table")
            .count();
        assert_eq!((required, table), (25, 4));
    }

    /// One line of `calls.txt`.
    struct CallLine {
        name: &'static str,
        version: &'static str,
        c_type: &'static str,
        rust_type: &'static str,
    }

    fn call_list() -> Vec<CallLine> {
        CALLS
            .lines()
            .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
            .map(
                |line| match line.split(" | ").collect::<Vec<_>>().as_slice() {
                    &[name, version, c_type, rust_type] => CallLine {
                        name,
                        version,
                        c_type,
                        rust_type,
                    },
                    _ => panic!("a line of calls.txt not understood: {line:?}"),
                },
            )
            .collect()
    }

    /// The number of calls `gen.sh` compiled, from its line in the header.
    fn calls_compiled(header: &Header) -> usize {
        header
            .header
            .iter()
            .find_map(|line| {
                let rest = line.strip_prefix("Call list: ")?;
                let (count, result) = rest.split_once(' ')?;
                assert!(
                    result.ends_with(": passed"),
                    "gen.sh's call check: {line:?}"
                );
                count.parse().ok()
            })
            .expect("v50.txt has the line of gen.sh's call check")
    }

    fn squeeze(text: &str) -> String {
        text.split_whitespace().collect()
    }

    /// The Rust type of a C function pointer type `RET (*)(ARGS)`.
    fn translate_function(c: &str, signed: &BTreeMap<String, bool>) -> String {
        let (ret, args) = c.split_once("(*)(").expect("a function pointer type");
        let args = args
            .strip_suffix(')')
            .expect("arguments end with a parenthesis");
        let args: Vec<String> = if args.trim() == "void" {
            Vec::new()
        } else {
            args.split(", ").map(|arg| translate(arg, signed)).collect()
        };
        let ret = match ret.trim() {
            "void" => String::new(),
            ret => format!(" -> {}", translate(ret, signed)),
        };
        format!("unsafe extern \"C\" fn({}){ret}", args.join(", "))
    }

    /// The Rust type of a C type, by the rules this file follows.
    fn translate(c: &str, signed: &BTreeMap<String, bool>) -> String {
        let c = c.trim();
        if let Some(pointee) = c.strip_suffix('*') {
            let pointee = pointee.trim_end();
            return match pointee.strip_prefix("const ") {
                Some(pointee) => format!("*const {}", translate(pointee, signed)),
                None => format!("*mut {}", translate(pointee, signed)),
            };
        }
        match c {
            "void" => "c_void".to_owned(),
            "char" => "c_char".to_owned(),
            "int" => "c_int".to_owned(),
            "unsigned int" => "c_uint".to_owned(),
            "uint8_t" => "u8".to_owned(),
            "uint32_t" => "u32".to_owned(),
            "size_t" => "usize".to_owned(),
            "ssize_t" => "isize".to_owned(),
            _ if c.starts_with("enum ") => match signed.get(c) {
                Some(true) => "c_int".to_owned(),
                Some(false) => "c_uint".to_owned(),
                None => panic!("{c} has no signedness in v50.txt"),
            },
            _ if c.starts_with("struct ") || c.starts_with("union ") => rust_name(c),
            _ => panic!("no rule for the C type {c:?}"),
        }
    }

    trait Signedness {
        const SIGNED: bool;
    }
    impl Signedness for c_int {
        const SIGNED: bool = true;
    }
    impl Signedness for c_uint {
        const SIGNED: bool = false;
    }

    fn is_signed<T: Signedness>(_: &T) -> bool {
        T::SIGNED
    }

    #[test]
    fn the_name_rule_is_mechanical() {
        assert_eq!(
            rust_name("struct _compat_ibv_port_attr"),
            "CompatIbvPortAttr"
        );
        assert_eq!(rust_name("union ibv_gid"), "IbvGid");
        assert_eq!(rust_name("struct ibv_context_ops"), "IbvContextOps");
        let empty = BTreeMap::new();
        assert_eq!(
            translate_function("struct ibv_device **(*)(int *)", &empty),
            "unsafe extern \"C\" fn(*mut c_int) -> *mut *mut IbvDevice"
        );
        assert_eq!(
            translate_function("void (*)(struct ibv_cq *, unsigned int)", &empty),
            "unsafe extern \"C\" fn(*mut IbvCq, c_uint)"
        );
        assert_eq!(
            translate_function("const char *(*)(struct ibv_device *)", &empty),
            "unsafe extern \"C\" fn(*mut IbvDevice) -> *const c_char"
        );
    }
}
