//! What the binding reads of the system around a device: sysfs, and the
//! network interfaces.
//!
//! sysfs is read through [`Sysfs`], whose root a test can point at a tree it
//! builds; the interfaces come from `getifaddrs`.

use core::ffi::CStr;
use core::ptr::{self, NonNull};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, PathBuf};

use super::verbs::{Gid, GidKind, LinkLayer};

/// The vendor ids of the software devices: `rdma_rxe`'s, then `siw`'s.
pub const SOFTWARE_VENDOR_IDS: [u32; 2] = [0x00FF_FFFF, 0x0062_6D74];

/// Where sysfs is read from: `/sys`, or a tree a test builds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sysfs {
    root: PathBuf,
}

impl Sysfs {
    /// The system's: `/sys`.
    pub fn system() -> Self {
        Self::at("/sys")
    }

    /// A tree laid out as `/sys` is, at `root`.
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// `class/infiniband/<device>`.
    fn device(&self, device: &str) -> PathBuf {
        self.root.join("class/infiniband").join(device)
    }

    /// The file at `path` under the root, without its trailing newline.
    fn read(&self, path: impl AsRef<std::path::Path>) -> Option<String> {
        let text = fs::read_to_string(self.root.join(path)).ok()?;
        Some(text.trim_end_matches('\n').to_owned())
    }
}

/// The two signs of a software device; either is enough.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SoftwareSigns {
    /// Its vendor id is `rdma_rxe`'s or `siw`'s.
    pub vendor: bool,
    /// `class/infiniband/<device>/device` is missing, or does not resolve to
    /// a path under `devices/pci…`: it sits over a network interface, not a
    /// bus.
    pub no_pci_parent: bool,
}

impl SoftwareSigns {
    /// Whether the device is a software device.
    pub fn is_software(&self) -> bool {
        self.vendor || self.no_pci_parent
    }
}

/// The signs of a software device for `device`, whose vendor id
/// `ibv_query_device` gave. Its name is not used: the administrator chose it.
pub fn software_signs(sysfs: &Sysfs, device: &str, vendor_id: u32) -> SoftwareSigns {
    SoftwareSigns {
        vendor: SOFTWARE_VENDOR_IDS.contains(&vendor_id),
        no_pci_parent: !has_pci_parent(sysfs, device),
    }
}

/// Whether the device's `device` link resolves to a path under the root's
/// `devices/pci…`.
fn has_pci_parent(sysfs: &Sysfs, device: &str) -> bool {
    let Ok(parent) = fs::canonicalize(sysfs.device(device).join("device")) else {
        return false;
    };
    let Ok(devices) = fs::canonicalize(sysfs.root.join("devices")) else {
        return false;
    };
    let Ok(below) = parent.strip_prefix(&devices) else {
        return false;
    };
    match below.components().next() {
        Some(Component::Normal(first)) => {
            first.to_str().is_some_and(|first| first.starts_with("pci"))
        }
        _ => false,
    }
}

/// A GID's type and network interface from sysfs, as the library reads them
/// where `_ibv_query_gid_table` is missing:
/// `ports/<port>/gid_attrs/{types,ndevs}/<index>`.
///
/// A type of "IB/RoCE v1", or no type file at all (a kernel older than the
/// attributes), is InfiniBand's on an InfiniBand port and RoCE v1's on an
/// Ethernet one.
pub(crate) fn gid_attributes(
    sysfs: &Sysfs,
    device: &str,
    port: u8,
    index: u32,
    link_layer: LinkLayer,
) -> (GidKind, Option<u32>) {
    let attrs = sysfs.device(device).join(format!("ports/{port}/gid_attrs"));
    let v1 = match link_layer {
        LinkLayer::Ethernet => GidKind::RoceV1,
        LinkLayer::InfiniBand | LinkLayer::Unspecified => GidKind::InfiniBand,
    };
    let kind = match fs::read_to_string(attrs.join(format!("types/{index}"))) {
        Err(_) => v1,
        Ok(text) => match text.trim_end_matches('\n') {
            "IB/RoCE v1" => v1,
            "RoCE v2" => GidKind::RoceV2,
            _ => GidKind::Other(u32::MAX),
        },
    };
    let ifindex = fs::read_to_string(attrs.join(format!("ndevs/{index}")))
        .ok()
        .and_then(|name| sysfs.read(format!("class/net/{}/ifindex", name.trim_end_matches('\n'))))
        .and_then(|index| index.parse().ok())
        .filter(|&index| index != 0);
    (kind, ifindex)
}

/// A network interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    /// Its name.
    pub name: String,
    /// Its index.
    pub index: u32,
}

/// The interface that holds `address`, if one does.
pub fn interface_of(address: IpAddr) -> io::Result<Option<Interface>> {
    let addresses = Addresses::get()?;
    Ok(addresses.find(address))
}

/// The list `getifaddrs` made, freed when dropped.
struct Addresses {
    head: Option<NonNull<libc::ifaddrs>>,
}

impl Addresses {
    fn get() -> io::Result<Self> {
        let mut head: *mut libc::ifaddrs = ptr::null_mut();
        // SAFETY: `head` is a place for the call to write the head of a list
        // it allocates; it reads nothing of ours.
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            head: NonNull::new(head),
        })
    }

    /// The first interface with `address`.
    fn find(&self, address: IpAddr) -> Option<Interface> {
        let mut entry = self.head;
        while let Some(node) = entry {
            // SAFETY: `node` is an entry of the list `getifaddrs` made, which
            // `self` frees only when dropped, and nothing writes it.
            let node = unsafe { node.as_ref() };
            if socket_address(node.ifa_addr) == Some(address) && !node.ifa_name.is_null() {
                // SAFETY: not null, so the interface's name, a string that
                // ends with a NUL, alive as long as the list.
                let name = unsafe { CStr::from_ptr(node.ifa_name) };
                // SAFETY: `name` ends with a NUL; the call only reads it.
                let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
                if index != 0 {
                    return Some(Interface {
                        name: name.to_string_lossy().into_owned(),
                        index,
                    });
                }
            }
            entry = NonNull::new(node.ifa_next);
        }
        None
    }
}

impl Drop for Addresses {
    fn drop(&mut self) {
        if let Some(head) = self.head {
            // SAFETY: the list came from `getifaddrs` and is freed once, here;
            // no reference into it outlives `find`.
            unsafe { libc::freeifaddrs(head.as_ptr()) };
        }
    }
}

/// The IP address of a socket address `getifaddrs` gave, if it is one.
fn socket_address(address: *const libc::sockaddr) -> Option<IpAddr> {
    if address.is_null() {
        return None;
    }
    // SAFETY: not null, so a socket address of the list, which starts with
    // its family whatever the family is.
    let family = unsafe { ptr::read_unaligned(&raw const (*address).sa_family) };
    match c_int_of(family) {
        libc::AF_INET => {
            // SAFETY: of family `AF_INET`, so a whole `sockaddr_in`.
            let v4 = unsafe { ptr::read_unaligned(address.cast::<libc::sockaddr_in>()) };
            Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr))))
        }
        libc::AF_INET6 => {
            // SAFETY: of family `AF_INET6`, so a whole `sockaddr_in6`.
            let v6 = unsafe { ptr::read_unaligned(address.cast::<libc::sockaddr_in6>()) };
            Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.s6_addr)))
        }
        _ => None,
    }
}

fn c_int_of(family: libc::sa_family_t) -> core::ffi::c_int {
    core::ffi::c_int::from(family)
}

/// The 16 bytes a GID holds for an IP address: IPv4 as an IPv4-mapped IPv6
/// address.
pub fn gid_of_address(address: IpAddr) -> [u8; 16] {
    match address {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// The GID to use with a peer whose TCP connection's local address is
/// `address`, on `interface`, among a port's `gids`:
///
/// - RoCE: the entry of that interface holding that address, RoCE v2 if
///   there is one, else RoCE v1;
/// - InfiniBand: the interface is an IPoIB one, and the last 16 bytes of its
///   hardware address are the port's GID.
///
/// The caller checks that the port is active.
pub fn choose_gid(
    gids: &[Gid],
    link_layer: LinkLayer,
    interface: &Interface,
    address: IpAddr,
    sysfs: &Sysfs,
) -> Option<Gid> {
    match link_layer {
        LinkLayer::Ethernet => {
            let raw = gid_of_address(address);
            let of_kind = |kind| {
                gids.iter().copied().find(|gid| {
                    gid.kind == kind && gid.ifindex == Some(interface.index) && gid.raw == raw
                })
            };
            of_kind(GidKind::RoceV2).or_else(|| of_kind(GidKind::RoceV1))
        }
        LinkLayer::InfiniBand | LinkLayer::Unspecified => {
            let hardware = sysfs.read(format!("class/net/{}/address", interface.name))?;
            let bytes: Vec<u8> = hardware
                .split(':')
                .map(|byte| u8::from_str_radix(byte, 16))
                .collect::<Result<_, _>>()
                .ok()?;
            let tail: [u8; 16] = bytes.get(bytes.len().checked_sub(16)?..)?.try_into().ok()?;
            gids.iter()
                .copied()
                .find(|gid| gid.kind == GidKind::InfiniBand && gid.raw == tail)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr};
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};

    use super::{
        Gid, GidKind, Interface, LinkLayer, SoftwareSigns, Sysfs, choose_gid, gid_attributes,
        gid_of_address, interface_of, software_signs,
    };

    /// A directory of the test's own, removed at its end.
    struct Tree(PathBuf);

    impl Tree {
        fn new(tag: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("zr-rdma-net-{}-{tag}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("a test directory");
            Self(path)
        }

        fn file(&self, path: &str, text: &str) {
            let path = self.0.join(path);
            fs::create_dir_all(path.parent().expect("a parent")).expect("its directory");
            fs::write(path, text).expect("the file");
        }

        fn dir(&self, path: &str) -> PathBuf {
            let path = self.0.join(path);
            fs::create_dir_all(&path).expect("the directory");
            path
        }

        fn link(&self, path: &str, to: &Path) {
            let path = self.0.join(path);
            fs::create_dir_all(path.parent().expect("a parent")).expect("its directory");
            symlink(to, path).expect("the link");
        }

        fn sysfs(&self) -> Sysfs {
            Sysfs::at(&self.0)
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const MELLANOX: u32 = 0x02C9;

    #[test]
    fn a_device_without_a_pci_parent_is_software() {
        let tree = Tree::new("pci");
        let card = tree.dir("devices/pci0000:00/0000:00:05.0");
        tree.link("class/infiniband/mlx5_0/device", &card);
        tree.dir("class/infiniband/rxe0");
        let virtual_net = tree.dir("devices/virtual/net/zrrdma0");
        tree.link("class/infiniband/odd0/device", &virtual_net);
        tree.link(
            "class/infiniband/gone0/device",
            &tree.0.join("devices/pci0000:00/missing"),
        );
        let sysfs = tree.sysfs();

        let signs = |device, vendor| software_signs(&sysfs, device, vendor);
        assert_eq!(
            signs("mlx5_0", MELLANOX),
            SoftwareSigns {
                vendor: false,
                no_pci_parent: false
            },
            "a card on the PCI bus with a hardware vendor is hardware"
        );
        assert!(!signs("mlx5_0", MELLANOX).is_software());

        for device in ["rxe0", "odd0", "gone0", "absent0"] {
            let found = signs(device, MELLANOX);
            assert_eq!(
                found,
                SoftwareSigns {
                    vendor: false,
                    no_pci_parent: true
                },
                "{device}: no PCI parent alone is enough"
            );
            assert!(found.is_software(), "{device}");
        }

        for vendor in [0x00FF_FFFF, 0x0062_6D74] {
            let found = signs("mlx5_0", vendor);
            assert_eq!(
                found,
                SoftwareSigns {
                    vendor: true,
                    no_pci_parent: false
                },
                "vendor {vendor:#x} alone is enough"
            );
            assert!(found.is_software());
        }
    }

    fn gid(index: u32, kind: GidKind, ifindex: Option<u32>, address: IpAddr) -> Gid {
        Gid {
            index,
            raw: gid_of_address(address),
            kind,
            ifindex,
        }
    }

    #[test]
    fn the_gid_is_the_one_of_the_connections_interface_and_address() {
        let ours = IpAddr::V4(Ipv4Addr::new(10, 213, 213, 1));
        let other = IpAddr::V4(Ipv4Addr::new(10, 213, 213, 2));
        let zrrdma0 = Interface {
            name: "zrrdma0".into(),
            index: 7,
        };
        let link_local: IpAddr = "fe80::1".parse().expect("an address");
        let mut gids = vec![
            gid(0, GidKind::RoceV1, Some(7), link_local),
            gid(1, GidKind::RoceV1, Some(7), ours),
            gid(2, GidKind::RoceV2, Some(7), ours),
            gid(3, GidKind::RoceV2, Some(8), other),
        ];
        let sysfs = Sysfs::at("/nonexistent");
        let chosen = |gids: &[Gid], address| {
            choose_gid(gids, LinkLayer::Ethernet, &zrrdma0, address, &sysfs).map(|gid| gid.index)
        };
        assert_eq!(chosen(&gids, ours), Some(2), "RoCE v2 first");
        assert_eq!(
            gids[2].raw[..12],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF],
            "IPv4 as an IPv4-mapped GID"
        );
        assert_eq!(chosen(&gids, other), None, "another interface's address");
        assert_eq!(chosen(&gids, link_local), Some(0));
        gids.remove(2);
        assert_eq!(
            chosen(&gids, ours),
            Some(1),
            "RoCE v1 when no v2 entry exists"
        );
        gids[1].ifindex = Some(9);
        assert_eq!(
            chosen(&gids, ours),
            None,
            "the right address on another interface"
        );
    }

    #[test]
    fn an_infiniband_gid_is_the_tail_of_the_ipoib_hardware_address() {
        let tree = Tree::new("ipoib");
        tree.file(
            "class/net/ib0/address",
            "80:00:01:07:fe:80:00:00:00:00:00:00:00:02:c9:03:00:0a:0b:0c\n",
        );
        let port_gid = [
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x00, 0x02, 0xc9, 0x03, 0x00, 0x0a, 0x0b, 0x0c,
        ];
        let gids = [Gid {
            index: 0,
            raw: port_gid,
            kind: GidKind::InfiniBand,
            ifindex: None,
        }];
        let ib0 = Interface {
            name: "ib0".into(),
            index: 4,
        };
        let address = IpAddr::V4(Ipv4Addr::new(192, 168, 7, 1));
        let chosen = choose_gid(&gids, LinkLayer::InfiniBand, &ib0, address, &tree.sysfs());
        assert_eq!(chosen.map(|gid| gid.index), Some(0));
        let eth0 = Interface {
            name: "eth0".into(),
            index: 2,
        };
        assert_eq!(
            choose_gid(&gids, LinkLayer::InfiniBand, &eth0, address, &tree.sysfs()),
            None,
            "an interface with no hardware address of a port"
        );
    }

    #[test]
    fn gid_attributes_are_read_from_sysfs_where_the_table_call_is_missing() {
        let tree = Tree::new("attrs");
        tree.file(
            "class/infiniband/zrrxe0/ports/1/gid_attrs/types/1",
            "RoCE v2\n",
        );
        tree.file(
            "class/infiniband/zrrxe0/ports/1/gid_attrs/ndevs/1",
            "zrrdma0\n",
        );
        tree.file(
            "class/infiniband/zrrxe0/ports/1/gid_attrs/types/0",
            "IB/RoCE v1\n",
        );
        tree.file("class/net/zrrdma0/ifindex", "7\n");
        let sysfs = tree.sysfs();
        let read = |index, link_layer| gid_attributes(&sysfs, "zrrxe0", 1, index, link_layer);
        assert_eq!(read(1, LinkLayer::Ethernet), (GidKind::RoceV2, Some(7)));
        assert_eq!(read(0, LinkLayer::Ethernet), (GidKind::RoceV1, None));
        assert_eq!(read(0, LinkLayer::InfiniBand), (GidKind::InfiniBand, None));
        assert_eq!(
            read(5, LinkLayer::Ethernet),
            (GidKind::RoceV1, None),
            "no type file: v1, as for a kernel without the attributes"
        );
    }

    #[test]
    fn the_loopback_address_has_an_interface() {
        let lo = interface_of(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .expect("getifaddrs")
            .expect("an interface holds 127.0.0.1");
        assert!(lo.index > 0);
        assert!(!lo.name.is_empty());
        let nowhere = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
        assert_eq!(interface_of(nowhere).expect("getifaddrs"), None);
    }
}
