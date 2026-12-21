use crate::protocol::CidrRule;

#[derive(Debug, Clone)]
pub struct KillSwitchStatus {
    pub active: bool,
    pub filter_count: usize,
    pub tunnel_luid: Option<u64>,
    pub allowed_ips: Vec<String>,
}

/// Manages a dynamic Windows Filtering Platform (WFP) Kill Switch session.
///
/// The engine handle is opened with `FWPM_SESSION_FLAG_DYNAMIC`, so Windows automatically
/// drops every sublayer and filter owned by this session if `astat-helper.exe` exits or crashes.
pub struct WfpKillSwitch {
    #[cfg(windows)]
    inner: imp::WfpState,
    #[cfg(not(windows))]
    active: bool,
    tunnel_luid: Option<u64>,
    allowed_ips: Vec<String>,
    filter_count: usize,
}

impl WfpKillSwitch {
    pub fn new() -> Self {
        Self {
            #[cfg(windows)]
            inner: imp::WfpState::new(),
            #[cfg(not(windows))]
            active: false,
            tunnel_luid: None,
            allowed_ips: Vec::new(),
            filter_count: 0,
        }
    }

    pub fn status(&self) -> KillSwitchStatus {
        KillSwitchStatus {
            active: self.is_active(),
            filter_count: self.filter_count,
            tunnel_luid: self.tunnel_luid,
            allowed_ips: self.allowed_ips.clone(),
        }
    }

    pub fn is_active(&self) -> bool {
        #[cfg(windows)]
        {
            self.inner.is_active()
        }
        #[cfg(not(windows))]
        {
            self.active
        }
    }

    pub fn enable(
        &mut self,
        tunnel_luid: Option<u64>,
        allowed_rules: &[CidrRule],
        allow_lan: bool,
        allow_dhcp: bool,
    ) -> Result<usize, String> {
        #[cfg(windows)]
        {
            let count = self
                .inner
                .enable(tunnel_luid, allowed_rules, allow_lan, allow_dhcp)?;
            self.tunnel_luid = tunnel_luid;
            self.allowed_ips = allowed_rules.iter().map(|r| r.original.clone()).collect();
            self.filter_count = count;
            Ok(count)
        }
        #[cfg(not(windows))]
        {
            let _ = (tunnel_luid, allowed_rules, allow_lan, allow_dhcp);
            Err("WFP Kill Switch is only supported on Windows".to_string())
        }
    }

    pub fn disable(&mut self) {
        #[cfg(windows)]
        {
            self.inner.disable();
        }
        #[cfg(not(windows))]
        {
            self.active = false;
        }
        self.tunnel_luid = None;
        self.allowed_ips.clear();
        self.filter_count = 0;
    }
}

impl Default for WfpKillSwitch {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for WfpKillSwitch {
    fn drop(&mut self) {
        self.disable();
    }
}

#[cfg(windows)]
mod imp {
    use std::net::IpAddr;
    use std::ptr::{null, null_mut};

    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0,
        FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
        FWPM_ACTION0, FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_INTERFACE,
        FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL,
        FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
        FWPM_FILTER_FLAG_NONE, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK,
        FWP_ACTION_PERMIT, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0,
        FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT16, FWP_UINT32,
        FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK,
        FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0,
    };

    use crate::protocol::CidrRule;

    // RPC_C_AUTHN_DEFAULT = 0xFFFF_FFFF
    const RPC_C_AUTHN_DEFAULT: u32 = u32::MAX;
    const IPPROTO_UDP: u8 = 17;

    /// Dedicated sublayer GUID for ASTAT v4.0 dynamic Kill Switch rules.
    const ASTAT_SUBLAYER_GUID: GUID = GUID::from_u128(0x7c3e_24a1_9f52_4b1d_8e61_a57a70040001);

    const W_BLOCK: u8 = 1;
    const W_DHCP: u8 = 11;
    const W_LAN: u8 = 12;
    const W_ALLOWED_IP: u8 = 13;
    const W_TUNNEL: u8 = 14;
    const W_LOOPBACK: u8 = 15;

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn v4_prefix_mask(prefix_len: u8) -> u32 {
        if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len.min(32))
        }
    }

    fn weight_value(w: u8) -> FWP_VALUE0 {
        FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: w },
        }
    }

    fn action(action_type: u32) -> FWPM_ACTION0 {
        FWPM_ACTION0 {
            r#type: action_type,
            Anonymous: unsafe { std::mem::zeroed() },
        }
    }

    fn add_filter(
        engine: HANDLE,
        layer: GUID,
        name: &str,
        action_type: u32,
        weight: u8,
        conditions: &[FWPM_FILTER_CONDITION0],
    ) -> Result<u64, u32> {
        let mut name_w = to_wide(name);
        let filter = FWPM_FILTER0 {
            filterKey: GUID::from_u128(0),
            displayData: FWPM_DISPLAY_DATA0 {
                name: name_w.as_mut_ptr(),
                description: null_mut(),
            },
            flags: FWPM_FILTER_FLAG_NONE,
            providerKey: null_mut(),
            providerData: unsafe { std::mem::zeroed() },
            layerKey: layer,
            subLayerKey: ASTAT_SUBLAYER_GUID,
            weight: weight_value(weight),
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() {
                null_mut()
            } else {
                conditions.as_ptr().cast_mut()
            },
            action: action(action_type),
            Anonymous: unsafe { std::mem::zeroed() },
            reserved: null_mut(),
            filterId: 0,
            effectiveWeight: unsafe { std::mem::zeroed() },
        };
        let mut filter_id: u64 = 0;
        let rc = unsafe { FwpmFilterAdd0(engine, &filter, null_mut(), &mut filter_id) };
        if rc != 0 {
            Err(rc)
        } else {
            Ok(filter_id)
        }
    }

    fn add_loopback_permit(engine: HANDLE, layer: GUID) -> Result<u64, u32> {
        let cond = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_FLAGS,
            matchType: FWP_MATCH_FLAGS_ALL_SET,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                },
            },
        }];
        add_filter(
            engine,
            layer,
            "ASTAT KS Permit Loopback",
            FWP_ACTION_PERMIT,
            W_LOOPBACK,
            &cond,
        )
    }

    fn add_tunnel_luid_permit(engine: HANDLE, layer: GUID, mut luid: u64) -> Result<u64, u32> {
        let cond = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint64: &mut luid },
            },
        }];
        add_filter(
            engine,
            layer,
            "ASTAT KS Permit Tunnel LUID",
            FWP_ACTION_PERMIT,
            W_TUNNEL,
            &cond,
        )
    }

    fn add_v4_permit(
        engine: HANDLE,
        name: &str,
        weight: u8,
        addr_host_order: u32,
        prefix_len: u8,
    ) -> Result<u64, u32> {
        let mut mask = FWP_V4_ADDR_AND_MASK {
            addr: addr_host_order,
            mask: v4_prefix_mask(prefix_len),
        };
        let cond = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V4_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: &mut mask,
                },
            },
        }];
        add_filter(
            engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            name,
            FWP_ACTION_PERMIT,
            weight,
            &cond,
        )
    }

    fn add_v6_permit(
        engine: HANDLE,
        name: &str,
        weight: u8,
        addr_bytes: [u8; 16],
        prefix_len: u8,
    ) -> Result<u64, u32> {
        let mut mask = FWP_V6_ADDR_AND_MASK {
            addr: addr_bytes,
            prefixLength: prefix_len.min(128),
        };
        let cond = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V6_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v6AddrMask: &mut mask,
                },
            },
        }];
        add_filter(
            engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            name,
            FWP_ACTION_PERMIT,
            weight,
            &cond,
        )
    }

    fn add_dhcp_permit(
        engine: HANDLE,
        layer: GUID,
        name: &str,
        local_port: u16,
        remote_port: u16,
    ) -> Result<u64, u32> {
        let cond = [
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: IPPROTO_UDP },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint16: remote_port,
                    },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: local_port },
                },
            },
        ];
        add_filter(engine, layer, name, FWP_ACTION_PERMIT, W_DHCP, &cond)
    }

    pub struct WfpState {
        engine: HANDLE,
        filter_ids: Vec<u64>,
    }

    // WFP engine handles are process-scoped kernel handles safe to synchronize behind a Mutex.
    unsafe impl Send for WfpState {}

    impl WfpState {
        pub fn new() -> Self {
            Self {
                engine: null_mut(),
                filter_ids: Vec::new(),
            }
        }

        pub fn is_active(&self) -> bool {
            !self.engine.is_null()
        }

        pub fn enable(
            &mut self,
            tunnel_luid: Option<u64>,
            allowed_rules: &[CidrRule],
            allow_lan: bool,
            allow_dhcp: bool,
        ) -> Result<usize, String> {
            // Tear down any previous dynamic session before installing a fresh rule set.
            self.disable();

            let mut sess_name = to_wide("ASTAT Helper Dynamic Kill Switch");
            let mut sess_desc = to_wide("Dynamic WFP session (auto-removed on exit/crash)");
            let session = FWPM_SESSION0 {
                sessionKey: GUID::from_u128(0),
                displayData: FWPM_DISPLAY_DATA0 {
                    name: sess_name.as_mut_ptr(),
                    description: sess_desc.as_mut_ptr(),
                },
                flags: FWPM_SESSION_FLAG_DYNAMIC,
                txnWaitTimeoutInMSec: 5000,
                processId: 0,
                sid: null_mut(),
                username: null_mut(),
                kernelMode: 0,
            };

            let mut engine: HANDLE = null_mut();
            let rc = unsafe {
                FwpmEngineOpen0(null(), RPC_C_AUTHN_DEFAULT, null(), &session, &mut engine)
            };
            if rc != 0 || engine.is_null() {
                return Err(format!("FwpmEngineOpen0 failed: 0x{rc:08X}"));
            }

            let tx = unsafe { FwpmTransactionBegin0(engine, 0) };
            if tx != 0 {
                unsafe {
                    FwpmEngineClose0(engine);
                }
                return Err(format!("FwpmTransactionBegin0 failed: 0x{tx:08X}"));
            }

            let mut added_ids = Vec::new();
            let result = (|| -> Result<(), String> {
                let mut sub_name = to_wide("ASTAT Kill Switch Sublayer");
                let mut sub_desc = to_wide("Dynamic outbound protection sublayer");
                let sublayer = FWPM_SUBLAYER0 {
                    subLayerKey: ASTAT_SUBLAYER_GUID,
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: sub_name.as_mut_ptr(),
                        description: sub_desc.as_mut_ptr(),
                    },
                    flags: 0, // dynamic: removed automatically when session closes
                    providerKey: null_mut(),
                    providerData: unsafe { std::mem::zeroed() },
                    weight: u16::MAX - 1,
                };
                let rc = unsafe { FwpmSubLayerAdd0(engine, &sublayer, null_mut()) };
                if rc != 0 {
                    return Err(format!("FwpmSubLayerAdd0 failed: 0x{rc:08X}"));
                }

                // 1. Always allow loopback (IPv4 & IPv6)
                for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                    let id = add_loopback_permit(engine, layer)
                        .map_err(|e| format!("WFP loopback rule failed: 0x{e:08X}"))?;
                    added_ids.push(id);
                }

                // 2. Allow traffic exiting through the active VPN tunnel LUID
                if let Some(luid) = tunnel_luid {
                    for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                        let id = add_tunnel_luid_permit(engine, layer, luid)
                            .map_err(|e| format!("WFP tunnel LUID rule failed: 0x{e:08X}"))?;
                        added_ids.push(id);
                    }
                }

                // 3. Allow active server IP/CIDR endpoints so tunnel can connect/reconnect
                for rule in allowed_rules {
                    let id = match rule.addr {
                        IpAddr::V4(v4) => add_v4_permit(
                            engine,
                            "ASTAT KS Permit Server IPv4",
                            W_ALLOWED_IP,
                            u32::from_be_bytes(v4.octets()),
                            rule.prefix_len,
                        ),
                        IpAddr::V6(v6) => add_v6_permit(
                            engine,
                            "ASTAT KS Permit Server IPv6",
                            W_ALLOWED_IP,
                            v6.octets(),
                            rule.prefix_len,
                        ),
                    }
                    .map_err(|e| format!("WFP allowed IP rule failed ({}): 0x{e:08X}", rule.original))?;
                    added_ids.push(id);
                }

                // 4. Optional LAN / private / link-local / multicast ranges
                if allow_lan {
                    let v4_lan = [
                        ([10, 0, 0, 0], 8u8),
                        ([172, 16, 0, 0], 12u8),
                        ([192, 168, 0, 0], 16u8),
                        ([169, 254, 0, 0], 16u8),
                        ([224, 0, 0, 0], 4u8),
                        ([255, 255, 255, 255], 32u8),
                    ];
                    for (octets, pfx) in v4_lan {
                        let id = add_v4_permit(
                            engine,
                            "ASTAT KS Permit LAN IPv4",
                            W_LAN,
                            u32::from_be_bytes(octets),
                            pfx,
                        )
                        .map_err(|e| format!("WFP LAN v4 rule failed: 0x{e:08X}"))?;
                        added_ids.push(id);
                    }
                    let v6_lan: [([u8; 16], u8); 3] = [
                        ([0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 7),
                        ([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 10),
                        ([0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 8),
                    ];
                    for (bytes, pfx) in v6_lan {
                        let id = add_v6_permit(
                            engine,
                            "ASTAT KS Permit LAN IPv6",
                            W_LAN,
                            bytes,
                            pfx,
                        )
                        .map_err(|e| format!("WFP LAN v6 rule failed: 0x{e:08X}"))?;
                        added_ids.push(id);
                    }
                }

                // 5. Optional DHCP renewal (UDP 68->67 IPv4, 546->547 IPv6)
                if allow_dhcp {
                    let id4 = add_dhcp_permit(
                        engine,
                        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                        "ASTAT KS Permit DHCPv4",
                        68,
                        67,
                    )
                    .map_err(|e| format!("WFP DHCPv4 rule failed: 0x{e:08X}"))?;
                    added_ids.push(id4);
                    let id6 = add_dhcp_permit(
                        engine,
                        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                        "ASTAT KS Permit DHCPv6",
                        546,
                        547,
                    )
                    .map_err(|e| format!("WFP DHCPv6 rule failed: 0x{e:08X}"))?;
                    added_ids.push(id6);
                }

                // 6. Catch-all block rules (IPv4 & IPv6) at lowest weight
                for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                    let id = add_filter(
                        engine,
                        layer,
                        "ASTAT KS Block Non-Tunnel",
                        FWP_ACTION_BLOCK,
                        W_BLOCK,
                        &[],
                    )
                    .map_err(|e| format!("WFP block rule failed: 0x{e:08X}"))?;
                    added_ids.push(id);
                }

                Ok(())
            })();

            if let Err(err) = result {
                unsafe {
                    FwpmTransactionAbort0(engine);
                    FwpmEngineClose0(engine);
                }
                return Err(err);
            }

            let commit = unsafe { FwpmTransactionCommit0(engine) };
            if commit != 0 {
                unsafe {
                    FwpmTransactionAbort0(engine);
                    FwpmEngineClose0(engine);
                }
                return Err(format!("FwpmTransactionCommit0 failed: 0x{commit:08X}"));
            }

            let count = added_ids.len();
            self.engine = engine;
            self.filter_ids = added_ids;
            Ok(count)
        }

        pub fn disable(&mut self) {
            if !self.engine.is_null() {
                unsafe {
                    for id in self.filter_ids.drain(..) {
                        let _ = FwpmFilterDeleteById0(self.engine, id);
                    }
                    FwpmEngineClose0(self.engine);
                }
                self.engine = null_mut();
            } else {
                self.filter_ids.clear();
            }
        }
    }
}
