//! Implementation of Agent
//!
//! Agent is the basic run time service.  See main.rs for a simple example of how
//! it might be used.

use crate::keeper;
use crate::keeper::OidErr;
use crate::notifier;
use crate::oidmap::{ContextMap, OidMap};
use crate::perms::FlagPerm;
use crate::privacy;
use crate::usm;
use log::{debug, error, warn};
use rasn;
use rasn::types::{Integer, ObjectIdentifier, OctetString};
use rasn_smi::v2::{ObjectSyntax, SimpleSyntax};
use rasn_snmp::v2::{Pdu, Report, VarBind};
use rasn_snmp::v3::VarBindValue;
use rasn_snmp::v3::{GetBulkRequest, GetNextRequest, GetRequest, SetRequest};
use rasn_snmp::v3::{HeaderData, Message, Pdus, ScopedPdu, USMSecurityParameters};
use rasn_snmp::v3::{Response, ScopedPduData};
use std::cmp::min;
use std::collections::HashSet;
use std::fmt::Display;
use std::fs::{read_to_string, write};
use std::net::{SocketAddr, UdpSocket};
use std::str::FromStr;
use std::sync::mpsc::Sender;
use std::thread::sleep;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

const BOOT_CNT_FILENAME: &str = "boot-cnt.txt";
const Z12: OctetString = OctetString::from_static(&[0u8; 12]);
const Z16: OctetString = OctetString::from_static(&[0u8; 16]);
const Z24: OctetString = OctetString::from_static(&[0u8; 24]);
const Z32: OctetString = OctetString::from_static(&[0u8; 32]);
const Z48: OctetString = OctetString::from_static(&[0u8; 48]);
const ZB: OctetString = OctetString::from_static(b"");

const ARC_COLD_START: [u32; 10] = [1, 3, 6, 1, 6, 3, 1, 1, 5, 1];
const ARC_AUTHENTICATION_FAILURE: [u32; 10] = [1, 3, 6, 1, 6, 3, 1, 1, 5, 5];
/// Get the boot count from non-volatile storage, creating file if it does not exist.
/// Panic if the file cannot be parsed or updated, as that indicates tampering or hardware failure.
/// This function is not really thread safe, but the retry makes it robust in practice for testing
/// and actual normal use is strictly single threaded.
///
///  FIXME use File::lock instead, to block if need be.
fn get_increment_boot_cnt() -> isize {
    let mut boots: isize = 0;
    let mut retry_counter = 0;
    loop {
        let cnt_res: Result<String, std::io::Error> = read_to_string(BOOT_CNT_FILENAME);
        if let Ok(string) = cnt_res {
            if let Ok(parse) = isize::from_str(string.trim()) {
                boots = parse;
                break;
            }
        } else {
            break;
        }
        retry_counter += 1;
        sleep(Duration::new(0, retry_counter * 500000)); // 5ms times retry sleep, long enough for other thread to clear off
        if retry_counter > 20 {
            panic!("Boot count not parsed after 20 retries - probably corrupted file or hardware failure.");
        }
    }
    boots += 1;
    write(BOOT_CNT_FILENAME, boots.to_string().as_bytes()).unwrap(); // Startup, panic if write fails
    boots
}

/// Utility struct used to group related arguments together
struct PduArg {
    error_index: u32,
    error_status: u32,
    vb_cnt: u32,
}

/// Main Agent object.
pub struct Agent {
    socket: UdpSocket,
    engine_id: OctetString,
    pub start_time: Instant,
    boots: isize,
    pub in_pkts: u64,
    pub unknown_users: u32,
    pub wrong_digests: u32,
    pub not_in_time_window: u32,
    pub unknown_engine_ids: u32,
    pub decode_error_cnt: u32,
    pub decryption_errors: u32,
    pub unknown_contexts: u32,
    notifier: Option<Sender<notifier::Notification>>,
    send_auth_fails: bool,
    bulk_limit: u16,
}

impl Agent {
    /// Constructor for Agent
    ///
    /// eid is the engine id.
    ///
    /// addr_str is the address to listen on - often "0.0.0.0:161" can be a good choice
    /// But systems with multiple interfaces (like a firewall, router or crypto) might only listen
    /// on an internal address.
    ///
    /// send_auth_fails controls if notifications are sent for authoraisation failures. If true, and
    /// you have notifications configured, your notification end point could be bombarded with a stream
    /// of traffic, even if an attacker has no access to it, but does have access to the agent. If false,
    /// the manager will never find out about the attacks at all. Correct choice
    /// depends on a balanced risk analysis in the specific deployment architecture.
    pub fn build(eid: OctetString, addr_str: &str, send_auth_fails: bool, bulk_limit: u16) -> Self {
        let sock = UdpSocket::bind(addr_str).expect("Couldn't bind to address");

        Agent {
            socket: sock,
            engine_id: eid,
            start_time: Instant::now(),
            boots: get_increment_boot_cnt(),
            in_pkts: 0u64,
            unknown_users: 0u32,
            wrong_digests: 0u32,
            not_in_time_window: 0u32,
            unknown_engine_ids: 0u32,
            decode_error_cnt: 0u32,
            decryption_errors: 0u32,
            unknown_contexts: 0u32,
            notifier: None,
            send_auth_fails,
            bulk_limit,
        }
    }

    /// Create a notifier thread.
    pub fn start_notifier(&mut self, sink: &str, community: &str) {
        let not = notifier::Notification {
            name: ObjectIdentifier::new(&ARC_COLD_START).unwrap(), // Checked , known good ARC
            vb: vec![],
        };
        let notifier =
            notifier::Notifier::start(sink, community, self.engine_id.clone(), self.start_time);
        notifier.send(not).expect("Send failure"); // ??? should we fail, or just warn and carry on??
        self.notifier = Some(notifier);
    }

    /// Internal method for supporting engine ID discovery by managers
    fn id_response(&self, request_id: i32, message_id: Integer) -> Message {
        let vb: Vec<VarBind> = vec![VarBind {
            name: ObjectIdentifier::new_unchecked(vec![1, 3, 6, 1, 6, 3, 15, 1, 1, 4].into()),
            value: VarBindValue::Unspecified,
        }];
        self.report(request_id, message_id, vb)
    }

    /// Internal method for reporting unknown user
    ///
    /// This is required by the RFC, but is a bad idea, and should have been lumped in with other authorisation failures.
    fn unknown_user(&self, request_id: i32, message_id: Integer) -> Message {
        let vb: Vec<VarBind> = vec![VarBind {
            name: ObjectIdentifier::new_unchecked(vec![1, 3, 6, 1, 6, 3, 15, 1, 1, 3, 0].into()),
            value: VarBindValue::Value(ObjectSyntax::Simple(SimpleSyntax::Integer(Integer::from(
                1,
            )))),
        }];
        self.report(request_id, message_id, vb)
    }

    /// Internal method for reporting authorisation  failure.
    fn auth_failure(&self, request_id: i32, message_id: Integer) -> Message {
        let vb: Vec<VarBind> = vec![VarBind {
            name: ObjectIdentifier::new_unchecked(vec![1, 3, 6, 1, 6, 3, 15, 1, 1, 5, 0].into()),
            value: VarBindValue::Value(ObjectSyntax::Simple(SimpleSyntax::Integer(Integer::from(
                1,
            )))),
        }];
        self.report(request_id, message_id, vb)
    }
    /// Utility method for sending reports
    ///
    fn report(&self, request_id: i32, message_id: Integer, vb: Vec<VarBind>) -> Message {
        let pdu = Pdu {
            request_id,
            error_index: 0,
            error_status: 0,
            variable_bindings: vb,
        };
        let report: Report = Report(pdu);
        let head = HeaderData {
            flags: OctetString::from_static(b"\x00"),
            message_id,
            max_size: Integer::from(65000),
            security_model: Integer::from(3),
        };
        let scpd: ScopedPdu = ScopedPdu {
            engine_id: self.engine_id.clone(),
            name: OctetString::from_static(b""),
            data: Pdus::Report(report),
        };
        let spd: ScopedPduData = ScopedPduData::CleartextPdu(scpd);
        let run_time: isize = self
            .start_time
            .elapsed()
            .as_secs()
            .try_into()
            .unwrap_or(isize::MAX);
        let usm: USMSecurityParameters = USMSecurityParameters {
            authoritative_engine_boots: Integer::from(self.boots),
            authoritative_engine_id: self.engine_id.clone(),
            authoritative_engine_time: Integer::from(run_time),
            user_name: ZB,
            authentication_parameters: ZB,
            privacy_parameters: ZB,
        };
        let mut message: Message = Message {
            version: Integer::from(3),
            global_data: head,
            scoped_data: spd,
            security_parameters: ZB,
        };
        _ = message.encode_security_parameters(rasn::Codec::Ber, &usm);
        message
    }

    /// Internal method that builds Response packets.
    fn prepare_back(
        &self,
        message_id: Integer,
        resp: Response,
        user: &usm::User,
        usp: USMSecurityParameters,
        encrypted: bool,
    ) -> Message {
        // Return message with matching ids etc.
        let head = HeaderData {
            flags: OctetString::from_static(b"\x00"),
            message_id,
            max_size: Integer::from(65000),
            security_model: Integer::from(3),
        };
        let scpd: ScopedPdu = ScopedPdu {
            engine_id: self.engine_id.clone(),
            name: ZB,
            data: Pdus::Response(resp),
        };
        let user_name = OctetString::from_slice(&user.name);

        let mut spd: ScopedPduData = ScopedPduData::CleartextPdu(scpd);
        let run_time: isize = self
            .start_time
            .elapsed()
            .as_secs()
            .try_into()
            .unwrap_or(isize::MAX);
        let mut usm: USMSecurityParameters = USMSecurityParameters {
            authoritative_engine_boots: Integer::from(self.boots),
            authoritative_engine_id: self.engine_id.clone(),
            authoritative_engine_time: Integer::from(run_time),
            user_name,
            authentication_parameters: ZB,
            privacy_parameters: ZB,
        };
        if encrypted {
            usm.privacy_parameters = usp.privacy_parameters.clone();
            let key = &user.priv_key.borrow();
            let enc_octs = rasn::ber::encode(&spd).unwrap(); // Checked spd constructed by safe rust code, so should encode
            let value: Vec<u8> = privacy::encrypt(&mut enc_octs.to_vec(), usp, key);
            spd = ScopedPduData::EncryptedPdu(OctetString::from(value));
        }
        let mut output: Message = Message {
            version: Integer::from(3),
            global_data: head,
            scoped_data: spd,
            security_parameters: ZB,
        };

        _ = output.encode_security_parameters(rasn::Codec::Ber, &usm); // FIXME Should check return value
        output
    }

    fn get(
        &self,
        oid_map: &mut OidMap,
        r: GetRequest,
        vb: &mut Vec<VarBind>,
        perm: &FlagPerm,
    ) -> (u32, u32, i32) {
        let mut error_status = Pdu::ERROR_STATUS_NO_ERROR;
        let mut error_index = 0;
        let request_id = r.0.request_id;
        let mut vb_cnt = 1;
        for vbind in r.0.variable_bindings {
            let roid = vbind.name.clone();
            if !perm.check(false, &roid) {
                error_status = Pdu::ERROR_STATUS_NO_ACCESS;
                vb.push(VarBind {
                    name: roid,
                    value: VarBindValue::Unspecified,
                });
                error_index = vb_cnt;
                return (error_status, error_index, request_id);
            }
            let opt_get: Result<usize, usize> = oid_map.search(&roid);
            match opt_get {
                Err(insert_point) => {
                    debug!("Get miss case {insert_point}");
                    error_status = Pdu::ERROR_STATUS_NO_SUCH_NAME;
                    vb.push(VarBind {
                        name: roid,
                        value: VarBindValue::NoSuchObject,
                    });
                    error_index = vb_cnt;
                    break;
                }
                Ok(which) => {
                    vb_cnt += 1;
                    let okeep = &mut oid_map.idx(which).borrow();
                    let value_res = okeep.get(roid.clone());
                    if let Ok(value) = value_res {
                        error_index = vb_cnt;
                        vb.push(VarBind {
                            name: roid.clone(),
                            value,
                        });
                    } else {
                        error_status = Pdu::ERROR_STATUS_NO_SUCH_NAME;
                        vb.push(VarBind {
                            name: roid,
                            value: VarBindValue::NoSuchInstance,
                        });
                        error_index = vb_cnt;
                        break;
                    }
                }
            }
        }
        (error_status, error_index, request_id)
    }

    /// Internal utility function used by get_next and get_bulk
    ///
    /// Simplified algorithm, gets more error cases correct.
    fn do_next(
        &self,
        roid: ObjectIdentifier,
        oid_map: &mut OidMap,
        vb: &mut Vec<VarBind>,
        parg: &mut PduArg,
        perm: &FlagPerm,
    ) {
        // From RFC3416:
        //
        //   The variable is located which is in the lexicographically
        //   ordered list of the names of all variables which are
        //   accessible by this request and whose name is the first
        //   lexicographic successor of the variable binding's name in
        //   the incoming GetNextRequest-PDU.  The corresponding variable
        //   binding's name and value fields in the Response-PDU are set
        //   to the name and value of the located variable.
        //
        // In other words, we need to look at permissions and the object access,
        // and skip over anything we cannot read. The complication arises for tables,
        // which have internal content and access.
        let opt_get: Result<usize, usize> = oid_map.search(&roid);
        let mut oid1 = roid.clone();

        let mut cnt;
        match opt_get {
            Err(insert_point) => {
                if insert_point >= oid_map.len() {
                    debug!("miss case {insert_point} >= oid_map.len()");
                    vb.push(VarBind {
                        name: roid.clone(),
                        value: VarBindValue::EndOfMibView,
                    });
                    return;
                }
                cnt = insert_point;
            }
            Ok(which) => {
                if oid_map.idx(which).borrow().is_scalar(roid.clone()) {
                    cnt = which + 1;
                    oid1 = oid_map.oid(cnt).clone();
                } else {
                    cnt = which;
                }
            }
        }
        debug!("Entering loop oid is {oid1:?}");
        loop {
            //let oid1 = oid_map.oid(cnt).clone();
            if perm.check(false, &oid1) {
                let name = oid_map.oid(cnt).clone();
                let keep = oid_map.idx(cnt).borrow();

                let acc = if keep.is_scalar(oid1.clone()) {
                    keep.access(oid1.clone())
                } else {
                    keeper::Access::ReadOnly
                };

                if (acc == keeper::Access::ReadOnly
                    || acc == keeper::Access::ReadWrite
                    || acc == keeper::Access::ReadCreate)
                    && !keep.is_empty()
                {
                    if keep.is_scalar(oid1.clone()) {
                        let value_res = keep.get(oid1.clone());
                        match value_res {
                            Ok(value) => {
                                vb.push(VarBind { name, value });
                                return;
                            }
                            Err(err) => {
                                // FIXME map errors
                                parg.error_index = parg.vb_cnt + 1;
                                parg.error_status = match err {
                                    OidErr::GenErr => Pdu::ERROR_STATUS_GEN_ERR,
                                    OidErr::OutOfRange => Pdu::ERROR_STATUS_NO_ERROR,
                                    OidErr::NoAccess => Pdu::ERROR_STATUS_NO_ACCESS,
                                    OidErr::NoSuchInstance => Pdu::ERROR_STATUS_NO_SUCH_NAME,
                                    OidErr::NoSuchName => Pdu::ERROR_STATUS_NO_SUCH_NAME,
                                    _ => Pdu::ERROR_STATUS_GEN_ERR,
                                };
                                let val = match err {
                                    OidErr::GenErr => VarBindValue::Unspecified,
                                    OidErr::OutOfRange => VarBindValue::EndOfMibView,
                                    OidErr::NoAccess => VarBindValue::Unspecified,
                                    OidErr::NoSuchInstance => VarBindValue::NoSuchInstance,
                                    OidErr::NoSuchName => VarBindValue::NoSuchObject,
                                    _ => VarBindValue::Unspecified,
                                };
                                vb.push(VarBind {
                                    name: oid1.clone(),
                                    value: val,
                                });
                                return;
                            }
                        };
                    } else {
                        match keep.get_next(oid1.clone()) {
                            Ok(bind) => {
                                vb.push(bind);
                                return;
                            }
                            // Map errors here - could be empty table!
                            Err(err) => {
                                parg.error_index = parg.vb_cnt + 1;
                                parg.error_status = match err {
                                    OidErr::GenErr => Pdu::ERROR_STATUS_GEN_ERR,
                                    OidErr::OutOfRange => Pdu::ERROR_STATUS_NO_ERROR,
                                    OidErr::NoAccess => Pdu::ERROR_STATUS_NO_ACCESS,
                                    OidErr::NoSuchInstance => Pdu::ERROR_STATUS_NO_SUCH_NAME,
                                    OidErr::NoSuchName => Pdu::ERROR_STATUS_NO_SUCH_NAME,
                                    _ => Pdu::ERROR_STATUS_GEN_ERR,
                                };
                                let val = match err {
                                    OidErr::GenErr => VarBindValue::Unspecified,
                                    OidErr::OutOfRange => VarBindValue::EndOfMibView,
                                    OidErr::NoAccess => VarBindValue::Unspecified,
                                    OidErr::NoSuchInstance => VarBindValue::NoSuchInstance,
                                    OidErr::NoSuchName => VarBindValue::NoSuchObject,
                                    _ => VarBindValue::Unspecified,
                                };
                                vb.push(VarBind {
                                    name: oid1.clone(),
                                    value: val,
                                });
                                return;
                            }
                        }
                    }
                }
            }
            cnt += 1;
            if cnt >= oid_map.len() {
                vb.push(VarBind {
                    name: oid1.clone(),
                    value: VarBindValue::EndOfMibView,
                });
                return;
            }
            oid1 = oid_map.oid(cnt).clone();
            debug!("After increment {} {:?}", cnt, oid1);
        }
    }

    fn getnext(
        &self,
        oid_map: &mut OidMap,
        r: GetNextRequest,
        vb: &mut Vec<VarBind>,
        perm: &FlagPerm,
    ) -> (u32, u32, i32) {
        let error_status = Pdu::ERROR_STATUS_NO_ERROR;
        let error_index = 0u32;
        let request_id = r.0.request_id;
        for (vb_cnt, vbind) in r.0.variable_bindings.iter().enumerate() {
            let roid = vbind.name.clone();
            let mut parg = PduArg {
                error_index,
                error_status,
                vb_cnt: vb_cnt.try_into().unwrap(), // Checked, Varbinds hve to fit in 65K, so can't be more than a few thousand at very most.
            };
            self.do_next(roid, oid_map, vb, &mut parg, perm);
            if parg.error_status != Pdu::ERROR_STATUS_NO_ERROR {
                return (parg.error_status, parg.error_index, request_id);
            }
        }
        (error_status, error_index, request_id)
    }

    /// Make changes!
    ///
    /// Current implementation does not return full set of errors.
    ///
    /// Changes are performed in a transaction. If not errors are reported by the keeper
    /// objects, the transaction is comitted. If an error is reported, rollback is performed.
    ///
    /// It is possible for an error to occur during commit or rollback. In the commit case, we
    /// call rollback for the remaining objects. In the rollback case we carry on and attempt
    /// rollback on any remaininhg objects. We report CONNIT_FAIL or UNDO_FAIL.
    ///
    /// This is consistent with the RFC, and leaves the detail of further error recovery to the
    /// manager.
    ///
    fn set(
        &self,
        oid_map: &mut OidMap,
        r: SetRequest,
        vb: &mut Vec<VarBind>,
        perm: &FlagPerm,
        user: &usm::User,
    ) -> (u32, u32, i32) {
        let mut keepset = HashSet::<usize>::new();
        let mut keeps = vec![];
        let mut error_status = Pdu::ERROR_STATUS_NO_ERROR;
        let mut error_index = 0;
        let request_id = r.0.request_id;
        let mut vb_cnt = 1;
        for vbind in &r.0.variable_bindings {
            let roid = vbind.name.clone();
            let opt_set: Result<usize, usize> = oid_map.search(&roid);
            match opt_set {
                // If not found give up early.
                Err(_) => return (Pdu::ERROR_STATUS_NO_SUCH_NAME, vb_cnt, request_id),
                Ok(indx) => {
                    if !keepset.contains(&indx) {
                        // If this is new, add to collections
                        keepset.insert(indx);
                        keeps.push(indx);
                    }
                    vb_cnt += 1;
                }
            }
        }

        vb_cnt = 1;
        let mut transaction_fail = false;
        let mut cnt = 0;
        for indx in &keeps {
            let mut okeep = oid_map.idx(*indx).borrow_mut();
            let res = okeep.begin_transaction();
            if res.is_err() {
                transaction_fail = true;
                break;
            }
            cnt += 1;
        }
        if transaction_fail {
            // Try to reset the transactions, and error out.
            for i in (0..cnt).rev() {
                let indx = &keeps[i];
                let mut okeep = oid_map.idx(*indx).borrow_mut();
                let _ = okeep.rollback();
            }
            return (Pdu::ERROR_STATUS_GEN_ERR, vb_cnt, request_id);
        }
        for vbind in r.0.variable_bindings {
            let roid = vbind.name.clone();

            if !perm.check(true, &roid) {
                error_status = Pdu::ERROR_STATUS_NO_ACCESS;
                error_index = vb_cnt;
                break;
            }
            let opt_set: Result<usize, usize> = oid_map.search(&roid);
            match opt_set {
                Err(insert_point) => {
                    debug!("Set miss case {insert_point}");
                    let okeep = &mut oid_map.idx(insert_point - 1).borrow_mut();
                    if okeep.is_scalar(roid.clone()) {
                        debug!("Scalar set miss"); // This should error and generate a report?
                        error_status = Pdu::ERROR_STATUS_NO_SUCH_NAME;
                        error_index = vb_cnt;
                        vb.push(VarBind {
                            name: roid,
                            value: VarBindValue::NoSuchObject,
                        });
                        break;
                    } else {
                        debug!("Table set ");
                        let set_res = okeep.set(roid.clone(), vbind.value, user, vec![]);
                        debug!("Table set {set_res:?}");
                        match set_res {
                            Ok(res) => vb.push(VarBind {
                                name: roid.clone(),
                                value: res,
                            }),
                            Err(_) => {
                                error_status = Pdu::ERROR_STATUS_NO_SUCH_NAME;
                                vb.push(VarBind {
                                    name: roid,
                                    value: VarBindValue::NoSuchObject,
                                });
                            }
                        }
                    }
                }
                Ok(which) => {
                    vb_cnt += 1;
                    let okeep = &mut oid_map.idx(which).borrow_mut();
                    let set_result = (**okeep).set(roid.clone(), vbind.value.clone(), user, vec![]);
                    if set_result.is_err() {
                        // Map all the error types
                        error_status = match set_result.err() {
                            Some(OidErr::WrongType) => Pdu::ERROR_STATUS_WRONG_TYPE,
                            Some(OidErr::NoSuchInstance) => Pdu::ERROR_STATUS_NO_SUCH_NAME,
                            _ => Pdu::ERROR_STATUS_GEN_ERR,
                        };

                        vb.push(VarBind {
                            name: roid.clone(),
                            value: vbind.value,
                        });
                    } else if let Ok(svalue) = set_result {
                        vb.push(VarBind {
                            name: roid.clone(),
                            value: svalue,
                        });
                    }
                }
            }
        }
        for indx in &keeps {
            let mut keep = oid_map.idx(*indx).borrow_mut();
            if error_status == Pdu::ERROR_STATUS_NO_ERROR {
                let cres = keep.commit(user);
                if cres.is_err() {
                    error_status = Pdu::ERROR_STATUS_COMMIT_FAILED;
                }
            } else {
                let rres = keep.rollback();
                if rres.is_err() && error_status != Pdu::ERROR_STATUS_COMMIT_FAILED {
                    error_status = Pdu::ERROR_STATUS_UNDO_FAILED;
                }
            }
        }
        (error_status, error_index, request_id)
    }

    fn bulk(
        &self,
        oid_map: &mut OidMap,
        r: GetBulkRequest,
        vb: &mut Vec<VarBind>,
        perm: &FlagPerm,
    ) -> (u32, u32, i32) {
        let error_status = Pdu::ERROR_STATUS_NO_ERROR;
        let error_index = 0;
        let mut vb_cnt = 0u32;
        let request_id = r.0.request_id;
        // FIXME should error if unreasonably big -
        let non_repeaters: usize = r.0.non_repeaters.try_into().unwrap(); // Checked U32 fits into usize execpt on microcontrollers
        let max_repeats = min(r.0.max_repetitions, self.bulk_limit.into());
        let mut rep_oids: Vec<ObjectIdentifier> = vec![];
        for (n, vbind) in r.0.variable_bindings.iter().enumerate() {
            if n < non_repeaters {
                let roid = vbind.name.clone();
                let mut parg = PduArg {
                    error_index,
                    error_status,
                    vb_cnt,
                }; // Checked Packet is 65K max, so at most a few thousand Varbinds, easily fits in u32
                self.do_next(roid, oid_map, vb, &mut parg, perm);
                if parg.error_status != Pdu::ERROR_STATUS_NO_ERROR {
                    return (parg.error_status, parg.error_index, request_id);
                }
                vb_cnt += 1;
            } else {
                // construct repeater row
                debug!("Repeat {vbind:?}");
                rep_oids.push(vbind.name.clone());
            }
        }
        // Now do repeating rows
        for i in 0..max_repeats {
            let mut new_oids: Vec<ObjectIdentifier> = vec![];
            let mut parg = PduArg {
                error_index,
                error_status,
                vb_cnt,
            }; // Checked Packet is 65K max, so at most a few thousand Varbinds, easily fits in u32
            for roid in &rep_oids {
                self.do_next(roid.clone(), oid_map, vb, &mut parg, perm);
                if parg.error_status != Pdu::ERROR_STATUS_NO_ERROR {
                    return (parg.error_status, parg.error_index, request_id);
                }
                let last = vb.last().unwrap(); // Checked. do_next will have appended, unless Error caught above
                new_oids.push(last.name.clone());
                vb_cnt += 1;
            }
            debug!("{i}th the repetition");
            for (n, oid) in new_oids.iter().enumerate() {
                rep_oids[n] = oid.clone();
            }
        }
        (error_status, error_index, request_id)
    }

    /// Process a Scoped PDU, returning an Option<Response>
    ///
    /// Returns None on unsupported PDU types, like Notify
    ///
    /// When everything is supported, remove Option
    fn do_scoped_pdu(
        &self,
        flags: u8,
        user: &usm::User,
        scoped_pdu: &ScopedPdu,
        oid_map: &mut OidMap,
    ) -> Option<Response> {
        //
        let mut skip_pdu = false;
        let mut vb: Vec<VarBind> = Vec::new();
        let mut error_status = Pdu::ERROR_STATUS_NO_ERROR;
        let mut error_index = 0;
        let mut request_id = 0;
        let context_name = &scoped_pdu.name;
        let fperm = FlagPerm::new(flags, context_name, &user.perm);

        match &scoped_pdu.data {
            Pdus::GetRequest(r) => {
                (error_status, error_index, request_id) =
                    self.get(oid_map, r.clone(), &mut vb, &fperm);
            }
            Pdus::GetNextRequest(r) => {
                (error_status, error_index, request_id) =
                    self.getnext(oid_map, r.clone(), &mut vb, &fperm);
            }
            Pdus::SetRequest(r) => {
                (error_status, error_index, request_id) =
                    self.set(oid_map, r.clone(), &mut vb, &fperm, user);
            }
            Pdus::GetBulkRequest(r) => {
                (error_status, error_index, request_id) =
                    self.bulk(oid_map, r.clone(), &mut vb, &fperm);
            }
            _ => skip_pdu = true,
        }
        if skip_pdu {
            warn!["skip_pdu is true"];
            None
        } else {
            let pdu = Pdu {
                request_id,
                error_index,
                error_status,
                variable_bindings: vb,
            };
            Some(Response(pdu))
        }
    }

    /// Send Message back to originator at addr
    fn send(&self, addr: SocketAddr, message: Message) {
        let buf_res = rasn::ber::encode(&message);
        match buf_res {
            Ok(buf) => {
                let _ = self.socket.send_to(&buf, addr);
            }
            Err(err) => error!("encodeError on returned Message{err:?}, dropping packet"),
        }
    }

    /// Process a single message. Returns options for return message and user if found.
    ///
    /// In some cases the message is simply dropped, as no sane processing is possible, and
    /// then None, None is returned.
    ///
    /// As a side effect, various statistical counters in the Agent struct can be incremented.
    fn process_message<'a>(
        &mut self,
        context_map: &'a mut ContextMap,
        users: &'a usm::Users,
        message: &mut Message,
        // src: SocketAddr,
    ) -> (Option<Message>, Option<&'a usm::User>) {
        let resp_opt: Option<Response>;
        let mut out_message: Message;
        let opt_user: Option<&usm::User>;
        let message_id = message.global_data.message_id.to_owned();
        if message.global_data.flags.is_empty() {
            return (None, None);
        }
        let flags: u8 = *message.global_data.flags.first().unwrap(); // Checked not empty, guard above

        // Now do inner decode of security parameters
        let r_sp: Result<USMSecurityParameters, Box<dyn Display>> =
            message.decode_security_parameters(rasn::Codec::Ber);
        // Simply ignore packets that do not decode
        // In theory, should send decode error
        if r_sp.is_err() {
            self.decode_error_cnt += 1;
            return (None, None);
        }
        let usp: USMSecurityParameters = r_sp.ok().expect("Errors caught above");

        if flags & 3 == 2 {
            // Then attempting encryption with no authentication
            // Give up and ignore packet
            return (None, None);
        }
        // At this point, we know that an encrypted payload will go through authentication
        if !usp.user_name.is_empty() {
            opt_user = users.lookup_user(&usp.user_name);
            if opt_user.is_none() {
                self.unknown_users += 1;
                if self.send_auth_fails {
                    if let Some(sender) = &self.notifier {
                        let auth_fail = notifier::Notification {
                            name: ObjectIdentifier::new(&ARC_AUTHENTICATION_FAILURE).unwrap(), // Checked ARC is OK
                            vb: vec![],
                        };
                        let _ = sender.send(auth_fail);
                    }
                }
                if let ScopedPduData::CleartextPdu(scp) = &message.scoped_data {
                    let request_id = match &scp.data {
                        Pdus::GetRequest(r) => r.0.request_id,
                        Pdus::GetNextRequest(r) => r.0.request_id,
                        Pdus::SetRequest(r) => r.0.request_id,
                        Pdus::GetBulkRequest(r) => r.0.request_id,
                        _ => 1,
                    };
                    return (Some(self.unknown_user(request_id, message_id)), None);
                }

                return (None, None);
            }
        } else {
            if let ScopedPduData::CleartextPdu(ref scoped_pdu) = message.scoped_data {
                // FIXME Add extra conditions here on engine_id discovery
                if scoped_pdu.engine_id.to_vec() == b"" {
                    // Return EngineId if manager does not know it yet.
                    // This has to be in clear, as engine_id is used in the
                    // encryption.
                    if let Pdus::GetRequest(r) = &scoped_pdu.data {
                        let request_id = r.0.request_id;
                        self.unknown_engine_ids += 1;
                        return (Some(self.id_response(request_id, message_id)), None);
                    }
                }
            }
            return (None, None);
        }
        let user = opt_user.unwrap(); // Checked - None case handled above
                                      // Check the authentication
        if flags & 1 == 1 && self.wrong_auth(message, user, usp.clone()) {
            warn!("Wrong auth, dropping");
            if self.send_auth_fails {
                if let Some(sender) = &self.notifier {
                    let auth_fail = notifier::Notification {
                        name: ObjectIdentifier::new(&ARC_AUTHENTICATION_FAILURE).unwrap(), // Checked, ARC is OK
                        vb: vec![],
                    };
                    let _ = sender.send(auth_fail);
                }
            }
            if let ScopedPduData::CleartextPdu(scp) = &message.scoped_data {
                let request_id = match &scp.data {
                    Pdus::GetRequest(r) => r.0.request_id,
                    Pdus::GetNextRequest(r) => r.0.request_id,
                    Pdus::SetRequest(r) => r.0.request_id,
                    Pdus::GetBulkRequest(r) => r.0.request_id,
                    _ => 1,
                };
                // Could return Some((self.auth_failure(request_id, message_id), user);
                // and let caller do send, but would be only case we can do this
                return (Some(self.auth_failure(request_id, message_id)), None);
            }
            return (None, None);
        }
        match &message.scoped_data {
            ScopedPduData::CleartextPdu(scoped_pdu) => {
                let map_opt = context_map.lookup(&scoped_pdu.name);
                if let Some(oid_map) = map_opt {
                    resp_opt = self.do_scoped_pdu(flags, user, scoped_pdu, oid_map);
                } else {
                    resp_opt = None // FIXme - wrong context
                }
            }
            ScopedPduData::EncryptedPdu(enc_octs) => {
                if flags & 3 != 3 {
                    // Wrong flags for an encrypted PDU, discard
                    return (None, None);
                }
                let key = &user.priv_key.borrow();
                let buf2: Vec<u8> = privacy::decrypt(&mut enc_octs.to_vec(), usp.clone(), key);
                let pdu_decode_res: Result<ScopedPdu, rasn::error::DecodeError> =
                    rasn::ber::decode(&buf2);
                if pdu_decode_res.is_err() {
                    // Should return decode error
                    self.decryption_errors += 1;
                    warn!("Decode error");
                    return (None, None);
                }
                let scoped_pdu: ScopedPdu = pdu_decode_res.unwrap(); // Checked Error case above
                let map_opt = context_map.lookup(&scoped_pdu.name);
                if let Some(oid_map) = map_opt {
                    resp_opt = self.do_scoped_pdu(flags, user, &scoped_pdu, oid_map);
                } else {
                    resp_opt = None; //FIXME what is wrong context?
                }
            }
        }

        if resp_opt.is_none() {
            warn!("No response, discarding");
            self.unknown_contexts += 1;
            return (None, None);
        }
        let resp = resp_opt.unwrap(); // Checked None case above
        out_message = self.prepare_back(message_id, resp, user, usp, flags & 2 == 2);
        out_message.global_data.flags = message.global_data.flags.clone();
        if flags & 1 == 1 {
            self.set_auth(&mut out_message, user);
        }
        (Some(out_message), Some(user))
    }

    /// Main server loop entry point
    ///
    /// context_map is Vec of tuples of (&[u8], &mut OidMap), associates context names with OidMaps
    ///
    /// This can be populated in any order, as it is sorted on the context names, then Oids before the loop starts.
    ///
    pub fn loop_forever<'a>(
        &mut self,
        context_map: &'a mut ContextMap,
        users: &'a usm::Users,
        endit: u8,
    ) {
        let mut buf = [0; 65100];
        let mut cnt = 0u8;

        // Sort by oid, the lookups use binary search.
        context_map.sort();
        loop {
            let recv_res = self.socket.recv_from(&mut buf);

            // If the socket read fails, there is nothing much we can do.
            if recv_res.is_err() {
                warn!("Receive err");
                if endit > 0 {
                    cnt += 1;
                    if cnt >= endit {
                        break;
                    }
                }
                continue;
            }

            self.in_pkts += 1;
            let (amt, src) = recv_res.unwrap(); // Checked OK, error handled above

            // Redeclare `buf` as slice of the received data
            let buf = &mut buf[..amt];
            let decode_res: Result<Message, rasn::error::DecodeError> = rasn::ber::decode(buf);
            // Simply ignore packets that do not decode
            // In theory, should send decode error in a report, but manager must be broken!
            if decode_res.is_err() {
                self.decode_error_cnt += 1;
                if endit > 0 {
                    cnt += 1;
                    if cnt >= endit {
                        break;
                    }
                }
                continue;
            }

            let mut message: Message = decode_res.unwrap(); // Checked - error case handled above
            let (out_opt, user_opt) = self.process_message(context_map, users, &mut message);

            if let Some(out_message) = out_opt {
                self.send(src, out_message);
            }
            if let Some(user) = user_opt {
                if !*user.clean.borrow() && users.save_to_file().is_err() {
                    error!("Error saving passwpord file, changes may not be persistent and file might be corrupted");
                }
            }
            if endit > 0 {
                cnt += 1;
                if cnt >= endit {
                    break;
                }
            }
        }
        warn!("Exited socket loop");
    }

    fn set_auth(&self, message: &mut Message, usr: &usm::User) -> Vec<u8> {
        // FIXME this should be a Result
        let r_sp: Result<USMSecurityParameters, Box<dyn Display>> =
            message.decode_security_parameters(rasn::Codec::Ber);
        if r_sp.is_err() {
            warn!("Decode security parameters failed");
            return vec![];
        }
        let mut usp: USMSecurityParameters = r_sp.ok().expect("Errors caught above");
        usp.authentication_parameters = match usr.auth_length {
            12 => Z12,
            16 => Z16,
            24 => Z24,
            32 => Z32,
            48 => Z48,
            _ => ZB,
        };
        if usp.authentication_parameters == ZB {
            warn!("Auth is unsupported length");
            return vec![];
        }
        let enc_res = message.encode_security_parameters(rasn::Codec::Ber, &usp);
        if enc_res.is_err() {
            warn!("Encode security parameters failed");
            return vec![];
        }
        let buf_res = rasn::ber::encode(message);
        if buf_res.is_err() {
            warn!("Encode message failed");
            return vec![];
        }
        let buf = buf_res.unwrap(); // Checked, error case handled above
        let auth = usr.auth_from_bytes(&buf);
        usp.authentication_parameters = OctetString::from_slice(&auth);
        let _ = message.encode_security_parameters(rasn::Codec::Ber, &usp);
        auth
    }

    /// Return true if the auth is wrong
    fn wrong_auth(
        &mut self,
        message: &mut Message,
        user: &usm::User,
        usp: USMSecurityParameters,
    ) -> bool {
        if usp.authentication_parameters.len() != user.auth_length {
            // In this case, no point checking anything else.
            warn!(
                "Authentication parameters must be {} bytes",
                user.auth_length
            );
            return true;
        }
        let boots: isize = usp
            .authoritative_engine_boots
            .try_into()
            .unwrap_or(isize::MAX);
        if boots != self.boots {
            self.not_in_time_window += 1;
            warn!("boots wrong ");
            return true;
        }
        let run_time: i32 = self
            .start_time
            .elapsed()
            .as_secs()
            .try_into()
            .unwrap_or(i32::MAX);
        let man_time: i32 = usp.authoritative_engine_time.try_into().unwrap_or(i32::MAX);
        let delta_t: i32 = man_time - run_time;
        if !(-150..=150).contains(&delta_t) {
            self.not_in_time_window += 1;
            warn!("Run time outside window");
            return true;
        }

        let hmac = usp.authentication_parameters.clone().to_vec();
        let our_hmac = self.set_auth(message, user);
        // Actually check the auth using constant time comparison
        if hmac.ct_eq(&our_hmac).into() {
            false
        } else {
            warn!("Message hmac !=  authentication_parameters ");
            self.wrong_digests += 1;
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use rasn_snmp::v2::BulkPdu;

    use super::*;
    use crate::engine_id::static_engine_id;
    use crate::keeper::{Access, OType, OidKeeper};
    use crate::oidmap;
    use crate::perms::{Perm, Rule};
    use crate::scalar::ScalarMemOid;
    use crate::table::TableMemOid;
    use crate::usm::User;
    use crate::utils::*;
    use std::env;

    fn make_agent(port: &str) -> Agent {
        env::set_var("RUST_LOG", "info");
        let eid = OctetString::from_static(b"test");
        let addr = "127.0.0.1:".to_owned() + port;
        Agent::build(eid, &addr, false, 8u16)
    }

    fn get_pdu(arg: &'static [u32]) -> GetRequest {
        let vb = vec![VarBind {
            name: ObjectIdentifier::new(arg).unwrap(), // Checked cfg Test
            value: VarBindValue::Unspecified,
        }];
        let pdu = Pdu {
            request_id: 1,
            error_status: 0,
            error_index: 0,
            variable_bindings: vb,
        };
        GetRequest(pdu)
    }

    fn get_next_pdu(arg: &'static [u32]) -> GetNextRequest {
        let vb = vec![VarBind {
            name: ObjectIdentifier::new(arg).unwrap(), // Checked cfg Test
            value: VarBindValue::Unspecified,
        }];
        let pdu = Pdu {
            request_id: 1,
            error_status: 0,
            error_index: 0,
            variable_bindings: vb,
        };
        GetNextRequest(pdu)
    }

    fn set_pdu(arg: &'static [u32], val: ObjectSyntax) -> SetRequest {
        let vb = vec![VarBind {
            name: ObjectIdentifier::new(arg).unwrap(), // Checked cfg Test
            value: VarBindValue::Value(val),
        }];
        let pdu = Pdu {
            request_id: 1,
            error_status: 0,
            error_index: 0,
            variable_bindings: vb,
        };
        SetRequest(pdu)
    }

    fn get_bulk_pdu(arg: &'static [u32]) -> GetBulkRequest {
        let oid = ObjectIdentifier::new(arg).unwrap(); // Checked cfg Test
        let vb = vec![
            VarBind {
                name: oid.clone(),
                value: VarBindValue::Unspecified,
            },
            VarBind {
                name: oid.clone(),
                value: VarBindValue::Unspecified,
            },
        ];
        let pdu = BulkPdu {
            non_repeaters: 1,
            max_repetitions: 1,
            request_id: 1,
            variable_bindings: vb,
        };
        GetBulkRequest(pdu)
    }

    const ARC1: [u32; 2] = [1, 5];
    const ARC2: [u32; 2] = [1, 6];
    const ARC3: [u32; 2] = [1, 7];

    fn scal_fixture() -> Box<dyn OidKeeper> {
        let s42 = simple_from_int(42);
        let scal = Box::new(ScalarMemOid::new(
            s42.clone(),
            OType::Integer,
            Access::ReadWrite,
        ));
        scal
    }

    fn tab_fixture() -> Box<dyn OidKeeper> {
        let oid2: ObjectIdentifier = ObjectIdentifier::new(&ARC2).unwrap(); // Checked #[test]
        let first = simple_from_str(b"abc");
        let last = simple_from_str(b"xyz");
        let blank = simple_from_str(b"");
        let s0 = simple_from_int(0);
        let s42 = simple_from_int(42);
        let s41 = simple_from_int(41);
        let s4 = simple_from_int(4);
        let s5 = simple_from_int(5);
        let mut tab = Box::new(TableMemOid::new(
            /*    */
            vec![blank.clone(), s0.clone(), s0.clone()],
            3,
            &oid2,
            vec![OType::String, OType::Integer, OType::Integer],
            vec![Access::ReadOnly, Access::ReadOnly, Access::ReadWrite],
            vec![1usize, 2usize],
            false,
        ));
        tab.set_data(vec![
            vec![first.clone(), s4.clone(), s41.clone()],
            vec![last.clone(), s5.clone(), s42.clone()],
        ]);
        tab
    }

    fn make_oid_map() -> OidMap {
        let mut om = oidmap::OidMap::new();
        let tab = tab_fixture();
        let scal = scal_fixture();
        let oid1 = ObjectIdentifier::new(&ARC1).unwrap(); // Checked #[test]
        let oid = ObjectIdentifier::new(&ARC2).unwrap(); // Checked #[test]
        om.push(oid1, scal);
        om.push(oid, tab);
        om
    }

    fn perms() -> Vec<Perm> {
        let rules = vec![Rule {
            read: true,
            write: true,
            context: None,
            include: vec![vec![1u32]],
            exclude: vec![],
        }];
        let rule2 = vec![Rule {
            read: false,
            write: false,
            context: None,
            include: vec![vec![1u32]],
            exclude: vec![],
        }];

        vec![
            Perm {
                rules,
                security_level: 1u8, // Just flags
                group_name: "test".as_bytes().to_vec(),
            },
            Perm {
                rules: rule2,
                security_level: 1u8, // Just flags
                group_name: "test".as_bytes().to_vec(),
            },
        ]
    }

    fn user_fixture<'a>(pv: &'a Vec<Perm>) -> User {
        let s ="test test sha1 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b aes 0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c";
        let u = User::from_str(s, pv).unwrap(); // Checked #test
        u
    }

    fn users_fixture<'a>(pv: &'a Vec<Perm>) -> usm::Users {
        let mut u = usm::Users::default();
        let s ="test test sha1 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b aes 0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c";
        u.load_from_str(pv, s);
        u
    }

    #[derive(PartialEq, Eq)]
    struct TestMemOid {
        operr: OidErr,
    }

    impl TestMemOid {
        fn new(operr: OidErr) -> Self {
            TestMemOid { operr }
        }
    }

    impl OidKeeper for TestMemOid {
        fn is_scalar(&self, _oid: ObjectIdentifier) -> bool {
            true
        }
        fn get(&self, _oid: ObjectIdentifier) -> Result<VarBindValue, OidErr> {
            Err(self.operr)
        }
        fn get_next(&self, _oid: ObjectIdentifier) -> Result<VarBind, OidErr> {
            Err(self.operr)
        }
        fn access(&self, _oid: ObjectIdentifier) -> Access {
            Access::ReadWrite
        }
        fn set(
            &mut self,
            _oid: ObjectIdentifier,
            _value: VarBindValue,
            _user: &User,
            _ref_tables: Vec<Box<dyn OidKeeper>>,
        ) -> Result<VarBindValue, OidErr> {
            Err(self.operr)
        }
        fn begin_transaction(&mut self) -> Result<(), OidErr> {
            Ok(())
        }
        fn commit(&mut self, _user: &User) -> Result<(), OidErr> {
            Ok(())
        }
        fn rollback(&mut self) -> Result<(), OidErr> {
            Ok(())
        }
    }

    #[derive(PartialEq, Eq)]
    struct TestTab {
        operr: OidErr,
    }

    impl TestTab {
        fn new(operr: OidErr) -> Self {
            TestTab { operr }
        }
    }

    impl OidKeeper for TestTab {
        fn is_scalar(&self, _oid: ObjectIdentifier) -> bool {
            false
        }
        fn get(&self, _oid: ObjectIdentifier) -> Result<VarBindValue, OidErr> {
            Err(self.operr)
        }
        fn get_next(&self, _oid: ObjectIdentifier) -> Result<VarBind, OidErr> {
            Err(self.operr)
        }
        fn access(&self, _oid: ObjectIdentifier) -> Access {
            Access::ReadCreate
        }
        fn set(
            &mut self,
            _oid: ObjectIdentifier,
            _value: VarBindValue,
            _user: &User,
            _ref_tables: Vec<Box<dyn OidKeeper>>,
        ) -> Result<VarBindValue, OidErr> {
            Err(self.operr)
        }
        fn begin_transaction(&mut self) -> Result<(), OidErr> {
            Ok(())
        }
        fn commit(&mut self, _user: &User) -> Result<(), OidErr> {
            Ok(())
        }
        fn rollback(&mut self) -> Result<(), OidErr> {
            Ok(())
        }
    }

    fn make_oid_map2(e: OidErr) -> OidMap {
        let mut om = oidmap::OidMap::new();
        let scal = Box::new(TestMemOid::new(e));
        let tab = Box::new(TestTab::new(e));
        let oid = ObjectIdentifier::new(&ARC2).unwrap(); // Checked #[test]
        let oid2 = ObjectIdentifier::new(&ARC3).unwrap(); // Checked #[test]
        om.push(oid, scal);
        om.push(oid2, tab);
        om
    }
    #[test]
    fn test_get() {
        let agent = make_agent("3161");
        let gp = get_pdu(&ARC2);
        let mut vb: Vec<VarBind> = vec![];
        let mut oid_map = make_oid_map();
        let perm = &perms()[0];
        let perms2 = &perms()[1];
        let context = [];
        let fperm = FlagPerm::new(3, &context, perm);
        let fperm2 = FlagPerm::new(3, &context, perms2);
        let (status, idx, r_id) = agent.get(&mut oid_map, gp, &mut vb, &fperm);
        assert_eq!(r_id, 1);
        assert_eq!(idx, 2);
        assert_eq!(status, Pdu::ERROR_STATUS_NO_SUCH_NAME);
        assert_eq!(vb.len(), 1);
        vb.clear();
        let gp = get_pdu(&ARC1);
        let (status, idx, r_id) = agent.get(&mut oid_map, gp, &mut vb, &fperm);
        assert_eq!(r_id, 1);
        assert_eq!(idx, 2);
        assert_eq!(status, Pdu::ERROR_STATUS_NO_ERROR);
        assert_eq!(vb.len(), 1);
        vb.clear();
        let gp = get_pdu(&[1, 7, 1, 3, 4]);
        let (status, idx, r_id) = agent.get(&mut oid_map, gp, &mut vb, &fperm);
        assert_eq!(r_id, 1);
        assert_eq!(idx, 1);
        assert_eq!(status, Pdu::ERROR_STATUS_NO_SUCH_NAME);
        assert_eq!(vb.len(), 1);
        vb.clear();
        let gp = get_pdu(&[1, 6, 1, 2, 3, 120, 121, 122, 5]);
        let (status, idx, r_id) = agent.get(&mut oid_map, gp, &mut vb, &fperm);
        assert_eq!(r_id, 1);
        assert_eq!(idx, 2);
        assert_eq!(status, Pdu::ERROR_STATUS_NO_ERROR);
        assert_eq!(vb.len(), 1);
        assert_eq!(vb[0].value, VarBindValue::Value(simple_from_int(5)));
        vb.clear();
        // Case where permissions fail
        let gp = get_pdu(&[1, 6, 1, 2, 3, 120, 121, 122, 5]);
        let (status, idx, r_id) = agent.get(&mut oid_map, gp, &mut vb, &fperm2);
        assert_eq!(r_id, 1);
        assert_eq!(idx, 1);
        assert_eq!(status, Pdu::ERROR_STATUS_NO_ACCESS);
        assert_eq!(vb.len(), 1);
    }

    #[test]
    fn test_get_next() {
        let agent = make_agent("3162");
        let gp = get_next_pdu(&ARC1);
        let mut vb: Vec<VarBind> = vec![];
        let mut oid_map = make_oid_map();
        let perm = &perms()[0];
        let context = [];
        let fperm = FlagPerm::new(3, &context, perm);
        let (status, idx, r_id) = agent.getnext(&mut oid_map, gp, &mut vb, &fperm);
        assert_eq!(r_id, 1);
        assert_eq!(idx, 0);
        assert_eq!(status, Pdu::ERROR_STATUS_NO_ERROR);
        assert_eq!(vb.len(), 1);
        vb.clear();
        let gp = get_next_pdu(&[1, 6, 1, 2, 3, 120, 121, 122, 5]);
        let (status, idx, r_id) = agent.getnext(&mut oid_map, gp, &mut vb, &fperm);
        assert_eq!(r_id, 1);
        assert_eq!(idx, 0);
        assert_eq!(status, Pdu::ERROR_STATUS_NO_ERROR);
        assert_eq!(vb.len(), 1);
        assert_eq!(vb[0].value, VarBindValue::Value(simple_from_int(41)));
        vb.clear();
        // Miss case
        let gp = get_next_pdu(&[1, 5, 1]);
        let (status, idx, r_id) = agent.getnext(&mut oid_map, gp, &mut vb, &fperm);
        assert_eq!(r_id, 1);
        assert_eq!(idx, 0);
        assert_eq!(status, Pdu::ERROR_STATUS_NO_ERROR);
        assert_eq!(vb.len(), 1);
        assert_eq!(vb[0].value, VarBindValue::Value(simple_from_str(b"abc")));
        vb.clear();
        // Off front case
        let gp = get_next_pdu(&[1, 3, 1]);
        let (status, idx, r_id) = agent.getnext(&mut oid_map, gp, &mut vb, &fperm);
        assert_eq!(r_id, 1);
        assert_eq!(idx, 0);
        assert_eq!(status, Pdu::ERROR_STATUS_NO_ERROR);
        assert_eq!(vb.len(), 1);
        assert_eq!(vb[0].value, VarBindValue::Value(simple_from_int(42)));
        vb.clear();
        // Off the end case
        let gp = get_next_pdu(&[1, 8, 1]);
        let (status, idx, r_id) = agent.getnext(&mut oid_map, gp, &mut vb, &fperm);
        assert_eq!(r_id, 1);
        assert_eq!(idx, 0);
        assert_eq!(status, Pdu::ERROR_STATUS_NO_ERROR);
        assert_eq!(vb.len(), 1);
        assert_eq!(vb[0].value, VarBindValue::EndOfMibView);
    }

    #[test]
    fn test_get_next_err() {
        let agent = make_agent("3159");
        let mut vb: Vec<VarBind> = vec![];
        let perm = &perms()[0];
        let context = [];
        let fperm = FlagPerm::new(3, &context, perm);
        let mut oid_map = make_oid_map2(OidErr::NoSuchName);
        let gp1 = get_next_pdu(&ARC1);
        let gp2 = get_next_pdu(&ARC2);
        for gp in [gp1.clone(), gp2.clone()] {
            let (status, idx, r_id) = agent.getnext(&mut oid_map, gp, &mut vb, &fperm);
            assert_eq!(r_id, 1);
            assert_eq!(idx, 1);
            assert_eq!(status, Pdu::ERROR_STATUS_NO_SUCH_NAME);
            assert_eq!(vb.len(), 1);
            vb.clear();
        }
        oid_map = make_oid_map2(OidErr::GenErr);
        for gp in [gp1.clone(), gp2.clone()] {
            let (status, idx, r_id) = agent.getnext(&mut oid_map, gp, &mut vb, &fperm);
            assert_eq!(r_id, 1);
            assert_eq!(idx, 1);
            assert_eq!(status, Pdu::ERROR_STATUS_GEN_ERR);
            assert_eq!(vb.len(), 1);
            vb.clear();
        }
        oid_map = make_oid_map2(OidErr::NoAccess);
        for gp in [gp1.clone(), gp2.clone()] {
            let (status, idx, r_id) = agent.getnext(&mut oid_map, gp, &mut vb, &fperm);
            assert_eq!(r_id, 1);
            assert_eq!(idx, 1);
            assert_eq!(status, Pdu::ERROR_STATUS_NO_ACCESS);
            assert_eq!(vb.len(), 1);
            vb.clear();
        }
        oid_map = make_oid_map2(OidErr::NoSuchInstance);
        for gp in [gp1.clone(), gp2.clone()] {
            let (status, idx, r_id) = agent.getnext(&mut oid_map, gp, &mut vb, &fperm);
            assert_eq!(r_id, 1);
            assert_eq!(idx, 1);
            assert_eq!(status, Pdu::ERROR_STATUS_NO_SUCH_NAME);
            assert_eq!(vb.len(), 1);
            vb.clear();
        }
        oid_map = make_oid_map2(OidErr::OutOfRange);
        for gp in [gp1.clone(), gp2.clone()] {
            let (status, idx, r_id) = agent.getnext(&mut oid_map, gp, &mut vb, &fperm);
            assert_eq!(r_id, 1);
            assert_eq!(idx, 0);
            assert_eq!(status, Pdu::ERROR_STATUS_NO_ERROR);
            assert_eq!(vb.len(), 1);
            vb.clear();
        }
        oid_map = make_oid_map2(OidErr::CommitFail);
        for gp in [gp1.clone(), gp2.clone()] {
            let (status, idx, r_id) = agent.getnext(&mut oid_map, gp, &mut vb, &fperm);
            assert_eq!(r_id, 1);
            assert_eq!(idx, 1);
            assert_eq!(status, Pdu::ERROR_STATUS_GEN_ERR);
            assert_eq!(vb.len(), 1);
            vb.clear();
        }
    }

    #[test]
    fn test_set() {
        let agent = make_agent("3163");
        let sp = set_pdu(&[1, 6, 1, 3, 3, 120, 121, 122, 5], simple_from_int(4));
        let mut vb: Vec<VarBind> = vec![];
        let mut oid_map = make_oid_map();
        let perm = &perms()[0];
        let context = [];
        let fperm = FlagPerm::new(3, &context, perm);
        let pv = perms();
        let user = user_fixture(&pv);
        let (status, idx, r_id) = agent.set(&mut oid_map, sp, &mut vb, &fperm, &user);
        assert_eq!(r_id, 1);
        assert_eq!(idx, 0);
        assert_eq!(status, Pdu::ERROR_STATUS_NO_ERROR);
        assert_eq!(vb.len(), 1);
        vb.clear();
        let gp = get_pdu(&[1, 6, 1, 2, 3, 120, 121, 122, 5]);
        let (status, idx, r_id) = agent.get(&mut oid_map, gp, &mut vb, &fperm);
        assert_eq!(r_id, 1);
        assert_eq!(idx, 2);
        assert_eq!(status, Pdu::ERROR_STATUS_NO_ERROR);
        assert_eq!(vb.len(), 1);
        // assert_eq!(vb[0].value, VarBindValue::Value(simple_from_int(4)));
    }

    #[test]
    fn test_set_err() {
        let agent = make_agent("3158");
        let sp = set_pdu(&[1, 6, 1, 3, 3, 120, 121, 122, 5], simple_from_int(4));
        let mut vb: Vec<VarBind> = vec![];
        let e = OidErr::WrongType;
        let mut oid_map = make_oid_map2(e);
        let perm = &perms()[0];
        let context = [];
        let fperm = FlagPerm::new(3, &context, perm);
        let pv = perms();
        let user = user_fixture(&pv);
        let (status, idx, r_id) = agent.set(&mut oid_map, sp, &mut vb, &fperm, &user);
        assert_eq!(r_id, 1);
        assert_eq!(idx, 0);
        assert_eq!(status, Pdu::ERROR_STATUS_WRONG_TYPE);
        assert_eq!(vb.len(), 1);
        vb.clear();
        let gp = get_pdu(&[1, 6, 1, 2, 3, 120, 121, 122, 5]);
        let (status, idx, r_id) = agent.get(&mut oid_map, gp, &mut vb, &fperm);
        assert_eq!(r_id, 1);
        assert_eq!(idx, 2);
        assert_eq!(status, Pdu::ERROR_STATUS_NO_SUCH_NAME);
        assert_eq!(vb.len(), 1);
        // assert_eq!(vb[0].value, VarBindValue::Value(simple_from_int(4)));
    }

    #[test]
    fn test_bulk() {
        let agent = make_agent("3164");
        let gp = get_bulk_pdu(&ARC1);
        let mut vb: Vec<VarBind> = vec![];
        let mut oid_map = make_oid_map();
        let perm = &perms()[0];
        let context = [];
        let fperm = FlagPerm::new(3, &context, perm);
        let (status, idx, r_id) = agent.bulk(&mut oid_map, gp, &mut vb, &fperm);
        assert_eq!(r_id, 1);
        assert_eq!(idx, 0);
        assert_eq!(status, Pdu::ERROR_STATUS_NO_ERROR);
        assert_eq!(vb.len(), 2);
        vb.clear();
        let gp = get_bulk_pdu(&[1, 6, 1, 2, 3, 120, 121, 122, 5]);
        let (status, idx, r_id) = agent.bulk(&mut oid_map, gp, &mut vb, &fperm);
        assert_eq!(r_id, 1);
        assert_eq!(idx, 0);
        assert_eq!(status, Pdu::ERROR_STATUS_NO_ERROR);
        assert_eq!(vb.len(), 2);
        assert_eq!(vb[0].value, VarBindValue::Value(simple_from_int(41)));
    }

    #[test]
    fn test_do_scoped_pdu_get() {
        let pv = perms();
        let user = user_fixture(&pv);
        let agent = make_agent("3165");
        let message_id = Integer::from(213);
        let zb = OctetString::from_static(b"");
        let z12 = OctetString::from_static(&[0; 12]);
        let gp = get_pdu(&ARC2);
        let eid = static_engine_id(1, b"besttest");
        let scoped_pdu = ScopedPdu {
            engine_id: eid.clone(),
            name: zb.clone(),
            data: Pdus::GetRequest(gp),
        };
        let mut oid_map = make_oid_map();
        let opt_resp = agent.do_scoped_pdu(2u8, &user, &scoped_pdu, &mut oid_map);
        assert!(opt_resp.is_some());
        if let Some(resp) = opt_resp {
            let usp: USMSecurityParameters = USMSecurityParameters {
                authoritative_engine_id: eid,
                authoritative_engine_boots: Integer::from(7),
                authoritative_engine_time: Integer::from(8),
                user_name: zb.clone(),
                authentication_parameters: zb.clone(),
                privacy_parameters: z12,
            };
            let message = agent.prepare_back(message_id, resp, &user, usp, true);
            assert_eq!(message.version, Integer::from(3));
        }
    }

    #[test]
    fn test_do_scoped_pdu_bad_get() {
        let pv = perms();
        let user = user_fixture(&pv);
        let agent = make_agent("3166");
        let message_id = Integer::from(213);
        let zb = OctetString::from_static(b"");
        let z12 = OctetString::from_static(&[0; 12]);
        let gp = get_pdu(&ARC3);
        let eid = static_engine_id(1, b"besttest");
        let scoped_pdu = ScopedPdu {
            engine_id: eid.clone(),
            name: zb.clone(),
            data: Pdus::GetRequest(gp),
        };
        let mut oid_map = make_oid_map();
        let opt_resp = agent.do_scoped_pdu(2u8, &user, &scoped_pdu, &mut oid_map);
        assert!(opt_resp.is_some());
        if let Some(resp) = opt_resp {
            let usp: USMSecurityParameters = USMSecurityParameters {
                authoritative_engine_id: eid,
                authoritative_engine_boots: Integer::from(7),
                authoritative_engine_time: Integer::from(8),
                user_name: zb.clone(),
                authentication_parameters: zb.clone(),
                privacy_parameters: z12,
            };
            let message = agent.prepare_back(message_id, resp, &user, usp, true);
            assert_eq!(message.version, Integer::from(3));
        }
    }

    #[test]
    fn test_do_scoped_pdu_get_next() {
        let pv = perms();
        let user = user_fixture(&pv);
        let agent = make_agent("3167");
        let message_id = Integer::from(213);
        let zb = OctetString::from_static(b"");
        let gp = get_next_pdu(&ARC2);
        let eid = static_engine_id(1, b"besttest");
        let scoped_pdu = ScopedPdu {
            engine_id: eid.clone(),
            name: zb.clone(),
            data: Pdus::GetNextRequest(gp),
        };
        let mut oid_map = make_oid_map();
        let opt_resp = agent.do_scoped_pdu(2u8, &user, &scoped_pdu, &mut oid_map);
        assert!(opt_resp.is_some());
        if let Some(resp) = opt_resp {
            let usp: USMSecurityParameters = USMSecurityParameters {
                authoritative_engine_id: eid,
                authoritative_engine_boots: Integer::from(7),
                authoritative_engine_time: Integer::from(8),
                user_name: zb.clone(),
                authentication_parameters: zb.clone(),
                privacy_parameters: zb,
            };
            let message = agent.prepare_back(message_id, resp, &user, usp, false);
            assert_eq!(message.version, Integer::from(3));
        }
    }

    #[test]
    fn test_do_scoped_pdu_get_bulk() {
        let pv = perms();
        let user = user_fixture(&pv);
        let agent = make_agent("3168");
        let message_id = Integer::from(213);
        let zb = OctetString::from_static(b"");
        let gp = get_bulk_pdu(&ARC2);
        let eid = static_engine_id(1, b"besttest");
        let scoped_pdu = ScopedPdu {
            engine_id: eid.clone(),
            name: zb.clone(),
            data: Pdus::GetBulkRequest(gp),
        };
        let mut oid_map = make_oid_map();
        let opt_resp = agent.do_scoped_pdu(2u8, &user, &scoped_pdu, &mut oid_map);
        assert!(opt_resp.is_some());
        if let Some(resp) = opt_resp {
            let usp: USMSecurityParameters = USMSecurityParameters {
                authoritative_engine_id: eid,
                authoritative_engine_boots: Integer::from(7),
                authoritative_engine_time: Integer::from(8),
                user_name: zb.clone(),
                authentication_parameters: zb.clone(),
                privacy_parameters: zb,
            };
            let message = agent.prepare_back(message_id, resp, &user, usp, false);
            assert_eq!(message.version, Integer::from(3));
        }
    }
    #[test]
    fn test_do_scoped_pdu_get_bulk_limit() {
        let pv = perms();
        let user = user_fixture(&pv);
        let mut agent = make_agent("3169");
        agent.bulk_limit = 2;
        let message_id = Integer::from(213);
        let zb = OctetString::from_static(b"");
        let gp = get_bulk_pdu(&ARC2);
        let eid = static_engine_id(1, b"besttest");
        let scoped_pdu = ScopedPdu {
            engine_id: eid.clone(),
            name: zb.clone(),
            data: Pdus::GetBulkRequest(gp),
        };
        let mut oid_map = make_oid_map();
        let opt_resp = agent.do_scoped_pdu(2u8, &user, &scoped_pdu, &mut oid_map);
        assert!(opt_resp.is_some());
        if let Some(resp) = opt_resp {
            let usp: USMSecurityParameters = USMSecurityParameters {
                authoritative_engine_id: eid,
                authoritative_engine_boots: Integer::from(7),
                authoritative_engine_time: Integer::from(8),
                user_name: zb.clone(),
                authentication_parameters: zb.clone(),
                privacy_parameters: zb,
            };
            let message = agent.prepare_back(message_id, resp, &user, usp, false);
            assert_eq!(message.version, Integer::from(3));
        }
    }
    #[test]
    fn test_do_scoped_pdu_set() {
        let pv = perms();
        let user = user_fixture(&pv);
        let agent = make_agent("3170");
        let zb = OctetString::from_static(b"");

        let gp = set_pdu(&ARC2, simple_from_int(4));
        let eid = static_engine_id(1, b"besttest");
        let scoped_pdu = ScopedPdu {
            engine_id: eid.clone(),
            name: zb.clone(),
            data: Pdus::SetRequest(gp),
        };
        let mut oid_map = make_oid_map();
        let opt_resp = agent.do_scoped_pdu(2u8, &user, &scoped_pdu, &mut oid_map);
        assert!(opt_resp.is_some());
        if let Some(resp) = opt_resp {
            assert_eq!(resp.0.error_status, Pdu::ERROR_STATUS_NO_SUCH_NAME);
            assert_eq!(resp.0.error_index, 0);
        }
    }

    #[test]
    fn test_do_scoped_pdu_set_wrong() {
        let pv = perms();
        let user = user_fixture(&pv);
        let agent = make_agent("3171");
        let zb = OctetString::from_static(b"");

        let gp = set_pdu(&ARC3, simple_from_int(4));
        let eid = static_engine_id(1, b"besttest");
        let scoped_pdu = ScopedPdu {
            engine_id: eid.clone(),
            name: zb.clone(),
            data: Pdus::SetRequest(gp),
        };
        let mut oid_map = make_oid_map();
        let opt_resp = agent.do_scoped_pdu(2u8, &user, &scoped_pdu, &mut oid_map);
        assert!(opt_resp.is_some());
        if let Some(resp) = opt_resp {
            assert_eq!(resp.0.error_status, Pdu::ERROR_STATUS_NO_SUCH_NAME);
        }
    }

    #[test]
    fn test_reports() {
        let agent = make_agent("3172");
        let id_message = agent.id_response(7, Integer::from(8));
        assert_eq!(id_message.version, Integer::from(3));
        let auth_message = agent.auth_failure(8, Integer::from(9));
        assert_eq!(auth_message.version, Integer::from(3));
        let use_message = agent.unknown_user(8, Integer::from(10));
        assert_eq!(use_message.version, Integer::from(3));
    }

    #[test]
    fn test_wrong_and_good_auth() {
        let mut agent = make_agent("3173");
        let pv = perms();
        let user = user_fixture(&pv);
        let zb = OctetString::from_static(b"");
        let name = OctetString::from_static(b"test");
        let gp = get_pdu(&ARC2);
        let eid = static_engine_id(1, b"besttest");
        let usp: USMSecurityParameters = USMSecurityParameters {
            authoritative_engine_id: eid.clone(),
            authoritative_engine_boots: Integer::from(agent.boots),
            authoritative_engine_time: Integer::from(8),
            user_name: name.clone(),
            authentication_parameters: OctetString::from_static(&[0u8; 12]),
            privacy_parameters: zb.clone(),
        };
        let scpl = ScopedPdu {
            engine_id: eid.clone(),
            name: zb.clone(),
            data: Pdus::GetRequest(gp),
        };
        let hd = HeaderData {
            message_id: Integer::from(7),
            max_size: Integer::from(7650),
            flags: OctetString::from_static(&[1]),
            security_model: Integer::from(3),
        };
        let mut message = Message {
            version: Integer::from(3),
            global_data: hd,
            security_parameters: OctetString::from_static(&[0u8; 12]),
            scoped_data: ScopedPduData::CleartextPdu(scpl),
        };
        let auth = agent.wrong_auth(&mut message, &user, usp.clone());
        assert!(auth);
        let _ = message.encode_security_parameters(rasn::Codec::Ber, &usp);
        let _sauth = agent.set_auth(&mut message, &user);
        let r_sp: Result<USMSecurityParameters, Box<dyn Display>> =
            message.decode_security_parameters(rasn::Codec::Ber);
        let usp: USMSecurityParameters = r_sp.ok().expect("Errors caught above");

        let auth = agent.wrong_auth(&mut message, &user, usp); //("Should decode usp"));
        assert!(!auth);
    }

    #[test]
    fn test_process_message() {
        // Happy case of processing message
        let mut agent = make_agent("3174");
        let pv = perms();
        let users = users_fixture(&pv);

        let zb = OctetString::from_static(b"");
        let gp = get_pdu(&ARC2);
        let eid = static_engine_id(1, b"besttest");
        let usp: USMSecurityParameters = USMSecurityParameters {
            authoritative_engine_id: eid.clone(),
            authoritative_engine_boots: Integer::from(0),
            authoritative_engine_time: Integer::from(8),
            user_name: OctetString::from_static(b"test"),
            authentication_parameters: OctetString::from_static(&[0u8; 16]),
            privacy_parameters: zb.clone(),
        };
        let scpl = ScopedPdu {
            engine_id: eid.clone(),
            name: zb.clone(),
            data: Pdus::GetRequest(gp),
        };
        let hd = HeaderData {
            message_id: Integer::from(7),
            max_size: Integer::from(7650),
            flags: OctetString::from_static(&[3]),
            security_model: Integer::from(3),
        };
        let mut message = Message {
            version: Integer::from(3),
            global_data: hd,
            security_parameters: OctetString::from_static(&[0u8; 16]),
            scoped_data: ScopedPduData::CleartextPdu(scpl),
        };
        let _ = message.encode_security_parameters(rasn::Codec::Ber, &usp);
        let mut oid_map = make_oid_map();
        let mut context_map = ContextMap::new();
        context_map.insert(b"", &mut oid_map);

        let (msg, usr) = agent.process_message(&mut context_map, &users, &mut message);
        assert!(usr.is_none());
        assert!(msg.is_some());
    }

    #[test]
    fn test_process_encrypted_message() {
        // This test is an internal round trip - just checks that our encryption and authentication
        // are consistent on way in and way out.
        let mut agent = make_agent("3175");
        let pv = perms();
        let users = users_fixture(&pv);
        let user = &users.users[0];
        let zb = OctetString::from_static(b"");
        let gp = get_pdu(&ARC2);
        let eid = static_engine_id(1, b"besttest");
        let username = OctetString::from_slice(&user.name);

        let scpl = ScopedPdu {
            engine_id: eid.clone(),
            name: zb.clone(),
            data: Pdus::GetRequest(gp),
        };
        let hd = HeaderData {
            message_id: Integer::from(1),
            max_size: Integer::from(7650),
            flags: OctetString::from_static(&[3]),
            security_model: Integer::from(3),
        };

        let spd = ScopedPduData::CleartextPdu(scpl);

        let run_time = 0;
        let usm: USMSecurityParameters = USMSecurityParameters {
            authoritative_engine_boots: Integer::from(agent.boots),
            authoritative_engine_id: eid.clone(),
            authoritative_engine_time: Integer::from(run_time),
            user_name: username.clone(),
            authentication_parameters: Z12,
            privacy_parameters: OctetString::from_static(&[0u8; 16]),
        };

        let key = &user.priv_key.borrow();
        let enc_octs = rasn::ber::encode(&spd).unwrap(); // Checked spd constructed by safe rust code, so should encode
        let value: Vec<u8> = privacy::encrypt(&mut enc_octs.to_vec(), usm.clone(), key);
        let espd = ScopedPduData::EncryptedPdu(OctetString::from(value));

        let mut input: Message = Message {
            version: Integer::from(3),
            global_data: hd,
            scoped_data: espd,
            security_parameters: ZB,
        };

        let _ = input.encode_security_parameters(rasn::Codec::Ber, &usm);

        _ = agent.set_auth(&mut input, user); // FIXME Should check return value
        let mut oid_map = make_oid_map();
        let mut context_map = ContextMap::new();
        context_map.insert(b"", &mut oid_map);

        let (msg, usr) = agent.process_message(&mut context_map, &users, &mut input);

        assert!(msg.is_some());
        assert!(usr.is_some());
    }
    #[test]
    fn test_process_message_bad_crypto() {
        // should take an error path.
        let mut agent = make_agent("3176");
        let pv = perms();
        let users = users_fixture(&pv);
        let user = &users.users[0];
        let zb = OctetString::from_static(b"");
        let gp = get_pdu(&ARC2);
        let eid = static_engine_id(1, b"besttest");

        let usp: USMSecurityParameters = USMSecurityParameters {
            authoritative_engine_id: eid.clone(),
            authoritative_engine_boots: Integer::from(0),
            authoritative_engine_time: Integer::from(8),
            user_name: OctetString::from_static(b"test"),
            authentication_parameters: OctetString::from_static(&[0u8; 16]),
            privacy_parameters: OctetString::from_static(&[0u8; 16]),
        };
        let scpl = ScopedPdu {
            engine_id: eid.clone(),
            name: zb.clone(),
            data: Pdus::GetRequest(gp),
        };
        let hd = HeaderData {
            message_id: Integer::from(7),
            max_size: Integer::from(7650),
            flags: OctetString::from_static(&[3]),
            security_model: Integer::from(3),
        };

        let mut spd = ScopedPduData::CleartextPdu(scpl);
        let key = &user.priv_key.borrow();
        let enc_octs = rasn::ber::encode(&spd).unwrap(); // Checked spd constructed by safe rust code, so should encode
        let value: Vec<u8> = privacy::encrypt(&mut enc_octs.to_vec(), usp.clone(), key);
        spd = ScopedPduData::EncryptedPdu(OctetString::from(value));

        let mut message = Message {
            version: Integer::from(3),
            global_data: hd,
            security_parameters: OctetString::from_static(&[0u8; 16]),
            scoped_data: spd,
        };
        let _ = message.encode_security_parameters(rasn::Codec::Ber, &usp);
        let mut oid_map = make_oid_map();
        let mut context_map = ContextMap::new();
        context_map.insert(b"", &mut oid_map);

        let (msg, usr) = agent.process_message(&mut context_map, &users, &mut message);
        assert!(usr.is_none());
        assert!(msg.is_none());
    }

    #[test]
    fn test_process_message_no_user() {
        let mut agent = make_agent("3177");
        let pv = perms();
        let users = users_fixture(&pv);
        let zb = OctetString::from_static(b"");
        let gp = get_pdu(&ARC2);
        let eid = static_engine_id(1, b"besttest");
        let usp: USMSecurityParameters = USMSecurityParameters {
            authoritative_engine_id: eid.clone(),
            authoritative_engine_boots: Integer::from(0),
            authoritative_engine_time: Integer::from(8),
            user_name: OctetString::from_static(b"zoro"),
            authentication_parameters: OctetString::from_static(&[0u8; 16]),
            privacy_parameters: zb.clone(),
        };
        let scpl = ScopedPdu {
            engine_id: eid.clone(),
            name: zb.clone(),
            data: Pdus::GetRequest(gp),
        };
        let hd = HeaderData {
            message_id: Integer::from(7),
            max_size: Integer::from(7650),
            flags: OctetString::from_static(&[3]),
            security_model: Integer::from(3),
        };
        let mut message = Message {
            version: Integer::from(3),
            global_data: hd,
            security_parameters: OctetString::from_static(&[0u8; 16]),
            scoped_data: ScopedPduData::CleartextPdu(scpl),
        };
        let _ = message.encode_security_parameters(rasn::Codec::Ber, &usp);
        let mut oid_map = make_oid_map();
        let mut context_map = ContextMap::new();
        context_map.insert(b"", &mut oid_map);

        let (msg, usr) = agent.process_message(&mut context_map, &users, &mut message);
        assert!(usr.is_none());
        assert!(msg.is_some());
    }

    #[test]
    fn test_process_message_no_engine_id() {
        let mut agent = make_agent("3178");
        let pv = perms();
        let users = users_fixture(&pv);
        let zb = OctetString::from_static(b"");
        let gp = get_pdu(&ARC2);
        // let eid = static_engine_id(1, b"besttest");
        let usp: USMSecurityParameters = USMSecurityParameters {
            authoritative_engine_id: zb.clone(),
            authoritative_engine_boots: Integer::from(0),
            authoritative_engine_time: Integer::from(8),
            user_name: zb.clone(),
            authentication_parameters: OctetString::from_static(&[0u8; 16]),
            privacy_parameters: zb.clone(),
        };
        let scpl = ScopedPdu {
            engine_id: zb.clone(),
            name: zb.clone(),
            data: Pdus::GetRequest(gp),
        };
        let hd = HeaderData {
            message_id: Integer::from(7),
            max_size: Integer::from(7650),
            flags: OctetString::from_static(&[3]),
            security_model: Integer::from(3),
        };
        let mut message = Message {
            version: Integer::from(3),
            global_data: hd,
            security_parameters: OctetString::from_static(&[0u8; 16]),
            scoped_data: ScopedPduData::CleartextPdu(scpl),
        };
        let _ = message.encode_security_parameters(rasn::Codec::Ber, &usp);
        let mut oid_map = make_oid_map();
        let mut context_map = ContextMap::new();
        context_map.insert(b"", &mut oid_map);

        let (msg, usr) = agent.process_message(&mut context_map, &users, &mut message);
        assert!(usr.is_none());
        assert!(msg.is_some());
        if let Some(mess) = msg {
            assert_eq!(mess.version, Integer::from(3));
        }
    }

    #[test]
    fn test_notifier_start_stop() {
        let mut agent = make_agent("3179");
        let zero_dot_zero = ObjectIdentifier::new(&[0, 0]).unwrap(); //Checked, valid arc
        let end_it = notifier::Notification {
            name: zero_dot_zero,
            vb: vec![],
        };
        assert!(agent.notifier.is_none());
        agent.start_notifier("127.0.0.1:127", "public");
        assert!(agent.notifier.is_some());
        agent.notifier.unwrap().send(end_it).unwrap();
    }

    // FIXME add tests for more set and get cases
}
