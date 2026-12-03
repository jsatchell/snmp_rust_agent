use rasn::types::{Integer, ObjectIdentifier, OctetString};
use rasn_smi::v2::{ApplicationSyntax, SimpleSyntax, TimeTicks};
use rasn_snmp::v2::{ObjectSyntax, Pdu, Report, Trap, VarBind, VarBindList, VarBindValue};
use rasn_snmp::v2c;
use rasn_snmp::v3;
//use rasn_snmp::v2::BulkPdu;
use std::thread::{self};
//use snmp_rust_agent::engine_id::static_engine_id;
use snmp_rust_agent::keeper::{Access, OType, OidKeeper};
use snmp_rust_agent::oidmap;
use snmp_rust_agent::perms::{Perm, Rule};
use snmp_rust_agent::scalar::ScalarMemOid;
use snmp_rust_agent::snmp_agent::Agent;
use snmp_rust_agent::usm;
use snmp_rust_agent::utils::*;

use std::env;
use std::net::UdpSocket;
use std::time::Duration;

const ARC2: [u32; 2] = [1, 6];
const ARC_TRAP_OID: [u32; 11] = [1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0];
const ARC_SYS_UP_TIME: [u32; 9] = [1, 3, 6, 1, 2, 1, 1, 3, 0];
const ZB: OctetString = OctetString::from_static(b"");

fn make_agent(port: &str) -> Agent {
    env::set_var("RUST_LOG", "info");
    let eid = OctetString::from_static(b"test");
    let addr = "127.0.0.1:".to_owned() + port;
    Agent::build(eid, &addr, false, 8u16)
}

fn users_fixture<'a>(pv: &'a Vec<Perm>) -> usm::Users {
    let mut u = usm::Users::default();
    let s ="test test sha1 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b aes 0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c";
    u.load_from_str(pv, s);
    u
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

fn scal_fixture() -> Box<dyn OidKeeper> {
    let s42 = simple_from_int(42);
    let scal = Box::new(ScalarMemOid::new(
        s42.clone(),
        OType::Integer,
        Access::ReadWrite,
    ));
    scal
}

fn make_oid_map2() -> oidmap::OidMap {
    let mut om = oidmap::OidMap::new();
    let scal = scal_fixture();
    let oid = ObjectIdentifier::new(&ARC2).unwrap(); // Checked #[test]

    om.push(oid, scal);

    om
}

fn agent_fixture(msg: &[u8], port: String) {
    let pc = port.clone();
    let child = thread::spawn(move || {
        let mut agent = make_agent(&port);
        let perms = perms();
        let users = users_fixture(&perms);
        let mut context_map = oidmap::ContextMap::new();
        let mut oid_map = make_oid_map2();

        context_map.insert(b"", &mut oid_map);
        agent.loop_forever(&mut context_map, &users, 1);
    });
    thread::sleep(Duration::new(0, 10000000));
    let socket: UdpSocket = UdpSocket::bind("0.0.0.0:0").expect("couldn't bind to address");
    let send_ok = socket.send_to(msg, "127.0.0.1:".to_owned() + &pc);
    assert!(send_ok.is_ok());
    let jok = child.join();
    assert!(jok.is_ok());
}
#[test]
fn test_loop_decode_error() {
    agent_fixture(&[0u8; 128], "4161".to_string());
}

pub fn msg_v2_trap() -> v2c::Message<Trap> {
    let run_time = 10;
    let oid = ObjectIdentifier::new(&ARC2).unwrap();
    let request_id = 1;
    let vb: VarBindList = vec![
        VarBind {
            name: ObjectIdentifier::new(&ARC_SYS_UP_TIME).unwrap(), // Checked, valid arc
            value: VarBindValue::Value(ObjectSyntax::ApplicationWide(ApplicationSyntax::Ticks(
                TimeTicks { 0: run_time },
            ))),
        },
        VarBind {
            name: ObjectIdentifier::new(&ARC_TRAP_OID).unwrap(), // Checked, valid arc
            value: VarBindValue::Value(ObjectSyntax::Simple(SimpleSyntax::ObjectId(oid))),
        },
    ];

    let pdu = Pdu {
        request_id,
        error_index: 0,
        error_status: 0,
        variable_bindings: vb,
    };

    let trap: Trap = Trap(pdu);
    v2c::Message::<Trap> {
        version: Integer::from(1),
        community: OctetString::from_slice(b"public"),
        data: trap,
    }
}

#[test]
// This also fails to decode as a v3 Message
fn test_loop_v2_trap() {
    let msg = rasn::ber::encode(&msg_v2_trap()).unwrap();
    agent_fixture(&msg, "4162".to_string());
}

fn v3_msg(request_id: i32, message_id: i32) -> v3::Message {
    let pdu = Pdu {
        request_id,
        error_index: 0,
        error_status: 0,
        variable_bindings: vec![],
    };
    let report = Report(pdu);
    let head = v3::HeaderData {
        flags: OctetString::from_static(b"\x00"),
        message_id: Integer::from(message_id),
        max_size: Integer::from(65000),
        security_model: Integer::from(3),
    };
    let scpd = v3::ScopedPdu {
        engine_id: ZB,
        name: ZB,
        data: v3::Pdus::Report(report),
    };
    let spd = v3::ScopedPduData::CleartextPdu(scpd);
    let run_time: isize = 10;
    let usm = v3::USMSecurityParameters {
        authoritative_engine_boots: Integer::from(0),
        authoritative_engine_id: ZB,
        authoritative_engine_time: Integer::from(run_time),
        user_name: ZB,
        authentication_parameters: ZB,
        privacy_parameters: ZB,
    };
    let mut message = v3::Message {
        version: Integer::from(3),
        global_data: head,
        scoped_data: spd,
        security_parameters: ZB,
    };
    _ = message.encode_security_parameters(rasn::Codec::Ber, &usm);
    message
}
#[test]
// Should decode, but not get processed?
fn test_loop_report() {
    let msg = rasn::ber::encode(&v3_msg(1, 1)).unwrap();
    agent_fixture(&msg, "4163".to_string());
}
