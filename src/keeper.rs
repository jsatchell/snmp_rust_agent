//! Typing for handlers
//!
//! Module contains the OidKeep trait and three utility enums.
//!
use crate::usm::User;
use rasn::types::ObjectIdentifier;
use rasn_smi::v2::{ApplicationSyntax, ObjectSyntax, SimpleSyntax};
use rasn_snmp::v3::{VarBind, VarBindValue};
use std::hash::Hash;

// Constants for table row management
/* const ROW_STATUS_ACTIVE: Integer = Integer::Primitive(1);
const ROW_STATUS_NOT_IN_SERVICE: Integer = Integer::Primitive(2);
const ROW_STATUS_NOT_READY: Integer = Integer::Primitive(3);
const ROW_STATUS_CREATE_AND_GO: Integer = Integer::Primitive(4);
const ROW_STATUS_CREATE_AND_WAIT: Integer = Integer::Primitive(5);
const ROW_STATUS_DELETE: Integer = Integer::Primitive(6); */

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum OidErr {
    OutOfRange,
    WrongType,
    NoSuchInstance,
    NoSuchName,
    NoAccess,
    NotWritable,
    GenErr,
    CommitFail,
    UndoFail,
}

/// Defines the five levels of access to a scalar or table column.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Access {
    NoAccess,
    NotificationOnly,
    ReadOnly,
    ReadWrite,
    ReadCreate,
}

/// Defines what types are allowed for scalar or table column
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum OType {
    Integer,
    RowStatus,
    TestAndIncr,
    String,
    ObjectId,
    Address,
    Unsigned,
    Arbitrary,
    Counter,
    BigCounter,
    Ticks,
}

/// Return true if the type of val is consistent with the enum OType.
///
/// Not a one to one mapping, as there are some distinct integer cases with distinct
/// semantics which the Enum seperates.
pub fn check_type(otype: OType, val: &ObjectSyntax) -> bool {
    match val {
        ObjectSyntax::Simple(SimpleSyntax::Integer(_)) => {
            otype == OType::Integer || otype == OType::RowStatus || otype == OType::TestAndIncr
        }
        ObjectSyntax::Simple(SimpleSyntax::String(_)) => otype == OType::String,
        ObjectSyntax::Simple(SimpleSyntax::ObjectId(_)) => otype == OType::ObjectId,
        ObjectSyntax::ApplicationWide(ApplicationSyntax::Address(_)) => otype == OType::Address,
        ObjectSyntax::ApplicationWide(ApplicationSyntax::Unsigned(_)) => otype == OType::Unsigned,
        ObjectSyntax::ApplicationWide(ApplicationSyntax::Arbitrary(_)) => otype == OType::Arbitrary,
        ObjectSyntax::ApplicationWide(ApplicationSyntax::Counter(_)) => otype == OType::Counter,
        ObjectSyntax::ApplicationWide(ApplicationSyntax::BigCounter(_)) => {
            otype == OType::BigCounter
        }
        ObjectSyntax::ApplicationWide(ApplicationSyntax::Ticks(_)) => otype == OType::Ticks,
    }
}

/// Trait for handlers
///
/// Sample memory based implementations are in table.rs and scalar.rs.
pub trait OidKeeper {
    /// Return true if trait object handles a scalar.
    ///
    /// SNMP has different semantics for scalars and conceptual tables.
    fn is_scalar(&self, oid: ObjectIdentifier) -> bool;

    /// Implement to support the Get PDU
    fn get(&self, oid: ObjectIdentifier) -> Result<VarBindValue, OidErr>;

    /// Implement to support GetNext PDU - also used in GetBulk
    fn get_next(&self, oid: ObjectIdentifier) -> Result<VarBind, OidErr>;

    /// Return the access for the given Oid
    fn access(&self, oid: ObjectIdentifier) -> Access;

    /// Row for given index.
    ///
    /// Default impl used by scalars always returns an OidError
    fn lookup_row(&self, _idx: &[u32]) -> Result<Vec<ObjectSyntax>, OidErr> {
        Err(OidErr::NoSuchInstance)
    }

    /// Return vector of foreign tables.
    ///
    /// Default implementation return empty vector, appropriate for scalars and
    /// the majority of tables that do not use foreign indices or augmentation.
    fn ref_tables(&self) -> Vec<ObjectIdentifier> {
        vec![]
    }

    /// Start a set transaction.
    /// 
    /// If we know that at set operation can never succeed, for example if the
    /// entity is not writable, or resources are not available, return an error.
    /// 
    /// This will terminate the transaction early, without set being called on
    /// any entities.
    fn begin_transaction(&mut self) -> Result<(), OidErr>;

    /// Set a value as pending, if permitted
    /// Transaction must be active!
    /// 
    /// If you return an error, the transaction will be rolled back. 
    /// 
    /// If possible, try to make sure that commit will succeed if called, but rollback
    /// will return the entity to its initial state. This may involve allocating resources
    /// and perhaps even writing to them, ready for an atomic change later.
    fn set(
        &mut self,
        oid: ObjectIdentifier,
        value: VarBindValue,
        user: &User,
        ref_tables: Vec<Box<dyn OidKeeper>>,
    ) -> Result<VarBindValue, OidErr>;

    /// Commit the transaction. 
    /// 
    /// Errors here are unfortunate but possible, for example hardware might fail.
    /// 
    /// If an error is detected, please try to clean up shut the transaction down. Rollback
    /// will not be called.
    fn commit(&mut self, user: &User) -> Result<(), OidErr>;

    /// Rollback the transaction. 
    /// 
    /// This can happen straight after begin_transaction() or after set().
    fn rollback(&mut self) -> Result<(), OidErr>;

    /// Is table empty? Always return false for scalars in default impl
    fn is_empty(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::*;
    use rasn::types::OctetString;
    use rasn_smi::v1::ToOpaque;
    use rasn_smi::v2::{ApplicationSyntax, ObjectSyntax};

    #[test]
    fn test_check_otype_int() {
        let val = simple_from_int(21);
        assert!(check_type(OType::Integer, &val));
        assert!(check_type(OType::TestAndIncr, &val));
        assert!(check_type(OType::RowStatus, &val));
        assert!(!check_type(OType::String, &val));
        assert!(!check_type(OType::ObjectId, &val));
        assert!(!check_type(OType::Counter, &val));
        assert!(!check_type(OType::BigCounter, &val));
        assert!(!check_type(OType::Ticks, &val));
        assert!(!check_type(OType::Address, &val));
        assert!(!check_type(OType::Unsigned, &val));
        assert!(!check_type(OType::Arbitrary, &val));
    }

    #[test]
    fn test_check_otype_str() {
        let val = simple_from_str(b"test");
        assert!(!check_type(OType::Integer, &val));
        assert!(!check_type(OType::TestAndIncr, &val));
        assert!(!check_type(OType::RowStatus, &val));
        assert!(check_type(OType::String, &val));
        assert!(!check_type(OType::ObjectId, &val));
        assert!(!check_type(OType::Counter, &val));
        assert!(!check_type(OType::BigCounter, &val));
        assert!(!check_type(OType::Ticks, &val));
        assert!(!check_type(OType::Address, &val));
        assert!(!check_type(OType::Unsigned, &val));
        assert!(!check_type(OType::Arbitrary, &val));
    }
    #[test]
    fn test_check_otype_objid() {
        let val = simple_from_vec(&[0, 1, 2]);
        assert!(!check_type(OType::Integer, &val));
        assert!(!check_type(OType::TestAndIncr, &val));
        assert!(!check_type(OType::RowStatus, &val));
        assert!(!check_type(OType::String, &val));
        assert!(check_type(OType::ObjectId, &val));
        assert!(!check_type(OType::Counter, &val));
        assert!(!check_type(OType::BigCounter, &val));
        assert!(!check_type(OType::Ticks, &val));
        assert!(!check_type(OType::Address, &val));
        assert!(!check_type(OType::Unsigned, &val));
        assert!(!check_type(OType::Arbitrary, &val));
    }

    #[test]
    fn test_check_otype_counter() {
        let val = counter_from_int(42);
        assert!(!check_type(OType::Integer, &val));
        assert!(!check_type(OType::TestAndIncr, &val));
        assert!(!check_type(OType::RowStatus, &val));
        assert!(!check_type(OType::String, &val));
        assert!(!check_type(OType::ObjectId, &val));
        assert!(check_type(OType::Counter, &val));
        assert!(!check_type(OType::BigCounter, &val));
        assert!(!check_type(OType::Ticks, &val));
        assert!(!check_type(OType::Address, &val));
        assert!(!check_type(OType::Unsigned, &val));
        assert!(!check_type(OType::Arbitrary, &val));
    }

    #[test]
    fn test_check_otype_big() {
        let val = big_counter_from_int(42);
        assert!(!check_type(OType::Integer, &val));
        assert!(!check_type(OType::TestAndIncr, &val));
        assert!(!check_type(OType::RowStatus, &val));
        assert!(!check_type(OType::String, &val));
        assert!(!check_type(OType::ObjectId, &val));
        assert!(!check_type(OType::Counter, &val));
        assert!(check_type(OType::BigCounter, &val));
        assert!(!check_type(OType::Ticks, &val));
        assert!(!check_type(OType::Address, &val));
        assert!(!check_type(OType::Unsigned, &val));
        assert!(!check_type(OType::Arbitrary, &val));
    }
    #[test]
    fn test_check_otype_ticks() {
        let val = ticks_from_int(21);
        assert!(!check_type(OType::Integer, &val));
        assert!(!check_type(OType::TestAndIncr, &val));
        assert!(!check_type(OType::RowStatus, &val));
        assert!(!check_type(OType::String, &val));
        assert!(!check_type(OType::ObjectId, &val));
        assert!(!check_type(OType::Counter, &val));
        assert!(!check_type(OType::BigCounter, &val));
        assert!(check_type(OType::Ticks, &val));
        assert!(!check_type(OType::Address, &val));
        assert!(!check_type(OType::Unsigned, &val));
        assert!(!check_type(OType::Arbitrary, &val));
    }

    #[test]
    fn test_check_otype_addr() {
        let val = address_from_vec([0, 0, 0, 0]);
        assert!(!check_type(OType::Integer, &val));
        assert!(!check_type(OType::TestAndIncr, &val));
        assert!(!check_type(OType::RowStatus, &val));
        assert!(!check_type(OType::String, &val));
        assert!(!check_type(OType::ObjectId, &val));
        assert!(!check_type(OType::Counter, &val));
        assert!(!check_type(OType::BigCounter, &val));
        assert!(!check_type(OType::Ticks, &val));
        assert!(check_type(OType::Address, &val));
        assert!(!check_type(OType::Unsigned, &val));
        assert!(!check_type(OType::Arbitrary, &val));
    }
    #[test]
    fn test_check_otype_unsigned() {
        let val = unsigned_from_value(73);
        assert!(!check_type(OType::Integer, &val));
        assert!(!check_type(OType::TestAndIncr, &val));
        assert!(!check_type(OType::RowStatus, &val));
        assert!(!check_type(OType::String, &val));
        assert!(!check_type(OType::ObjectId, &val));
        assert!(!check_type(OType::Counter, &val));
        assert!(!check_type(OType::BigCounter, &val));
        assert!(!check_type(OType::Ticks, &val));
        assert!(!check_type(OType::Arbitrary, &val));
        assert!(!check_type(OType::Address, &val));
        assert!(check_type(OType::Unsigned, &val));
    }

    #[test]
    fn test_check_otype_arbitrary() {
        let val = ObjectSyntax::ApplicationWide(ApplicationSyntax::Arbitrary(
            OctetString::from_static(b"test").to_opaque().unwrap(),
        ));
        assert!(check_type(OType::Arbitrary, &val));
        assert!(!check_type(OType::Integer, &val));
        assert!(!check_type(OType::TestAndIncr, &val));
        assert!(!check_type(OType::RowStatus, &val));
        assert!(!check_type(OType::String, &val));
        assert!(!check_type(OType::ObjectId, &val));
        assert!(!check_type(OType::Counter, &val));
        assert!(!check_type(OType::BigCounter, &val));
        assert!(!check_type(OType::Ticks, &val));
        assert!(!check_type(OType::Address, &val));
        assert!(!check_type(OType::Unsigned, &val));
    }
}
