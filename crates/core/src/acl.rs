//! Linux POSIX ACL xattr v2 (little endian) and the API ACL share one policy.
use crate::{model::Acl, Error, Result};
use std::collections::BTreeMap;
pub const ACCESS: &str = "system.posix_acl_access";
pub const DEFAULT: &str = "system.posix_acl_default";
fn invalid() -> Error {
    Error::new(libc::EINVAL, "malformed POSIX ACL")
}
pub fn decode(bytes: &[u8], owner: u32, group: u32, previous_mode: u32) -> Result<Acl> {
    if bytes.len() < 28
        || bytes.len() > 4 + 1028 * 8
        || (bytes.len() - 4) % 8 != 0
        || bytes[..4] != 2u32.to_le_bytes()
    {
        return Err(invalid());
    }
    let mut users = BTreeMap::new();
    let mut groups = BTreeMap::new();
    let (mut owner_bits, mut group_bits, mut other_bits, mut mask) = (None, None, None, None);
    let mut order = None;
    for e in bytes[4..].chunks_exact(8) {
        let tag = u16::from_le_bytes([e[0], e[1]]);
        let perm = u16::from_le_bytes([e[2], e[3]]);
        let id = u32::from_le_bytes(e[4..8].try_into().map_err(|_| invalid())?);
        if perm > 7 {
            return Err(invalid());
        }
        let key = (tag, id);
        if order.is_some_and(|last| last >= key) {
            return Err(invalid());
        }
        order = Some(key);
        if matches!(tag, 1 | 4 | 16 | 32) && id != u32::MAX {
            return Err(invalid());
        }
        match tag {
            1 => owner_bits = Some(perm as u8),
            2 => {
                if id == u32::MAX {
                    return Err(invalid());
                }
                users.insert(id, perm as u8);
            }
            4 => group_bits = Some(perm as u8),
            8 => {
                if id == u32::MAX {
                    return Err(invalid());
                }
                groups.insert(id, perm as u8);
            }
            16 => mask = Some(perm as u8),
            32 => other_bits = Some(perm as u8),
            _ => return Err(invalid()),
        }
    }
    let user = owner_bits.ok_or_else(invalid)?;
    let grp = group_bits.ok_or_else(invalid)?;
    let other = other_bits.ok_or_else(invalid)?;
    if (!users.is_empty() || !groups.is_empty()) && mask.is_none() {
        return Err(invalid());
    }
    let mode = (previous_mode & 0o7000)
        | ((user as u32) << 6)
        | ((mask.unwrap_or(grp) as u32) << 3)
        | other as u32;
    Ok(Acl {
        owner,
        group,
        mode,
        users,
        groups,
        group_permissions: mask.map(|_| grp),
    })
}
pub fn encode(acl: &Acl) -> Vec<u8> {
    let mut b = 2u32.to_le_bytes().to_vec();
    fn entry(b: &mut Vec<u8>, tag: u16, perm: u8, id: u32) {
        b.extend(tag.to_le_bytes());
        b.extend((perm as u16).to_le_bytes());
        b.extend(id.to_le_bytes());
    }
    entry(&mut b, 1, ((acl.mode >> 6) & 7) as u8, u32::MAX);
    for (uid, p) in &acl.users {
        entry(&mut b, 2, *p, *uid);
    }
    entry(
        &mut b,
        4,
        acl.group_permissions.unwrap_or(((acl.mode >> 3) & 7) as u8),
        u32::MAX,
    );
    for (gid, p) in &acl.groups {
        entry(&mut b, 8, *p, *gid);
    }
    if acl.group_permissions.is_some() || !acl.users.is_empty() || !acl.groups.is_empty() {
        entry(&mut b, 16, ((acl.mode >> 3) & 7) as u8, u32::MAX);
    }
    entry(&mut b, 32, (acl.mode & 7) as u8, u32::MAX);
    b
}
pub fn inherit(default: &[u8], owner: u32, group: u32, mode: u32) -> Result<Acl> {
    let mut a = decode(default, owner, group, mode)?;
    let user = (a.mode >> 6) & ((mode >> 6) & 7);
    let groupbits = (a.mode >> 3) & ((mode >> 3) & 7);
    let other = a.mode & (mode & 7);
    a.mode = (mode & 0o7000) | (user << 6) | (groupbits << 3) | other;
    Ok(a)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Identity;
    #[test]
    fn known_three_entry_acl() {
        let b = [
            2, 0, 0, 0, 1, 0, 6, 0, 255, 255, 255, 255, 4, 0, 4, 0, 255, 255, 255, 255, 32, 0, 0,
            0, 255, 255, 255, 255,
        ];
        let a = decode(&b, 12, 34, 0).unwrap();
        assert_eq!(a.mode, 0o640);
        assert_eq!(encode(&a), b);
    }
    #[test]
    fn named_user_is_limited_by_mask() {
        let mut b = vec![2, 0, 0, 0];
        for (tag, perm, id) in [
            (1u16, 7u16, u32::MAX),
            (2, 7, 1000),
            (4, 7, u32::MAX),
            (16, 4, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            b.extend(tag.to_le_bytes());
            b.extend(perm.to_le_bytes());
            b.extend(id.to_le_bytes());
        }
        let a = decode(&b, 1, 2, 0).unwrap();
        let user = Identity {
            uid: 1000,
            gid: 3,
            groups: vec![],
        };
        assert!(a.check(&user, 4).is_ok());
        assert!(a.check(&user, 2).is_err());
        assert_eq!(encode(&a), b);
        let child = inherit(&b, 10, 20, 0o600).unwrap();
        assert_eq!(child.mode, 0o600);
        assert!(child.check(&user, 4).is_err());
    }
    #[test]
    fn malformed_acl_is_rejected_before_mutation() {
        assert!(decode(&[], 0, 0, 0).is_err());
        let mut bytes = vec![2, 0, 0, 0];
        bytes.extend([0; 24]);
        assert!(decode(&bytes, 0, 0, 0).is_err());
    }
}
