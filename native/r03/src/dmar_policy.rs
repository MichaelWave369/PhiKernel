//! Bounded dual-discovery DMAR policy. Input is the already checksum-validated
//! ACPI DMAR table. This reference accepts exactly one segment-zero DRHD;
//! explicit endpoint scopes must cover both requesters unless INCLUDE_ALL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unit {
    pub base: u64,
    pub include_all: bool,
    pub primary: bool,
    pub secondary: bool,
}
pub fn dual_unit(data: &[u8]) -> Option<Unit> {
    if data.len() < 48 || &data[..4] != b"DMAR"
        || u32::from_le_bytes(data[4..8].try_into().ok()?) as usize != data.len()
    { return None; }
    let mut at = 48;
    let mut result = None;
    for _ in 0..32 {
        if at == data.len() { return result; }
        let header = data.get(at..at.checked_add(4)?)?;
        let kind = u16::from_le_bytes(header[..2].try_into().ok()?);
        let n = u16::from_le_bytes(header[2..4].try_into().ok()?) as usize;
        if n < 4 { return None; }
        let end = at.checked_add(n)?;
        let unit = data.get(at..end)?;
        if kind == 0 {
            if n < 16 || result.is_some() || unit[6..8] != [0, 0] || unit[4] & !1 != 0 {
                return None;
            }
            let base = u64::from_le_bytes(unit[8..16].try_into().ok()?);
            if base == 0 || base & 4095 != 0 { return None; }
            let mut u = Unit { base, include_all: unit[4] & 1 != 0, primary: false, secondary: false };
            let mut scope = 16usize;
            while scope < n {
                let h = unit.get(scope..scope.checked_add(6)?)?;
                let len = h[1] as usize;
                if len < 6 || (len - 6) % 2 != 0 || h[2..4] != [0, 0] { return None; }
                let stop = scope.checked_add(len)?;
                let path = unit.get(scope..stop)?;
                if h[0] == 1 && len == 8 {
                    match &path[5..8] {
                        [0, 5, 0] => { if u.primary { return None; } u.primary = true; }
                        [0, 6, 0] => { if u.secondary { return None; } u.secondary = true; }
                        _ => {}
                    }
                }
                scope = stop;
            }
            if !u.include_all && !(u.primary && u.secondary) { return None; }
            result = Some(u);
        }
        at = end;
    }
    if at == data.len() { result } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(scopes: &[[u8; 8]], flags: u8) -> ([u8; 128], usize) {
        let mut a = [0; 128];
        let n = 64 + scopes.len() * 8;
        a[..4].copy_from_slice(b"DMAR");
        a[4..8].copy_from_slice(&(n as u32).to_le_bytes());
        a[50..52].copy_from_slice(&((n-48) as u16).to_le_bytes());
        a[52] = flags;
        a[56..64].copy_from_slice(&0xfed90000u64.to_le_bytes());
        for (i, scope) in scopes.iter().enumerate() {
            a[64+i*8..72+i*8].copy_from_slice(scope);
        }
        (a,n)
    }
    const A: [u8;8] = [1,8,0,0,0,0,5,0];
    const B: [u8;8] = [1,8,0,0,0,0,6,0];
    #[test]
    fn explicit_same_unit_or_include_all_are_accepted() {
        let (a,n) = fixture(&[A,B],0);
        assert_eq!(dual_unit(&a[..n]), Some(Unit { base: 0xfed90000, include_all:false, primary:true, secondary:true }));
        let (a,n) = fixture(&[],1);
        assert!(dual_unit(&a[..n]).unwrap().include_all);
    }
    #[test]
    fn incomplete_duplicate_wrong_segment_and_multiple_units_are_rejected() {
        for scopes in [&[A][..], &[B][..], &[A,A,B][..], &[A,[2,8,0,0,0,0,6,0]][..], &[A,[1,8,0,0,0,1,6,0]][..]] {
            let (a,n) = fixture(scopes,0);
            assert_eq!(dual_unit(&a[..n]),None);
        }
        let (mut a,n) = fixture(&[A,B],0);
        a[54]=1;
        assert_eq!(dual_unit(&a[..n]),None);
        a[54]=0;
        a[72+1]=7;
        assert_eq!(dual_unit(&a[..n]),None);
        let (mut a,n) = fixture(&[A,B],0);
        a.copy_within(48..64,n);
        a[n+2..n+4].copy_from_slice(&16u16.to_le_bytes());
        a[4..8].copy_from_slice(&((n+16) as u32).to_le_bytes());
        assert_eq!(dual_unit(&a[..n+16]),None);
    }
}
