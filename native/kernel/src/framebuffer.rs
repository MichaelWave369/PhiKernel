//! Bounded, pure framebuffer layout and challenge raster. No firmware calls.
pub const APERTURE: u64 = 16 * 1024 * 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout { pub base: u64, pub width: u32, pub height: u32, pub stride: u32, pub bytes: u64, pub pixel_format: u32 }
impl Layout {
    pub fn valid(self) -> bool {
        self.base >= 0x8000_0000 && self.base % APERTURE == 0
            && self.base.checked_add(APERTURE).is_some_and(|end| end <= 1u64 << 32)
            && (640..=1920).contains(&self.width) && (480..=1200).contains(&self.height)
            && self.stride >= self.width && self.stride <= 2048
            && self.bytes <= APERTURE && self.bytes >= u64::from(self.stride)*u64::from(self.height)*4
            && self.pixel_format <= 1
    }
    pub fn offset(self, x: u32, y: u32) -> Option<usize> {
        if !self.valid() || x >= self.width || y >= self.height { return None; }
        Some(((u64::from(y)*u64::from(self.stride)+u64::from(x))*4) as usize)
    }
    pub fn encode(self, rgb: u32) -> u32 {
        if self.pixel_format == 1 { rgb } else { ((rgb & 0xff)<<16) | (rgb & 0xff00) | ((rgb>>16)&0xff) }
    }
}
pub fn valid_nonce(nonce: &[u8]) -> bool {
    nonce.len() == 32 && nonce.iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}
/// Native diagnostic shell: geometric panels, phi emblem and 128-bit challenge.
pub fn rgb(x: u32, y: u32, width: u32, height: u32, nonce: &[u8]) -> u32 {
    if y < 48 { return if x < 112 { 0x36bca0 } else { 0x172b3d }; }
    if y >= height-36 { return 0x172b3d; }
    if x < 128 {
        if x >= 16 && x < 112 && (y-64).wrapping_rem(48) < 30 && y >= 64 && y < 256 { return 0x28495b; }
        return 0x122330;
    }
    if x >= 144 && x < 144+32*12 && y >= 112 && y < 112+4*12 {
        let col = (x-144)/12; let bit = (y-112)/12;
        let b = nonce[col as usize];
        let nibble = if b <= b'9' { b-b'0' } else { b-b'a'+10 };
        return if (x-144)%12 >= 10 || (y-112)%12 >= 10 { 0x10202d }
            else if nibble & (1<<bit) != 0 { 0x67e8bd } else { 0x314b60 };
    }
    let cx = width/2+48; let cy = height/2+30;
    let dx = x.abs_diff(cx); let dy = y.abs_diff(cy);
    let distance = dx*dx+dy*dy;
    if (48*48..=58*58).contains(&distance) || (dx<=6 && dy<=79) { return 0x36bca0; }
    if x >= 144 && x < width-16 && y >= 72 && y < height-52 { 0x1c3445 } else { 0x10202d }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout_and_challenge_are_bounded() {
        let l=Layout {base:0x8000_0000,width:640,height:480,stride:672,bytes:16*1024*1024,pixel_format:1};
        assert!(l.valid()); assert_eq!(l.offset(639,479),Some((479*672+639)*4));
        assert_eq!(l.offset(640,0),None); assert_eq!(l.offset(0,480),None);
        for bad in [Layout{base:0x100000,..l},Layout{base:u64::MAX,..l},Layout{stride:639,..l},Layout{bytes:1,..l},Layout{pixel_format:2,..l},Layout{width:0,..l}] { assert!(!bad.valid()); }
        assert_eq!(l.encode(0x123456),0x123456);
        assert_eq!(Layout{pixel_format:0,..l}.encode(0x123456),0x563412);
        let a=b"00000000000000000000000000000000"; let b=b"10000000000000000000000000000000";
        assert!(valid_nonce(a)); assert!(!valid_nonce(b"bad"));
        assert_ne!(rgb(145,113,640,480,a),rgb(145,113,640,480,b));
        assert_eq!(rgb(157,113,640,480,a),rgb(157,113,640,480,b));
    }
}
