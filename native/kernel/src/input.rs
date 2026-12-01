//! Pure bounded translated scan-code pair decoder and digit glyphs.
pub const GLYPHS:[u16;10]=[0x7b6f,0x2492,0x73e7,0x73cf,0x5bc9,0x79cf,0x79ef,0x7249,0x7bef,0x7bcf];
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum InputError { Unsupported, Sequence, Overflow }
pub struct Decoder { pending:Option<u8>, count:u8 }
impl Decoder {
    pub const fn new()->Self {Self{pending:None,count:0}}
    pub fn push(&mut self,scan:u8)->Result<Option<(u8,u8,u8)>,InputError> {
        if self.count>=6 {return Err(InputError::Overflow);}
        if let Some(make)=self.pending {
            if scan!=make|0x80 {return Err(InputError::Sequence);}
            self.pending=None; self.count+=1;
            Ok(Some((make,scan,if make==0x0b {0}else{make-1})))
        } else {
            if !(0x02..=0x0b).contains(&scan) {return Err(InputError::Unsupported);}
            self.pending=Some(scan); Ok(None)
        }
    }
}
pub fn glyph_pixel(digit:u8,x:u32,y:u32)->bool {
    x<3 && y<5 && digit<10 && GLYPHS[digit as usize] & (1<<(14-(y*3+x))) !=0
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paired_digits_reject_unsupported_and_overflow() {
        let mut d=Decoder::new();
        assert_eq!(d.push(0x82),Err(InputError::Unsupported));
        assert_eq!(d.push(2),Ok(None)); assert_eq!(d.push(3),Err(InputError::Sequence));
        assert_eq!(d.push(0x82),Ok(Some((2,0x82,1))));
        for _ in 0..5 {assert_eq!(d.push(0x0b),Ok(None));assert_eq!(d.push(0x8b),Ok(Some((0x0b,0x8b,0))));}
        assert_eq!(d.push(2),Err(InputError::Overflow));
        assert!(glyph_pixel(0,0,0)); assert!(!glyph_pixel(0,1,1)); assert!(!glyph_pixel(10,0,0));
    }
}
