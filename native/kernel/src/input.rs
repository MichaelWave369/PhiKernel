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

/// Standard three-byte PS/2 relative packet. The reference admits only
/// non-overflowing small deltas and the left button; no silent truncation.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct MousePacket {pub dx:i32,pub dy:i32,pub down:bool}
impl MousePacket {
    pub fn decode(raw:[u8;3])->Result<Self,InputError>{
        let [flags,x,y]=raw;
        if flags&0x08==0 || flags&0xc6!=0{return Err(InputError::Unsupported);}
        let dx=i32::from(x)-if flags&0x10!=0{256}else{0};
        let dy=i32::from(y)-if flags&0x20!=0{256}else{0};
        if !(-127..=127).contains(&dx)||!(-127..=127).contains(&dy){return Err(InputError::Overflow);}
        Ok(Self{dx,dy:-dy,down:flags&1!=0})
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Pointer {pub x:u32,pub y:u32,pub down:bool,pub clicks:u32}
impl Pointer {
    pub fn advance(self,p:MousePacket,w:u32,h:u32)->Option<Self>{
        if w<640||h<480||w>1920||h>1200||self.x<8||self.x>w-9||self.y<56||self.y>h-45{return None;}
        Some(Self{x:(self.x as i32+p.dx).clamp(8,w as i32-9) as u32,
            y:(self.y as i32+p.dy).clamp(56,h as i32-45) as u32,
            down:p.down,clicks:self.clicks.checked_add(u32::from(self.down&&!p.down))?})
    }
}
#[cfg(test)]
mod pointer_tests {
    use super::*;
    #[test]
    fn signed_packets_edges_and_clicks(){
        assert_eq!(MousePacket::decode([0x38,250,249]),Ok(MousePacket{dx:-6,dy:7,down:false}));
        for raw in [[0,1,1],[0x48,0,0],[0x0a,0,0],[0x18,0,0],[0x08,128,0]]{
            assert!(MousePacket::decode(raw).is_err());
        }
        let p=Pointer{x:8,y:56,down:false,clicks:0};
        let pressed=p.advance(MousePacket{dx:-10,dy:-10,down:true},640,480).unwrap();
        assert_eq!((pressed.x,pressed.y,pressed.down,pressed.clicks),(8,56,true,0));
        let released=pressed.advance(MousePacket{dx:6,dy:7,down:false},640,480).unwrap();
        assert_eq!((released.x,released.y,released.down,released.clicks),(14,63,false,1));
        assert_eq!(released.advance(MousePacket{dx:0,dy:0,down:false},640,480).unwrap().clicks,1);
    }
}
