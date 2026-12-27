//! ABNF Core Rules (RFC5234 B.1.)

use core::ops::{RangeFrom, RangeTo};

use nom::{
    character::streaming::satisfy,
    combinator::{opt, recognize},
    error::ParseError,
    multi::many0_count,
    sequence::{pair, terminated},
    AsChar, Err as OutCome, IResult, InputIter, InputLength, Needed, Offset, Slice,
};

use crate::{
    is_alpha, is_bit, is_char, is_cr, is_ctl, is_digit, is_dquote, is_hexdig, is_htab, is_lf,
    is_sp, is_wsp,
};

parsers!(extra: [InputLength, Clone], relaxed: [InputLength]);

/// OCTET = %x00-FF ; 8 bits of data
pub fn octet<E>(input: &[u8]) -> IResult<&[u8], u8, E>
where
    for<'a> E: ParseError<&'a [u8]>,
{
    match input.split_first() {
        None => Err(OutCome::Incomplete(Needed::new(1))),
        Some((&b, tail)) => Ok((tail, b)),
    }
}

#[cfg(test)]
mod tests {
    use nom::error::VerboseError;

    use super::*;

    #[test]
    fn test_cr() {
        assert!(cr::<_, VerboseError<_>>("\n").is_err());
        assert_eq!(cr::<_, VerboseError<_>>("\r"), Ok(("", '\r')));

        assert!(cr::<_, VerboseError<_>>(&b"\n"[..]).is_err());
        assert_eq!(cr::<_, VerboseError<_>>(&b"\r"[..]), Ok((&b""[..], '\r')));
    }
}
