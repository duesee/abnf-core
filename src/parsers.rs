// Each module imports its own nom::character::satisfy. The streaming
// version also requires InputLength and Clone (already required by opt).
macro_rules! parsers {
    (extra: [$($extra:ident),*], relaxed: [$($relaxed:ident),*]) => {
        macro_rules! character_rule {
            ($name:ident, $predicate:ident, $doc:literal) => {
                #[doc = $doc]
                pub fn $name<I, E>(input: I) -> IResult<I, char, E>
                where
                    I: InputIter + Slice<RangeFrom<usize>> $(+ $extra)*,
                    <I as InputIter>::Item: AsChar,
                    E: ParseError<I>,
                {
                    satisfy($predicate)(input)
                }
            };
        }

        character_rule!(alpha, is_alpha, "ALPHA = %x41-5A / %x61-7A ; A-Z / a-z");

        character_rule!(bit, is_bit, "BIT = \"0\" / \"1\"");

        character_rule!(char, is_char, "CHAR = %x01-7F ; any 7-bit US-ASCII character, excluding NUL");

        character_rule!(cr, is_cr, "Carriage return\n\nCR = %x0D");

        /// Internet standard newline
        ///
        /// CRLF = CR LF
        ///
        /// Note: this variant will strictly expect "\r\n".
        /// Use [crlf_relaxed](fn.crlf_relaxed.html) to accept "\r\n" as well as only "\n".
        pub fn crlf<I, E>(input: I) -> IResult<I, (char, char), E>
        where
            I: InputIter + Slice<RangeFrom<usize>> $(+ $extra)*,
            <I as InputIter>::Item: AsChar,
            E: ParseError<I>,
        {
            pair(satisfy(is_cr), satisfy(is_lf))(input)
        }

        /// Newline, with and without "\r".
        pub fn crlf_relaxed<I, E>(input: I) -> IResult<I, (Option<char>, char), E>
        where
            I: InputIter + Slice<RangeFrom<usize>> + Clone $(+ $relaxed)*,
            <I as InputIter>::Item: AsChar,
            E: ParseError<I>,
        {
            pair(opt(satisfy(is_cr)), satisfy(is_lf))(input)
        }

        character_rule!(ctl, is_ctl, "CTL = %x00-1F / %x7F ; controls");

        character_rule!(digit, is_digit, "DIGIT = %x30-39 ; 0-9");

        character_rule!(dquote, is_dquote, "Double Quote\n\nDQUOTE = %x22");

        character_rule!(hexdig, is_hexdig, "HEXDIG = DIGIT / \"A\" / \"B\" / \"C\" / \"D\" / \"E\" / \"F\"");

        character_rule!(htab, is_htab, "Horizontal tab\n\nHTAB = %x09");

        character_rule!(lf, is_lf, "Linefeed\n\nLF = %x0A");

        /// Use of this linear-white-space rule permits lines containing only white
        /// space that are no longer legal in mail headers and have caused
        /// interoperability problems in other contexts.
        ///
        /// Do not use when defining mail headers and use with caution in other contexts.
        ///
        /// LWSP = *(WSP / CRLF WSP)
        pub fn lwsp<I, E>(input: I) -> IResult<I, I, E>
        where
            I: Clone
                + Offset
                + PartialEq
                + InputIter
                + Slice<RangeTo<usize>>
                + Slice<RangeFrom<usize>>
                + InputLength,
            <I as InputIter>::Item: AsChar,
            E: ParseError<I>,
        {
            // code as equivalent avoid branching LWSP = *([CRLF] WSP)
            recognize(many0_count(terminated(opt(crlf), wsp)))(input)
        }

        character_rule!(sp, is_sp, "SP = %x20");

        character_rule!(vchar, is_char, "VCHAR = %x21-7E ; visible (printing) characters");

        character_rule!(wsp, is_wsp, "WSP = SP / HTAB ; white space");
    };
}
