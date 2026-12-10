//! RTC/CMOS pure decoding (BCD + register layout).
//!
//! The physical port I/O lives in `rilu-murky` (VM-gated, E6-adjacent);
//! everything that can be wrong by arithmetic lives here and is
//! host-tested: BCD validation, 12/24-hour conversion, weekday math.

/// Decode one BCD byte (each nibble 0–9).
#[must_use]
#[allow(clippy::arithmetic_side_effects)] // nibbles already range-checked <= 9
pub const fn decode_bcd(byte: u8) -> Option<u8> {
    let hi = byte >> 4;
    let lo = byte & 0x0f;
    if hi > 9 || lo > 9 {
        return None;
    }
    Some(hi * 10 + lo)
}

/// Encode a value 0–99 as BCD.
#[must_use]
#[allow(clippy::arithmetic_side_effects)] // value <= 99 checked above
#[allow(clippy::integer_division)]
#[allow(clippy::modulo_arithmetic)]
pub const fn encode_bcd(value: u8) -> Option<u8> {
    if value > 99 {
        return None;
    }
    Some(((value / 10) << 4) | (value % 10))
}

/// Decoded CMOS clock reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CmosTime {
    /// Seconds 0–59.
    pub sec: u8,
    /// Minutes 0–59.
    pub min: u8,
    /// Hour in 24-hour form 0–23.
    pub hour24: u8,
    /// Day of month 1–31.
    pub day: u8,
    /// Month 1–12.
    pub month: u8,
    /// Two-digit year (century applied by caller when known).
    pub year2: u8,
    /// Weekday 1–7 (Sunday = 1, as CMOS register 6).
    pub weekday: u8,
}

/// Decode the seven CMOS time registers (already read from ports
/// 0x70/0x71 in order sec,min,hour,day,month,year,weekday).
/// `hour_is_12h` + `pm` come from register B bits handled by the caller.
#[must_use]
#[allow(clippy::arithmetic_side_effects)] // hour12 <= 12 checked before +12
pub fn decode_registers(regs: [u8; 7], hour_is_12h: bool, pm: bool) -> Option<CmosTime> {
    let sec = decode_bcd(*regs.first()?)?;
    let min = decode_bcd(*regs.get(1)?)?;
    let raw_hour = decode_bcd(*regs.get(2)?)?;
    let day = decode_bcd(*regs.get(3)?)?;
    let month = decode_bcd(*regs.get(4)?)?;
    let year2 = decode_bcd(*regs.get(5)?)?;
    let weekday = decode_bcd(*regs.get(6)?)?;
    if sec > 59
        || min > 59
        || day == 0
        || day > 31
        || !(1..=12).contains(&month)
        || weekday == 0
        || weekday > 7
    {
        return None;
    }
    let hour24 = if hour_is_12h {
        if raw_hour == 0 || raw_hour > 12 {
            return None;
        }
        match (raw_hour, pm) {
            (12, false) => 0,
            (12, true) => 12,
            (h, false) => h,
            (h, true) => h + 12,
        }
    } else {
        if raw_hour > 23 {
            return None;
        }
        raw_hour
    };
    Some(CmosTime {
        sec,
        min,
        hour24,
        day,
        month,
        year2,
        weekday,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]
    use super::*;

    #[test]
    fn bcd_round_trips_and_rejects() {
        assert_eq!(decode_bcd(0x59), Some(59));
        assert_eq!(decode_bcd(0x1a), None);
        assert_eq!(encode_bcd(42), Some(0x42));
        assert_eq!(encode_bcd(100), None);
    }

    #[test]
    fn decodes_24h_registers() {
        // 12:34:56, day 25, month 12, year 26, weekday 5 (Thursday-ish raw)
        let regs = [0x56, 0x34, 0x12, 0x25, 0x12, 0x26, 0x05];
        let t = decode_registers(regs, false, false).expect("valid");
        assert_eq!((t.hour24, t.min, t.sec), (12, 34, 56));
        assert_eq!((t.day, t.month, t.year2), (25, 12, 26));
    }

    #[test]
    fn decodes_12h_with_pm() {
        let regs = [0x00, 0x00, 0x07, 0x01, 0x01, 0x26, 0x01];
        let t = decode_registers(regs, true, true).expect("valid");
        assert_eq!(t.hour24, 19);
        let midnight = decode_registers(regs, true, false).expect("valid");
        assert_eq!(midnight.hour24, 7);
    }

    #[test]
    fn rejects_out_of_range_fields() {
        let regs = [0x60, 0x00, 0x00, 0x01, 0x01, 0x26, 0x01]; // sec=60 BCD 0x60
        assert!(decode_registers(regs, false, false).is_none());
        let regs2 = [0x00, 0x00, 0x24, 0x01, 0x01, 0x26, 0x01]; // hour 24 in 24h
        assert!(decode_registers(regs2, false, false).is_none());
    }
}
