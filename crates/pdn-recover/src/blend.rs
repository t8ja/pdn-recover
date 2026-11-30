//! Paint.NET 14-mode blend mode definitions, normalization, and OpenRaster mapping.

use serde::{Deserialize, Serialize};
use std::fmt;

/// All 14 Paint.NET layer blend modes in exact `PaintDotNet.LayerBlendMode` enum order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum BlendMode {
    Normal = 0,
    Multiply = 1,
    Additive = 2,
    ColorBurn = 3,
    ColorDodge = 4,
    Reflect = 5,
    Glow = 6,
    Overlay = 7,
    Difference = 8,
    Negation = 9,
    Lighten = 10,
    Darken = 11,
    Screen = 12,
    Xor = 13,
}

impl BlendMode {
    pub const ALL: [BlendMode; 14] = [
        BlendMode::Normal,
        BlendMode::Multiply,
        BlendMode::Additive,
        BlendMode::ColorBurn,
        BlendMode::ColorDodge,
        BlendMode::Reflect,
        BlendMode::Glow,
        BlendMode::Overlay,
        BlendMode::Difference,
        BlendMode::Negation,
        BlendMode::Lighten,
        BlendMode::Darken,
        BlendMode::Screen,
        BlendMode::Xor,
    ];

    pub fn from_enum_i32(v: i32) -> Option<Self> {
        match v {
            0 => Some(Self::Normal),
            1 => Some(Self::Multiply),
            2 => Some(Self::Additive),
            3 => Some(Self::ColorBurn),
            4 => Some(Self::ColorDodge),
            5 => Some(Self::Reflect),
            6 => Some(Self::Glow),
            7 => Some(Self::Overlay),
            8 => Some(Self::Difference),
            9 => Some(Self::Negation),
            10 => Some(Self::Lighten),
            11 => Some(Self::Darken),
            12 => Some(Self::Screen),
            13 => Some(Self::Xor),
            _ => None,
        }
    }

    pub fn as_i32(self) -> i32 {
        self as u8 as i32
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::Multiply => "Multiply",
            Self::Additive => "Additive",
            Self::ColorBurn => "ColorBurn",
            Self::ColorDodge => "ColorDodge",
            Self::Reflect => "Reflect",
            Self::Glow => "Glow",
            Self::Overlay => "Overlay",
            Self::Difference => "Difference",
            Self::Negation => "Negation",
            Self::Lighten => "Lighten",
            Self::Darken => "Darken",
            Self::Screen => "Screen",
            Self::Xor => "Xor",
        }
    }

    /// Normalize a class name, enum string, or `UserBlendOps+<Mode>BlendOp` string.
    pub fn from_name_str(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        // Check for `<Name>BlendOp` suffix/substring (rfind avoids matching `UserBlendOps+`)
        if let Some(idx) = s.rfind("BlendOp") {
            let prefix = &s[..idx];
            let token = prefix
                .rsplit(|c: char| !c.is_ascii_alphabetic())
                .next()
                .unwrap_or("");
            if !token.is_empty() {
                for mode in Self::ALL {
                    if mode.as_str().eq_ignore_ascii_case(token) {
                        return Some(mode);
                    }
                }
            }
        }
        // Check exact or dotted suffix match
        let lower = s.to_ascii_lowercase();
        for mode in Self::ALL {
            let m_low = mode.as_str().to_ascii_lowercase();
            if lower == m_low || lower.ends_with(&format!(".{m_low}")) {
                return Some(mode);
            }
        }
        None
    }

    /// OpenRaster 0.0.3 `composite-op` mapping.
    pub fn to_ora_composite(self) -> &'static str {
        match self {
            Self::Normal => "svg:src-over",
            Self::Multiply => "svg:multiply",
            Self::Additive => "svg:plus",
            Self::ColorBurn => "svg:color-burn",
            Self::ColorDodge => "svg:color-dodge",
            Self::Overlay => "svg:overlay",
            Self::Difference => "svg:difference",
            Self::Lighten => "svg:lighten",
            Self::Darken => "svg:darken",
            Self::Screen => "svg:screen",
            Self::Reflect => "svg:color-dodge",
            Self::Glow => "svg:hard-light",
            Self::Negation => "svg:difference",
            Self::Xor => "svg:difference",
        }
    }

    /// True if OpenRaster 0.0.3 has no exact native equivalent for this Paint.NET blend mode.
    pub fn is_ora_unsupported(self) -> bool {
        matches!(
            self,
            Self::Reflect | Self::Glow | Self::Negation | Self::Xor
        )
    }
}

impl fmt::Display for BlendMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_blend_mode_normalization() {
        assert_eq!(
            BlendMode::from_name_str("PaintDotNet.UserBlendOps+MultiplyBlendOp"),
            Some(BlendMode::Multiply)
        );
        assert_eq!(
            BlendMode::from_name_str("PaintDotNet.UserBlendOps+ColorDodgeBlendOp"),
            Some(BlendMode::ColorDodge)
        );
        assert_eq!(
            BlendMode::from_name_str("PaintDotNet.LayerBlendMode.Overlay"),
            Some(BlendMode::Overlay)
        );
        assert_eq!(BlendMode::from_enum_i32(7), Some(BlendMode::Overlay));
        assert_eq!(BlendMode::from_enum_i32(99), None);
    }
}
