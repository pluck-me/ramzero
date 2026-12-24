use std::fmt;

/// Unified error type for MemReduct core operations.
#[derive(Debug)]
pub enum MemError {
    /// Native NT API call returned a non-success NTSTATUS code.
    NtStatus {
        operation: &'static str,
        status: i32,
        hint: Option<&'static str>,
    },
    /// Win32 API call failed with GetLastError().
    Win32 {
        operation: &'static str,
        code: u32,
    },
    /// Operation requires administrator elevation or specific privileges.
    InsufficientPrivileges {
        operation: &'static str,
        required: &'static str,
    },
    /// Feature requires a newer Windows version.
    UnsupportedOs {
        feature: &'static str,
        min_version: &'static str,
    },
    /// A cleanup ran, but none of its steps succeeded. `first` describes the first failure.
    CleanFailed { failed: usize, first: String },
    /// A trim tried to trim processes, but Windows refused all of them.
    TrimFailed { failed: usize, first: String },
    /// Two daemons would clean twice, so a session has only one.
    DaemonRunning,
    /// Configuration or I/O error.
    Io(std::io::Error),
    /// Serialization or parsing error.
    Parse(String),
    /// Invalid user argument or configuration value.
    InvalidInput(String),
}

impl MemError {
    #[inline]
    pub fn nt(operation: &'static str, status: i32) -> Self {
        let hint = match status as u32 {
            0xC000_0061 => Some(
                "Requires Administrator privileges (SeProfileSingleProcessPrivilege / SeIncreaseQuotaPrivilege).",
            ),
            0xC000_0022 => {
                Some("Access denied — try running in an elevated Administrator terminal.")
            }
            0xC000_0002 | 0xC000_0003 => {
                Some("Not supported on this Windows build or kernel configuration.")
            }
            0xC000_0004 => Some("Structure size mismatch with kernel API."),
            _ => None,
        };
        Self::NtStatus {
            operation,
            status,
            hint,
        }
    }

    #[inline]
    pub fn nt_status_name(status: i32) -> &'static str {
        match status as u32 {
            0x0000_0000 => "STATUS_SUCCESS",
            0xC000_0001 => "STATUS_UNSUCCESSFUL",
            0xC000_0002 => "STATUS_NOT_IMPLEMENTED",
            0xC000_0003 => "STATUS_INVALID_INFO_CLASS",
            0xC000_0004 => "STATUS_INFO_LENGTH_MISMATCH",
            0xC000_000D => "STATUS_INVALID_PARAMETER",
            0xC000_0022 => "STATUS_ACCESS_DENIED",
            0xC000_0023 => "STATUS_BUFFER_TOO_SMALL",
            0xC000_0061 => "STATUS_PRIVILEGE_NOT_HELD",
            0xC000_009A => "STATUS_INSUFFICIENT_RESOURCES",
            0xC000_00BB => "STATUS_NOT_SUPPORTED",
            _ => "NTSTATUS_UNKNOWN",
        }
    }
}

impl fmt::Display for MemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NtStatus {
                operation,
                status,
                hint,
            } => {
                let name = Self::nt_status_name(*status);
                let code = *status as u32;
                write!(f, "{operation} failed: {name} (0x{code:08X})")?;
                if let Some(h) = hint {
                    write!(f, " — {h}")?;
                }
                Ok(())
            }
            Self::Win32 { operation, code } => {
                write!(f, "{operation} failed with Win32 error {code} (0x{code:08X})")
            }
            Self::InsufficientPrivileges {
                operation,
                required,
            } => write!(f, "{operation} requires {required} (run as Administrator)"),
            Self::UnsupportedOs {
                feature,
                min_version,
            } => write!(f, "{feature} requires {min_version}"),
            Self::CleanFailed { failed, first } => {
                write!(f, "no cleanup step succeeded ({failed} failed), first: {first}")
            }
            Self::DaemonRunning => f.write_str(
                "a RamZero daemon is already running (stop it with `ramzero daemon --stop`)",
            ),
            Self::TrimFailed { failed, first } => {
                write!(f, "no process could be trimmed ({failed} failed), first: {first}")
            }
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Parse(msg) => write!(f, "Parse error: {msg}"),
            Self::InvalidInput(msg) => write!(f, "Invalid input: {msg}"),
        }
    }
}

impl std::error::Error for MemError {
    #[inline]
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for MemError {
    #[inline]
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, MemError>;

#[cfg(test)]
mod tests {
    use super::MemError;
    use std::error::Error;

    #[test]
    fn nt_status_names_and_hints() {
        assert_eq!(MemError::nt_status_name(0), "STATUS_SUCCESS");
        assert_eq!(
            MemError::nt_status_name(0xC000_0061_u32 as i32),
            "STATUS_PRIVILEGE_NOT_HELD"
        );
        assert_eq!(
            MemError::nt_status_name(0xC000_0022_u32 as i32),
            "STATUS_ACCESS_DENIED"
        );
        assert_eq!(
            MemError::nt_status_name(0xC000_00BB_u32 as i32),
            "STATUS_NOT_SUPPORTED"
        );
        assert_eq!(
            MemError::nt_status_name(0xDEAD_BEEF_u32 as i32),
            "NTSTATUS_UNKNOWN"
        );

        let priv_err = MemError::nt("NtSetSystemInformation", 0xC000_0061_u32 as i32);
        let msg = priv_err.to_string();
        assert!(msg.contains("STATUS_PRIVILEGE_NOT_HELD"));
        assert!(msg.contains("0xC0000061"));
        assert!(msg.contains("Administrator"));

        let unknown = MemError::nt("NtQuerySystemInformation", 0xC000_000D_u32 as i32);
        assert_eq!(
            unknown.to_string(),
            "NtQuerySystemInformation failed: STATUS_INVALID_PARAMETER (0xC000000D)"
        );
    }

    #[test]
    fn display_and_error_source() {
        let win32 = MemError::Win32 {
            operation: "OpenProcess",
            code: 5,
        };
        assert_eq!(
            win32.to_string(),
            "OpenProcess failed with Win32 error 5 (0x00000005)"
        );
        assert!(win32.source().is_none());

        let io_err = MemError::from(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied",
        ));
        assert!(io_err.to_string().contains("I/O error:"));
        assert!(io_err.source().is_some());
    }
}
