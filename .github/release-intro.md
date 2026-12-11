Unofficial community tool — **not affiliated with, endorsed by, or connected to Tesla, Inc.**

| Platform | Download |
|----------|----------|
| Windows (x64) | `tesla-dashcam-decrypt-windows-x64.exe` |
| macOS (Apple Silicon) | `tesla-dashcam-decrypt-macos-arm64` |
| macOS (Intel) | `tesla-dashcam-decrypt-macos-x86_64` |

These binaries are **unsigned**, so your OS will warn on first run:

- **macOS:** `chmod +x` the file, then remove the quarantine flag:
  `xattr -d com.apple.quarantine tesla-dashcam-decrypt-macos-*`
- **Windows:** SmartScreen → *More info* → *Run anyway*.

Prefer to avoid that? Run from source instead — see the README.

Verify your download against `SHA256SUMS.txt`.