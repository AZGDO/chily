# testdata

The regression tests read live hives captured from the machine under test:

- `BCD.hive` - Boot Configuration Data store (`reg save HKLM\BCD00000000`)
- `SYSTEM.hive` - SYSTEM registry hive (`reg save HKLM\SYSTEM`)

They are intentionally not committed: they are machine-specific, tens of
megabytes, and can contain machine identifiers. Tests skip cleanly when the
files are absent.

To regenerate on an elevated prompt (or via `sudo run`):

```powershell
reg save HKLM\BCD00000000 chily\testdata\BCD.hive /y
reg save HKLM\SYSTEM chily\testdata\SYSTEM.hive /y
```
