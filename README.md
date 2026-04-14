# Ghost Scanner — Hidden Process Detector

A malware research tool that cross-references **three independent Windows process-enumeration methods** to surface processes that are invisible to standard user-space APIs — a classic indicator of rootkit/stealth malware activity.

---

## Detection Methods

| Method | API Used | Underlying Mechanism |
|--------|----------|----------------------|
| **A — psutil** | `psutil.process_iter()` | `CreateToolhelp32Snapshot` (Tool Help library) |
| **B — EnumProcesses** | `psapi.EnumProcesses` via `ctypes` | Direct psapi / kernel32 call |
| **C — WMI** | `Win32_Process` WMI class | WMI provider service (`winmgmt`) |

### Cross-Reference Logic

```
if PID in (Method B  OR  Method C)  AND  PID NOT in Method A:
    → Flag as  STEALTH / HIDDEN  (potential rootkit)
```

A user-mode rootkit typically only hooks **one** enumeration path (usually the Tool Help snapshot used by most AV tools and task managers). By querying via three different code paths, Ghost Scanner can detect the gap.

---

## Requirements

- Windows 10 / 11 (64-bit recommended)
- Python 3.10+
- **Elevated (Administrator) privileges** for full process name resolution

```
pip install -r requirements.txt
```

---

## Usage

```powershell
# Basic scan
python ghost_scanner.py

# Skip the full table (stealth-only output)
python ghost_scanner.py --no-table

# Save a plain-text report
python ghost_scanner.py --save-report scan_report.txt

# Combined
python ghost_scanner.py --no-table --save-report scan_report.txt
```

---

## Output

### Full Inventory Table
Every PID seen by any method, with YES/NO presence across all three methods and an anomaly status.

### Stealth Report
Focused view listing only PIDs that are hidden from psutil but visible via EnumProcesses or WMI.

### Anomaly Flags

| Flag | Meaning |
|------|---------|
| `OK` | Visible across all applicable methods — normal |
| `STEALTH` | Hidden from psutil, visible via EnumProcesses and/or WMI |
| `WMI-only` | Only WMI sees this PID |
| `ENUM-only` | Only EnumProcesses sees this PID |
| `NAME-MISMATCH` | psutil and EnumProcesses report different names for same PID |

---

## Important Notes

- This tool is for **research and defensive analysis only**.
- Run as **Administrator** to resolve names for protected system processes.
- False positives can occur during process creation/termination (race conditions between scans).
- A `STEALTH` flag is a **lead for investigation**, not a definitive rootkit confirmation.

---

## Architecture

```
ghost_scanner.py
├── method_a_psutil()        # psutil enumeration
├── method_b_enum_processes() # ctypes → EnumProcesses
├── method_c_wmi()           # WMI Win32_Process query
├── cross_reference()        # Detection engine
├── render_full_table()      # Tabulated full output
├── render_stealth_report()  # Highlighted anomalies
├── render_summary()         # Scan statistics
└── save_report()            # Plain-text file export
```
