"""
Ghost Scanner - Hidden Process Detector
Malware Research Tool

Compares three independent OS-level process enumeration methods to surface
processes that are invisible to standard user-space APIs (rootkit indicator).

  Method A : psutil          - standard cross-platform user-space enumeration
  Method B : EnumProcesses   - Win32 API via ctypes (kernel32 / psapi)
  Method C : WMI             - Windows Management Instrumentation query

Cross-reference logic:
  A PID present in B or C but ABSENT from A is flagged as STEALTH / HIDDEN.
"""

import sys
import os
import ctypes
import ctypes.wintypes
import datetime
import textwrap

import psutil
import wmi
from colorama import init, Fore, Style
from tabulate import tabulate

init(autoreset=True)

# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────

BANNER = r"""
  ██████╗ ██╗  ██╗ ██████╗ ███████╗████████╗
 ██╔════╝ ██║  ██║██╔═══██╗██╔════╝╚══██╔══╝
 ██║  ███╗███████║██║   ██║███████╗   ██║
 ██║   ██║██╔══██║██║   ██║╚════██║   ██║
 ╚██████╔╝██║  ██║╚██████╔╝███████║   ██║
  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝
      ███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗
      ██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗
      ███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝
      ╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██╔══╝  ██╔══██╗
      ███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║███████╗██║  ██║
      ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝
"""


def header(text: str) -> None:
    print(f"\n{Fore.CYAN}{Style.BRIGHT}{'─' * 60}")
    print(f"  {text}")
    print(f"{'─' * 60}{Style.RESET_ALL}")


def info(text: str) -> None:
    print(f"{Fore.WHITE}[*] {text}{Style.RESET_ALL}")


def ok(text: str) -> None:
    print(f"{Fore.GREEN}[+] {text}{Style.RESET_ALL}")


def warn(text: str) -> None:
    print(f"{Fore.YELLOW}[!] {text}{Style.RESET_ALL}")


def alert(text: str) -> None:
    print(f"{Fore.RED}{Style.BRIGHT}[ALERT] {text}{Style.RESET_ALL}")


def safe_proc_name(pid: int) -> str:
    """Attempt to resolve a PID to a process name without raising."""
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    try:
        c = wmi.WMI()
        results = c.Win32_Process(ProcessId=pid)
        if results:
            return results[0].Name
    except Exception:
        pass
    return "<unknown>"


# ──────────────────────────────────────────────────────────────────────────────
# Method A — psutil
# ──────────────────────────────────────────────────────────────────────────────

def method_a_psutil() -> dict[int, str]:
    """
    Returns {pid: name} for every process visible to psutil.
    psutil wraps NtQuerySystemInformation / /proc on Linux; on Windows it
    uses the Tool Help snapshot API (CreateToolhelp32Snapshot).
    """
    procs: dict[int, str] = {}
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            procs[proc.info["pid"]] = proc.info["name"] or "<unnamed>"
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return procs


# ──────────────────────────────────────────────────────────────────────────────
# Method B — EnumProcesses (Win32 API / psapi.dll)
# ──────────────────────────────────────────────────────────────────────────────

def method_b_enum_processes() -> dict[int, str]:
    """
    Calls EnumProcesses from psapi.dll (or kernel32 on older Windows) via
    ctypes.  EnumProcesses enumerates PIDs from the kernel's process list,
    which is a different code-path than the Tool Help snapshot used by psutil.
    Some user-mode rootkits hook only one of these paths.
    """
    SIZE = 4096
    pid_array = (ctypes.wintypes.DWORD * SIZE)()
    bytes_returned = ctypes.wintypes.DWORD(0)

    try:
        psapi = ctypes.WinDLL("psapi.dll", use_last_error=True)
        success = psapi.EnumProcesses(
            ctypes.byref(pid_array),
            ctypes.sizeof(pid_array),
            ctypes.byref(bytes_returned),
        )
    except OSError:
        warn("psapi.dll not found — trying kernel32 (Windows 7+)")
        psapi = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        success = psapi.K32EnumProcesses(
            ctypes.byref(pid_array),
            ctypes.sizeof(pid_array),
            ctypes.byref(bytes_returned),
        )

    if not success:
        err = ctypes.get_last_error()
        warn(f"EnumProcesses failed with error code {err:#010x}")
        return {}

    count = bytes_returned.value // ctypes.sizeof(ctypes.wintypes.DWORD)
    procs: dict[int, str] = {}
    for i in range(count):
        pid = int(pid_array[i])
        if pid == 0:
            continue
        procs[pid] = safe_proc_name(pid)
    return procs


# ──────────────────────────────────────────────────────────────────────────────
# Method C — WMI (Win32_Process)
# ──────────────────────────────────────────────────────────────────────────────

def method_c_wmi() -> dict[int, str]:
    """
    Queries Win32_Process via WMI.  WMI uses a separate provider (winmgmt
    service) that reads process information through a different kernel path.
    Rootkits that patch only the user-mode Tool Help or psapi code paths will
    still surface here.
    """
    procs: dict[int, str] = {}
    try:
        c = wmi.WMI()
        for proc in c.query("SELECT ProcessId, Name FROM Win32_Process"):
            try:
                pid = int(proc.ProcessId)
                name = proc.Name or "<unnamed>"
                procs[pid] = name
            except (TypeError, ValueError):
                continue
    except Exception as exc:
        warn(f"WMI query failed: {exc}")
    return procs


# ──────────────────────────────────────────────────────────────────────────────
# Cross-Reference Engine
# ──────────────────────────────────────────────────────────────────────────────

def cross_reference(
    a: dict[int, str],
    b: dict[int, str],
    c: dict[int, str],
) -> list[dict]:
    """
    Core detection logic.

    A PID is flagged STEALTH if it appears in B or C but NOT in A.
    Additional anomaly flags are computed for informational purposes.
    """
    all_pids = set(a) | set(b) | set(c)
    results = []

    for pid in sorted(all_pids):
        in_a = pid in a
        in_b = pid in b
        in_c = pid in c

        name = a.get(pid) or b.get(pid) or c.get(pid) or "<unknown>"

        # Primary detection condition
        stealth = (in_b or in_c) and not in_a

        # Secondary flags
        only_wmi    = in_c and not in_a and not in_b   # seen only by WMI
        only_enum   = in_b and not in_a and not in_c   # seen only by EnumProcesses
        name_mismatch = (
            in_a and in_b
            and a.get(pid, "").lower() != b.get(pid, "").lower()
        )

        status_parts = []
        if stealth:
            status_parts.append("STEALTH")
        if only_wmi:
            status_parts.append("WMI-only")
        if only_enum:
            status_parts.append("ENUM-only")
        if name_mismatch:
            status_parts.append("NAME-MISMATCH")
        if not status_parts:
            status_parts.append("OK")

        results.append({
            "pid":           pid,
            "name":          name,
            "in_psutil":     in_a,
            "in_enum":       in_b,
            "in_wmi":        in_c,
            "stealth":       stealth,
            "name_mismatch": name_mismatch,
            "status":        " | ".join(status_parts),
        })

    return results


# ──────────────────────────────────────────────────────────────────────────────
# Report Renderer
# ──────────────────────────────────────────────────────────────────────────────

def bool_cell(v: bool, true_color=Fore.GREEN, false_color=Fore.RED) -> str:
    if v:
        return f"{true_color}YES{Style.RESET_ALL}"
    return f"{false_color}NO {Style.RESET_ALL}"


def render_full_table(results: list[dict]) -> None:
    header("Full Process Inventory")
    rows = []
    for r in results:
        status_str = r["status"]
        if "STEALTH" in status_str:
            color = Fore.RED + Style.BRIGHT
        elif "MISMATCH" in status_str:
            color = Fore.YELLOW
        else:
            color = Fore.WHITE
        rows.append([
            r["pid"],
            r["name"][:35],
            bool_cell(r["in_psutil"]),
            bool_cell(r["in_enum"]),
            bool_cell(r["in_wmi"]),
            f"{color}{status_str}{Style.RESET_ALL}",
        ])
    print(tabulate(
        rows,
        headers=["PID", "Name", "psutil", "EnumProc", "WMI", "Status"],
        tablefmt="fancy_grid",
        colalign=("right", "left", "center", "center", "center", "left"),
    ))


def render_stealth_report(results: list[dict]) -> None:
    stealth = [r for r in results if r["stealth"]]
    mismatches = [r for r in results if r["name_mismatch"]]

    header("STEALTH / HIDDEN PROCESS REPORT")

    if not stealth and not mismatches:
        ok("No hidden or anomalous processes detected.")
        return

    if stealth:
        alert(f"{len(stealth)} STEALTH process(es) detected — possible rootkit activity!")
        rows = []
        for r in stealth:
            visible_via = []
            if r["in_enum"]:
                visible_via.append("EnumProcesses")
            if r["in_wmi"]:
                visible_via.append("WMI")
            rows.append([
                r["pid"],
                r["name"],
                ", ".join(visible_via),
                r["status"],
            ])
        print(tabulate(
            rows,
            headers=["PID", "Name", "Visible Via", "Anomaly Flags"],
            tablefmt="double_grid",
        ))

    if mismatches:
        warn(f"{len(mismatches)} process(es) with NAME MISMATCH between psutil and EnumProcesses:")
        rows = []
        for r in mismatches:
            rows.append([r["pid"], r["name"], r["status"]])
        print(tabulate(rows, headers=["PID", "Name", "Status"], tablefmt="simple"))


def render_summary(
    a: dict,
    b: dict,
    c: dict,
    results: list[dict],
    elapsed: float,
) -> None:
    header("Scan Summary")
    stealth_count  = sum(1 for r in results if r["stealth"])
    mismatch_count = sum(1 for r in results if r["name_mismatch"])

    rows = [
        ["Method A — psutil",         len(a), "CreateToolhelp32Snapshot"],
        ["Method B — EnumProcesses",  len(b), "psapi / kernel32"],
        ["Method C — WMI",            len(c), "Win32_Process provider"],
        ["Total unique PIDs",  len(set(a) | set(b) | set(c)), ""],
    ]
    print(tabulate(rows, headers=["Method", "Count", "Backend"], tablefmt="rounded_outline"))

    print()
    if stealth_count:
        alert(f"Stealth processes found  : {stealth_count}")
    else:
        ok(f"Stealth processes found  : {stealth_count}")

    if mismatch_count:
        warn(f"Name mismatches detected : {mismatch_count}")
    else:
        ok(f"Name mismatches detected : {mismatch_count}")

    info(f"Scan completed in        : {elapsed:.2f}s")
    info(f"Timestamp                : {datetime.datetime.now().isoformat(timespec='seconds')}")


# ──────────────────────────────────────────────────────────────────────────────
# Save report to file
# ──────────────────────────────────────────────────────────────────────────────

def save_report(results: list[dict], path: str) -> None:
    stealth = [r for r in results if r["stealth"]]
    mismatches = [r for r in results if r["name_mismatch"]]
    timestamp = datetime.datetime.now().isoformat(timespec="seconds")

    with open(path, "w", encoding="utf-8") as f:
        f.write(f"Ghost Scanner Report — {timestamp}\n")
        f.write("=" * 60 + "\n\n")

        f.write("STEALTH PROCESSES\n")
        f.write("-" * 40 + "\n")
        if stealth:
            for r in stealth:
                visible = []
                if r["in_enum"]:
                    visible.append("EnumProcesses")
                if r["in_wmi"]:
                    visible.append("WMI")
                f.write(
                    f"  PID {r['pid']:6d}  {r['name']:<35}  "
                    f"Visible via: {', '.join(visible)}\n"
                )
        else:
            f.write("  None detected.\n")

        f.write("\nNAME MISMATCHES\n")
        f.write("-" * 40 + "\n")
        if mismatches:
            for r in mismatches:
                f.write(f"  PID {r['pid']:6d}  {r['name']:<35}\n")
        else:
            f.write("  None detected.\n")

        f.write("\nFULL INVENTORY\n")
        f.write("-" * 40 + "\n")
        rows = [
            [
                r["pid"], r["name"],
                "Y" if r["in_psutil"] else "N",
                "Y" if r["in_enum"]   else "N",
                "Y" if r["in_wmi"]    else "N",
                r["status"],
            ]
            for r in results
        ]
        f.write(tabulate(
            rows,
            headers=["PID", "Name", "psutil", "EnumProc", "WMI", "Status"],
            tablefmt="plain",
        ))
        f.write("\n")

    ok(f"Report saved → {path}")


# ──────────────────────────────────────────────────────────────────────────────
# Entry point
# ──────────────────────────────────────────────────────────────────────────────

def main() -> None:
    print(Fore.MAGENTA + Style.BRIGHT + BANNER + Style.RESET_ALL)
    print(f"{Fore.CYAN}  Ghost Scanner  |  Hidden Process Detector  |  Malware Research Tool{Style.RESET_ALL}")
    print(f"  Running as PID {os.getpid()} — elevated privileges recommended for full coverage.\n")

    import argparse
    parser = argparse.ArgumentParser(
        description="Ghost Scanner — detect hidden / stealth processes via multi-method enumeration",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              python ghost_scanner.py
              python ghost_scanner.py --save-report report.txt
              python ghost_scanner.py --no-table
        """),
    )
    parser.add_argument(
        "--save-report",
        metavar="FILE",
        help="Write a plain-text report to FILE",
    )
    parser.add_argument(
        "--no-table",
        action="store_true",
        help="Skip the full process table (faster output)",
    )
    args = parser.parse_args()

    import time
    t0 = time.perf_counter()

    # ── Run all three methods ──────────────────────────────────────────────
    header("Enumerating Processes")

    info("Method A: psutil (CreateToolhelp32Snapshot) …")
    a = method_a_psutil()
    ok(f"  Found {len(a)} processes.")

    info("Method B: EnumProcesses (psapi / kernel32) …")
    b = method_b_enum_processes()
    ok(f"  Found {len(b)} processes.")

    info("Method C: WMI Win32_Process query …")
    c = method_c_wmi()
    ok(f"  Found {len(c)} processes.")

    # ── Cross-reference ────────────────────────────────────────────────────
    header("Cross-Referencing Results")
    results = cross_reference(a, b, c)

    # ── Output ────────────────────────────────────────────────────────────
    if not args.no_table:
        render_full_table(results)

    render_stealth_report(results)
    render_summary(a, b, c, results, time.perf_counter() - t0)

    if args.save_report:
        save_report(results, args.save_report)


if __name__ == "__main__":
    if sys.platform != "win32":
        print("Ghost Scanner is Windows-only (requires psapi / WMI).")
        sys.exit(1)
    main()
