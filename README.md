# Driver Signature Tool (Windows)

Command-line tool to **list** digital signatures in a PE file (driver or executable) and **remove** one selected signature.

## Requirements

- Windows (uses ImageHlp API)
- Microsoft Visual Studio (2019 or 2022 recommended)

## Build

Open **driver-sig-tool.sln** or **driver_sig_tool.vcxproj** in Visual Studio and build (F7 or Build → Build Solution).

Configurations: Debug/Release, Win32/x64. Output goes to `bin\` under the solution directory.

## Usage

**List all digital signatures:**

```cmd
driver_sig_tool.exe <path_to_driver_or_pe>
```

Example:

```cmd
driver_sig_tool.exe C:\Drivers\mydriver.sys
```

**Remove one signature (by 1-based index from the list):**

```cmd
driver_sig_tool.exe <path> -r <index>
```

Example (remove the second signature):

```cmd
driver_sig_tool.exe C:\Drivers\mydriver.sys -r 2
```

- Removing a signature **modifies the file** and requires write access.
- For system or protected files, run the command prompt **as Administrator**.

## Output example (list)

```
Digital signatures in 'mydriver.sys':

  #  Type                                Size (bytes)  Removable
 ---  ----------------------------------  ------------  ---------
   1  PKCS#7 Signed Data (Authenticode)        12345  Yes
   2  PKCS#7 Signed Data (Authenticode)         8192  Yes

Total: 2 signature(s), 2 removable.
Use option -r <index> to remove a top-level signature (1-based index).
Note: Nested signatures are embedded in PKCS#7 and cannot be removed individually.
```

**Output with nested signatures (dual-signed driver):**

Many Windows drivers are dual-signed with a vendor signature and a Microsoft WHQL attestation signature nested inside. The tool detects and displays these nested signatures:

```
Digital signatures in 'viostor.sys':

  #  Type                                Size (bytes)  Removable
 ---  ----------------------------------  ------------  ---------
   1  PKCS#7 Signed Data (Authenticode)        18128  Yes
   2    (nested) PKCS#7 Signed Data (Authenticode)        9818  No

Total: 2 signature(s), 1 removable.
Use option -r <index> to remove a top-level signature (1-based index).
Note: Nested signatures are embedded in PKCS#7 and cannot be removed individually.
```

In this example, signature #1 is the vendor's signature (removable), and signature #2 is Microsoft's nested WHQL signature embedded inside #1 (not individually removable).

## Notes

- The tool uses the Windows ImageHlp and CryptoAPI to enumerate certificates, including nested signatures embedded in PKCS#7 structures.
- Nested signatures (OID `1.3.6.1.4.1.311.2.4.1`) are commonly used for dual-signed drivers with both vendor and Microsoft WHQL signatures.
- The tool edits the PE certificate table directly to remove the chosen signature.
- After removal, the file is truncated so the certificate table size in the PE header matches the new table.
- Only top-level signatures can be removed; nested signatures are embedded in PKCS#7 and cannot be removed individually.
- Use with care; removing signatures can affect code signing verification and driver loading policies.

---

Created with the help of Cursor AI
