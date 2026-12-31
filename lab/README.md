# Secure Boot lab for the Membrane release candidate

Run this lab against the final customized Debian Trixie candidate on a Windows Hyper-V host. Verify the release manifest signature and the compressed artifact upstream, then expand it and take the expanded VHDX SHA-256 and `x.y.z` version from the verified manifest. The preparation script checks that digest against the master and both copies. Provide the standalone dynamic VHDX as an absolute path. Both VMs receive regular-file copies and the master is opened read-only during preparation.

## Prepare and run

Use a private local NTFS checkout on a host with Hyper-V and its management tools already enabled. Allow room for two full copies of the expanded candidate file plus growth from guest writes, about 48 MiB for report disks, and at least 1.5 GiB of free host RAM before starting an individual guest. The lab grows each clone by at least 1 GiB to at least 12 GiB of virtual capacity.

From this directory in PowerShell 7, provide the verified candidate values and prepare a fresh run.

```powershell
$run = & .\Prepare-Lab.ps1 -Vhdx $verifiedVhdxPath -Sha256 $expandedSha256 -Version $imageVersion
$run
```

The script prints a `lab-…` run name as its last line. From this directory in an already elevated Windows PowerShell 5.1 session, substitute that name below.

```powershell
& .\Test-TrixieSecureBoot.ps1 -Run 'lab-<32 hexadecimal characters>'
```

The harness uses the Microsoft UEFI CA Secure Boot template. It boots clone A twice from a powered-off state, removes A, then boots and removes clone B. Each VM has a disconnected network adapter, two vCPUs, and 768 MiB RAM with a 512 MiB fallback based on host availability. The boot timeout is 180 seconds. Each clone has a unique NoCloud instance ID and a test seed without a provisioning key. Each boot gets a fresh marker disk with a one-time report nonce. The probe writes its report to that disk and powers off.

## Read the evidence

The run directory contains `host.log` and one guest report per completed boot (`A1.txt`, `A2.txt`, `B1.txt`). A passing run ends with both VM removal records and a final `PASS` in `host.log`. The guest reports record EFI variables, `mokutil`, kernel lockdown, NoCloud completion, Hyper-V driver availability, root filesystem capacity, and identity fingerprints. A must retain its machine and SSH host identities over the cold restart. B must generate different identities, both VHDX identifiers must differ, and the three boot IDs must be unique.

Each report checks the baked image version, executable `activate.sh` and Wings files, and installed Docker CE, Docker CLI, `containerd.io` and `hyperv-daemons` packages. Docker, the Docker socket, containerd and Wings units must be inactive and masked. The probe checks for related processes and TCP, UDP and Unix listeners, then checks known node configuration, registry credential and SSH authorization paths. The reports record only those check outcomes and omit credential contents. The checks cover the baked pre-enrollment state. Enrollment, application traffic and a complete offline image inventory are separate acceptance steps.

On failure, inspect `host.log` for the boot label, VM ID, and error, and read any available guest reports. A blank guest report means the host received no usable evidence. Look for a cleanup record for each registered VM. If the run was interrupted externally, use the logged name, ID and path to verify ownership before stopping or removing any remaining test VM. Prepare a new run before retrying. The ignored run directories retain the disposable disks and seeds for diagnosis. Keep them private because booted disks contain generated SSH host keys. Delete the run directory once its VM registrations are gone and the evidence you need is retained.

## Offline syntax check

From this directory, run the PowerShell parser and Git for Windows Bash. These commands need neither Hyper-V access nor a candidate disk.

```powershell
Get-ChildItem -Filter '*.ps1' | ForEach-Object {
    $tokens = $null
    $parseErrors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile(
        $_.FullName, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors) { throw ($parseErrors -join [Environment]::NewLine) }
}
& 'C:\Program Files\Git\bin\bash.exe' -n ./probe.sh
if ($LASTEXITCODE) { throw 'Guest probe syntax check failed.' }
```
