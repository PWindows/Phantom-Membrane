#Requires -RunAsAdministrator
# Use Windows PowerShell 5.1 on the Hyper-V host.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('\Alab-[a-f0-9]{32}\z')][string]$Run)
$ErrorActionPreference = 'Stop'
$dir = Join-Path $PSScriptRoot $Run

function Record([string]$Message) {
    Add-Content -LiteralPath "$dir\host.log" -Value "$(Get-Date -Format o) $Message" -Encoding UTF8
}

function Check-Path([string]$Path) {
    if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Unexpected link at $Path"
    }
}

function Read-Report([string]$Path,[string]$BootLabel) {
    $stream = [IO.File]::OpenRead($Path)
    try {
        $stream.Position = 2MB
        $bytes = New-Object byte[] 65536
        $n = $stream.Read($bytes,0,$bytes.Length)
        $data = [Text.Encoding]::ASCII.GetString($bytes,0,$n).TrimEnd([char]0)
    } finally { $stream.Dispose() }

    # Only persist the probe's defined fields. No guest stdout, journals or configuration dumps.
    $formats = @{
        probe = '[a-f0-9]{32}'; nonce = '[a-f0-9]{32}'; done = '[a-f0-9]{32}'
        boot_id = '[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
        machine_id_sha256 = '[a-f0-9]{64}'; ssh_public_sha256 = '[a-f0-9]{64}'
        os = 'Debian GNU/Linux [0-9]+ \([a-z]+\)'; kernel = '[0-9a-z.+-]{1,64}'; virt = '[a-z0-9-]{1,24}'
        efi_bits = '[0-9]{1,3}'; SecureBoot = '[01]'; SetupMode = '[01]'; mokutil = 'enabled|unconfirmed'
        lockdown = '\[?none\]? \[?integrity\]? \[?confidentiality\]?'
        cloudinit_exit = '[0-9]{1,3}'; cloud_id = '[a-z0-9-]{1,24}'
        root_bytes = '[0-9]{1,20}'; failed_units = '[0-9]{1,8}'
        image_version = '[0-9]+\.[0-9]+\.[0-9]+|mismatch'
        guest_activate = 'installed|missing'; wings_binary = 'installed|missing'
        runtime_processes = 'absent|present|unavailable'; runtime_listeners = 'absent|present|unavailable'
        node_credentials = 'absent|present'; provisioning_ssh_keys = 'absent|present'
    }
    foreach ($driver in 'hv_vmbus','hv_storvsc','hv_netvsc','hv_balloon','hv_utils') {
        $formats[$driver] = 'loaded|available|unknown'
    }
    foreach ($package in 'docker-ce','docker-ce-cli','containerd.io','hyperv-daemons') {
        $formats["package_$package"] = 'installed|missing'
    }
    foreach ($unit in 'docker.service','docker.socket','containerd.service','wings.service') {
        $formats["unit_$unit"] = '(inactive|active|activating|deactivating|failed|reloading|maintenance|refreshing|unknown)/(masked|masked-runtime|enabled|enabled-runtime|linked|linked-runtime|alias|static|indirect|disabled|generated|transient|bad|not-found|unknown)'
    }
    $report = @{}
    $lines = @()
    $invalid = 0
    foreach ($line in $data -split '\r?\n') {
        if (!$line) { continue }
        $field,$value = $line -split '=',2
        if (!$formats.ContainsKey($field) -or $report.ContainsKey($field) -or $value -cnotmatch "\A(?:$($formats[$field]))\z") {
            $invalid++
            continue
        }
        $report[$field] = $value
        $lines += "$field=$value"
    }
    [IO.File]::WriteAllLines("$dir\$BootLabel.txt",[string[]]$lines)
    if ($invalid) { throw "$BootLabel report contained $invalid invalid or duplicate rows." }
    return $report
}

function Assert-Report($Report,[string]$Id,[string]$Nonce) {
    $expected = [ordered]@{
        probe = $Id; nonce = $Nonce
        os = 'Debian GNU/Linux 13 (trixie)'; virt = 'microsoft'; efi_bits = '64'
        SecureBoot = '1'; SetupMode = '0'; mokutil = 'enabled'
        cloudinit_exit = '0'; cloud_id = 'nocloud'; image_version = $version
        guest_activate = 'installed'; wings_binary = 'installed'
        'package_docker-ce' = 'installed'; 'package_docker-ce-cli' = 'installed'
        'package_containerd.io' = 'installed'; 'package_hyperv-daemons' = 'installed'
        'unit_docker.service' = 'inactive/masked'; 'unit_docker.socket' = 'inactive/masked'
        'unit_containerd.service' = 'inactive/masked'; 'unit_wings.service' = 'inactive/masked'
        runtime_processes = 'absent'; runtime_listeners = 'absent'
        node_credentials = 'absent'; provisioning_ssh_keys = 'absent'; done = $Id
    }
    $missing = @($expected.Keys | Where-Object { $Report[$_] -cne $expected[$_] })
    if ($missing.Count) { throw "Missing or unexpected report evidence for $($missing -join ', ')." }
    if ($Report.lockdown -notmatch '\[(integrity|confidentiality)\]') { throw 'Kernel lockdown was not confirmed.' }
    if (!$Report.boot_id -or !$Report.machine_id_sha256 -or !$Report.ssh_public_sha256) { throw 'Missing guest identity.' }
}

function Boot-Clone([string]$Label,[string]$Id,[int]$Boots) {
    $folder = Join-Path $dir $Label
    $disk = Join-Path $folder 'system.vhdx'
    $iso = Join-Path $folder 'seed.iso'
    $name = 'Membrane-Test-' + $Id.Substring(0,12)
    $vm = $null
    $bootLabel = $Label
    $bootIds = @()
    try {
        foreach ($path in $disk,$iso) { Check-Path $path }
        if ([IO.File]::GetAttributes($disk) -band [IO.FileAttributes]'SparseFile,Compressed,Encrypted') { throw 'Unexpected clone attributes.' }
        $links = @(& "$env:SystemRoot\System32\fsutil.exe" hardlink list $disk)
        if ($LASTEXITCODE -ne 0 -or $links.Count -ne 1) { throw 'Expected a standalone clone file with one filesystem link.' }
        if ((Get-FileHash -LiteralPath $disk -Algorithm SHA256).Hash -ine $hash) { throw 'Clone SHA-256 mismatch.' }
        $info = Get-VHD -Path $disk
        if ($info.Attached -or $info.VhdFormat -ne 'VHDX' -or $info.VhdType -ne 'Dynamic' -or $info.ParentPath) {
            throw 'Expected a detached, standalone dynamic VHDX.'
        }
        $size = [Math]::Max([int64]($info.Size + 1GB),[int64]12GB)
        Set-VHD -Path $disk -ResetDiskIdentifier -Force
        Resize-VHD -Path $disk -SizeBytes $size
        $copy = Get-VHD -Path $disk
        if (!$copy.DiskIdentifier -or $copy.DiskIdentifier -eq $info.DiskIdentifier -or $copy.Size -ne $size -or $copy.VhdType -ne 'Dynamic') {
            throw 'Clone disk identity or geometry check failed.'
        }
        Record "$Label Name=$name Path=$folder DiskId=$($copy.DiskIdentifier) OriginalSize=$($info.Size) Size=$($copy.Size) Type=$($copy.VhdType)"
        $vm = New-VM -Name $name -Generation 2 -MemoryStartupBytes 768MB -NoVHD -Path $folder
        Record "$Label VM=$($vm.Id) Generation=$($vm.Generation)"
        Set-VM -VM $vm -ProcessorCount 2 -StaticMemory -AutomaticCheckpointsEnabled $false -AutomaticStartAction Nothing -AutomaticStopAction ShutDown
        $os = Add-VMHardDiskDrive -VM $vm -ControllerType SCSI -ControllerNumber 0 -ControllerLocation 0 -Path $disk -Passthru
        & "$env:SystemRoot\System32\icacls.exe" $iso /grant "NT VIRTUAL MACHINE\$($vm.Id):(R)" | Out-Null
        if ($LASTEXITCODE) { throw 'Could not grant read access to the lab seed.' }
        Add-VMDvdDrive -VM $vm -ControllerNumber 0 -ControllerLocation 2 -Path $iso
        Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority -BootOrder $os

        for ($i = 1; $i -le $Boots; $i++) {
            $bootLabel = "$Label$i"
            $nonce = [guid]::NewGuid().ToString('N')
            $result = Join-Path $folder "report-$bootLabel.vhd"
            if (Test-Path -LiteralPath $result) { throw 'Expected a fresh report disk.' }
            $reportDisk = New-VHD -Path $result -Fixed -SizeBytes 16MB
            if ($reportDisk.Size -ne 16MB -or (Get-Item -LiteralPath $result).Length -ne (16MB+512)) { throw 'Unexpected report disk geometry.' }
            $stream = [IO.File]::Open($result,'Open','ReadWrite','None')
            try {
                $stream.Position = 1MB
                $marker = [Text.Encoding]::ASCII.GetBytes($Id + $nonce)
                $stream.Write($marker,0,$marker.Length)
                $stream.Flush($true)
            } finally { $stream.Dispose() }
            $reportDrive = Add-VMHardDiskDrive -VM $vm -ControllerType SCSI -ControllerNumber 0 -ControllerLocation 1 -Path $result -Passthru

            if ((Get-VM -Id $vm.Id).State -ne 'Off') { throw 'Expected a powered-off VM before boot.' }
            if (@(Get-VMNetworkAdapter -VM $vm | Where-Object SwitchName).Count) { throw 'The test VM must be disconnected.' }
            $fw = Get-VMFirmware -VM $vm
            Record "$bootLabel SecureBoot=$($fw.SecureBoot) Template=$($fw.SecureBootTemplate) Switch=disconnected"
            if ($fw.SecureBoot -ne 'On' -or $fw.SecureBootTemplate -ne 'MicrosoftUEFICertificateAuthority') { throw 'Wrong firmware.' }
            $deadline = [datetime]::UtcNow.AddSeconds(75)
            do {
                $free = (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1KB
                if ($free -ge 1792MB) { break }
                Start-Sleep -Seconds 3
            } while ([datetime]::UtcNow -lt $deadline)
            if ($free -lt 1536MB) { throw 'Insufficient RAM for a disposable guest.' }
            $ram = if ($free -ge 1792MB) { 768MB } else { 512MB }
            Set-VM -VM $vm -MemoryStartupBytes $ram
            Record "$bootLabel RAM=$($ram/1MB)MiB Free=$([int]($free/1MB))MiB starting"
            $start = Get-Date
            Start-VM -VM $vm | Out-Null
            $last = ''
            do {
                Start-Sleep -Seconds 2
                $state = Get-VM -Id $vm.Id
                $now = "$($state.State) $($state.Heartbeat) $($state.Status)"
                if ($now -ne $last) { Record "$bootLabel $now"; $last = $now }
                if ($state.State -eq 'Off') { break }
            } while ((Get-Date) -lt $start.AddSeconds(180))
            if ($state.State -ne 'Off') {
                $events = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Hyper-V-Worker-Admin';StartTime=$start} -ErrorAction SilentlyContinue |
                    Where-Object { $_.Message -like "*$name*" -or $_.Message -like "*$($vm.Id)*" } | Select-Object -First 8
                foreach ($event in $events) { Record "$bootLabel Hyper-V worker event $($event.Id) at $($event.TimeCreated.ToString('o'))" }
                throw 'Timed out waiting for guest report and self shutdown.'
            }
            Remove-VMHardDiskDrive -VMHardDiskDrive $reportDrive
            $report = Read-Report $result $bootLabel
            Assert-Report $report $Id $nonce
            if ($bootIds -contains $report.boot_id -or ($i -gt 1 -and ($machine -ne $report.machine_id_sha256 -or $ssh -ne $report.ssh_public_sha256))) {
                throw 'Cold boot identity check failed.'
            }
            $bootIds += $report.boot_id
            $machine = $report.machine_id_sha256
            $ssh = $report.ssh_public_sha256
            Record "$bootLabel PASS"
        }
        return @{Machine=$machine;Ssh=$ssh;Disk=$copy.DiskIdentifier;Boots=$bootIds;VM=$vm.Id}
    } catch {
        Record "$bootLabel ERROR $($_.Exception.Message)"
        throw
    } finally {
        if ($vm) {
            try {
                $owned = Get-VM -Id $vm.Id
                if ($owned.Name -ne $name -or ($owned.Path -ne $folder -and !$owned.Path.StartsWith($folder+'\',[StringComparison]::OrdinalIgnoreCase))) {
                    throw 'Unexpected VM identity during cleanup.'
                }
                if ($owned.State -ne 'Off') { Stop-VM -VM $owned -TurnOff -Force -Confirm:$false }
                Remove-VM -VM $owned -Force -Confirm:$false
                if (@(Get-VM | Where-Object Id -eq $vm.Id).Count) { throw 'VM cleanup failed.' }
                Record "$Label removed $name VM=$($vm.Id)"
            } catch {
                Record "$Label CLEANUP ERROR VM=$($vm.Id) $($_.Exception.Message)"
                throw
            }
        }
    }
}

Check-Path $PSScriptRoot
Check-Path $dir
$log = [IO.File]::Open("$dir\host.log",'CreateNew','Write','None')
$log.Dispose()
try {
    foreach ($path in "$dir\sha256.txt","$dir\version.txt","$dir\A","$dir\B","$dir\A\id.txt","$dir\B\id.txt") { Check-Path $path }
    $hash = [IO.File]::ReadAllText("$dir\sha256.txt")
    $version = [IO.File]::ReadAllText("$dir\version.txt")
    $idA = [IO.File]::ReadAllText("$dir\A\id.txt")
    $idB = [IO.File]::ReadAllText("$dir\B\id.txt")
    if ($hash -notmatch '\A[0-9a-f]{64}\z' -or $version -notmatch '\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z' -or
        $idA -cnotmatch '\A[0-9a-f]{32}\z' -or $idB -cnotmatch '\A[0-9a-f]{32}\z' -or $idA -eq $idB) {
        throw 'Invalid prepared run metadata.'
    }
    Record "Host=$([Environment]::OSVersion.Version) Version=$version VHDX-SHA256=$hash"
    $a = Boot-Clone 'A' $idA 2
    $b = Boot-Clone 'B' $idB 1
    if ($a.Machine -eq $b.Machine -or $a.Ssh -eq $b.Ssh -or $a.Disk -eq $b.Disk -or $a.VM -eq $b.VM -or $a.Boots -contains $b.Boots[0]) {
        throw 'Identity collision between clones.'
    }
    Record 'PASS two clones, three boots, independent identities, pre-enrollment checks clean'
} catch {
    Record "ERROR $($_.Exception.Message)"
    Write-Error $_ -ErrorAction Continue
    exit 1
}
