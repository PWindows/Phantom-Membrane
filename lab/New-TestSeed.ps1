# Make a NoCloud seed using the Windows IMAPI2 filesystem writer.
param(
    [Parameter(Mandatory)][string]$Folder,
    [Parameter(Mandatory)][guid]$Id,
    [Parameter(Mandatory)][ValidatePattern('\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z')][string]$Version
)
$ErrorActionPreference='Stop'
$marker=$Id.ToString('N')
$dir=Join-Path $Folder 'seed'
New-Item -ItemType Directory -Path $dir | Out-Null
$check=[IO.File]::ReadAllText("$PSScriptRoot\probe.sh").Replace('@MARKER@',$marker).Replace('@VERSION@',$Version).Replace([string][char]13,'')
$encoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($check))
$user=@"
#cloud-config
disable_root: true
ssh_pwauth: false
write_files:
  - path: /usr/local/sbin/check-boot
    permissions: '0700'
    encoding: b64
    content: $encoded
  - path: /var/lib/cloud/scripts/per-boot/check-boot
    permissions: '0700'
    content: |
      #!/bin/sh
      systemd-run --no-block --unit=membrane-check-boot /usr/local/sbin/check-boot
"@
$net=@'
version: 2
ethernets:
  lab:
    match:
      driver: hv_netvsc
    dhcp4: false
    dhcp6: false
    link-local: []
    accept-ra: false
    optional: true
'@
[IO.File]::WriteAllText("$dir\user-data",$user.Replace([string][char]13,'')+[char]10)
[IO.File]::WriteAllText("$dir\network-config",$net.Replace([string][char]13,'')+[char]10)
[IO.File]::WriteAllText("$dir\meta-data","instance-id: $marker" + [char]10 + "local-hostname: trixie-check-$($marker.Substring(0,12))" + [char]10)
if (!('LabSeedWriter' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices.ComTypes;
public static class LabSeedWriter {
    public static void Write(object stream, string path, int blocks) {
        var source = (IStream)stream;
        var buffer = new byte[2048];
        using (var file = new FileStream(path, FileMode.CreateNew)) {
            for (int i=0; i<blocks; ++i) {
                source.Read(buffer, buffer.Length, IntPtr.Zero);
                file.Write(buffer, 0, buffer.Length);
            }
        }
    }
}
'@
}
$image=New-Object -ComObject IMAPI2FS.MsftFileSystemImage
$image.FileSystemsToCreate=3
$image.VolumeName='CIDATA'
$image.Root.AddTree($dir,$false)
$result=$image.CreateResultImage()
[LabSeedWriter]::Write($result.ImageStream,"$Folder\seed.iso",$result.TotalBlocks)
