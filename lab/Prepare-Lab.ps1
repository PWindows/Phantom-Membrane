#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Vhdx,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$Sha256,
    [Parameter(Mandatory)][ValidatePattern('\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z')][string]$Version
)
$ErrorActionPreference = 'Stop'
if (![IO.Path]::IsPathFullyQualified($Vhdx) -or [IO.Path]::GetExtension($Vhdx) -ine '.vhdx') {
    throw 'Supply the absolute filesystem path of the verified expanded VHDX.'
}

$run = 'lab-' + [guid]::NewGuid().ToString('N')
$folder = Join-Path $PSScriptRoot $run
$master = [IO.File]::OpenRead($Vhdx)
try {
    $hash = (Get-FileHash -InputStream $master -Algorithm SHA256).Hash
    if ($hash -ine $Sha256) { throw 'Candidate VHDX SHA-256 mismatch.' }

    New-Item -ItemType Directory -Path $folder | Out-Null
    foreach ($label in 'A','B') {
        $clone = Join-Path $folder $label
        New-Item -ItemType Directory -Path $clone | Out-Null
        $disk = Join-Path $clone 'system.vhdx'
        $master.Position = 0
        $copy = [IO.File]::Open($disk,'CreateNew','Write','None')
        try {
            $master.CopyTo($copy,1MB)
            $copy.Flush($true)
        } finally { $copy.Dispose() }
        if ((Get-FileHash -LiteralPath $disk -Algorithm SHA256).Hash -ine $hash) { throw "Clone $label SHA-256 mismatch." }
        if ([IO.File]::GetAttributes($disk) -band [IO.FileAttributes]'SparseFile,Compressed,Encrypted,ReparsePoint') {
            throw "Clone $label has unsupported filesystem attributes. Use an ordinary NTFS directory."
        }

        $id = [guid]::NewGuid()
        & "$PSScriptRoot\New-TestSeed.ps1" -Folder $clone -Id $id -Version $Version | Out-Null
        [IO.File]::WriteAllText((Join-Path $clone 'id.txt'),$id.ToString('N'))
    }
    [IO.File]::WriteAllText((Join-Path $folder 'sha256.txt'),$hash)
    [IO.File]::WriteAllText((Join-Path $folder 'version.txt'),$Version)
} finally { $master.Dispose() }

Write-Output $run
