param([Parameter(Mandatory=$true)][string]$Executable, [string]$OutputDirectory='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'release-common.ps1')
$exe=[IO.Path]::GetFullPath($Executable)
if (!$OutputDirectory) { $OutputDirectory=Join-Path $env:TEMP ('zero-verification-'+[Guid]::NewGuid().ToString('N')) }
$root=[IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $root) { throw 'Fixture destination exists; choose a fresh directory.' }
New-Item -ItemType Directory -Path $root | Out-Null
$state=Join-Path $root 'state'; $info=Join-Path $root 'information'; $files=Join-Path $root 'files'; $receipts=Join-Path $root 'receipts'
New-Item -ItemType Directory -Path $state,$info,$files,$receipts | Out-Null
$checks=New-Object 'System.Collections.Generic.List[object]'
function Check([bool]$Condition,[string]$Name) { if (!$Condition) { throw "Failed: $Name" }; $checks.Add(@{name=$Name;passed=$true}) }
function Run([string[]]$Arguments,[string]$Store=$state,[int]$Expected=0) {
    $result=Invoke-ZeroProcess $exe (@('--quiet','--state-dir',$Store)+$Arguments) $root 40
    if ($result.exitCode -ne $Expected) { throw "Unexpected exit $($result.exitCode) for $($Arguments -join ' '); fixture retained at $root" }
    $result
}
$report=[ordered]@{name='zero';executableSha256=(Get-ZeroHash $exe);fixtureRoot=$root;checks=@();status='running'}
try {
    $v=Invoke-ZeroProcess $exe @('--quiet','--version') $root 10
    Check ($v.exitCode -eq 0 -and $v.stdout -match '^Zero \d+\.\d+\.\d+\s*$') 'version command'
    $h=Invoke-ZeroProcess $exe @('--quiet','--help') $root 10
    Check ($h.exitCode -eq 0 -and $h.stdout.Contains('--preview')) 'help command'
    & (Join-Path $PSScriptRoot 'verify-preview.ps1') -Executable $exe -Root $root
    Check $true 'visible bare file and folder previews preserve the fixture'
    [IO.File]::WriteAllText((Join-Path $info 'pending-keep.json'),'{corrupt recovery fixture}')
    $original=Get-ZeroHash (Join-Path $info 'pending-keep.json')
    $priorError=Join-Path $info 'last-error.txt'; [IO.File]::WriteAllText($priorError,'prior error stays untouched')
    $errorHash=Get-ZeroHash $priorError
    foreach ($command in @('--help','--version')) {
        $result=Run @($command) $info
        Check ($result.stdout.Contains('Zero ') -and (Get-ZeroHash $priorError) -eq $errorHash -and (Get-ZeroHash (Join-Path $info 'pending-keep.json')) -eq $original) "leading state options with $command preserve informational state"
        $null=Run @($command,'extra') $info 1
        Check ((Get-ZeroHash $priorError) -eq $errorHash -and (Get-ZeroHash (Join-Path $info 'pending-keep.json')) -eq $original) "$command trailing arguments preserve informational state"
        $missing=Join-Path $root 'missing-information-state'
        $result=Invoke-ZeroProcess $exe @('--quiet','--state-dir',$missing,'--state-id','00000000:0000000000000000:0000000000000000',$command) $root 10
        Check ($result.exitCode -eq 0 -and !(Test-Path -LiteralPath $missing)) "$command does not inspect a bound missing state directory"
    }
    $null=Run @() $info
    $null=Run @('--unsupported-option') $info 1
    Check ((Get-ZeroHash (Join-Path $info 'pending-keep.json')) -eq $original) 'empty selection and unknown option preserve recovery record'
    $recoveryFile=Join-Path $info 'untouched.bin'; [IO.File]::WriteAllText($recoveryFile,'replacement stays untouched')
    $recoveryHash=Get-ZeroHash $recoveryFile
    $null=Run @($recoveryFile) $info 1
    Check ((Get-Content -Raw (Join-Path $info 'last-error.txt')).Contains('preview needs a visible dialog')) 'bare paths require visible preview before recovery'
    $null=Run @('--process',$recoveryFile) $info 1
    Check ((Get-ZeroHash $recoveryFile) -eq $recoveryHash -and (Get-ZeroHash (Join-Path $info 'pending-keep.json')) -eq $original) 'corrupt recovery stops processing and preserves file and record'
    $sibling=Join-Path $root 'keep.txt'; [IO.File]::WriteAllText($sibling,'unselected sentinel')
    $sentinel=Get-ZeroHash $sibling
    $selected=Join-Path $files 'selected.bin'; [IO.File]::WriteAllBytes($selected,(New-Object byte[] 2097197))
    $null=Run @('--process','--receipts',$receipts,$selected) $state 1
    Check ((Test-Path -LiteralPath $selected) -and (Get-ZeroHash $sibling) -eq $sentinel) 'missing signing credential stops before selected file changes'
    $null=Run @('--init-signing-key')
    $null=Run @('--process','--receipts',$receipts,$selected)
    Check (!(Test-Path -LiteralPath $selected) -and (Get-ZeroHash $sibling) -eq $sentinel) 'selected file removed and sibling preserved'
    $public=Join-Path $root 'trusted-public.hex'; $null=Run @('--export-key',$public)
    $receipt=@(Get-ChildItem -LiteralPath $receipts -File -Filter '*.json')
    Check ($receipt.Count -eq 1) 'one receipt for one selected file'
    $null=Run @('--verify-receipt',$receipt[0].FullName,$public)
    Check $true 'receipt verifies with separately exported trusted public key'
    $tampered=Join-Path $root 'tampered.json'; $body=Get-Content -LiteralPath $receipt[0].FullName -Raw | ConvertFrom-Json
    $body.body.selected_path='changed'; Write-ZeroJson $tampered $body
    $null=Run @('--verify-receipt',$tampered,$public) $state 1
    Check ((Get-ZeroHash $sibling) -eq $sentinel) 'tampered receipt refused without processing files'
    $drop=Join-Path $root 'profile-drop'; New-Item -ItemType Directory -Path $drop | Out-Null
    foreach ($name in @('remove.tmp','keep.tmp','keep.txt')) { [IO.File]::WriteAllText((Join-Path $drop $name),'disposable profile fixture') }
    $profile='OwnedFixture'; $null=Run @('--create-profile',$profile,'--include-ext','.tmp','--exclude-name','keep*',$drop)
    $profilePath=Join-Path $state "profiles/$profile.json"; $profileHash=Get-ZeroHash $profilePath
    $null=Run @('--create-profile',$profile,$drop) $state 1
    Check ((Get-ZeroHash $profilePath) -eq $profileHash) 'duplicate profile cannot replace an existing selection'
    $null=Run @('--profile',$profile)
    Check ((Test-Path -LiteralPath $drop -PathType Container) -and !(Test-Path -LiteralPath (Join-Path $drop 'remove.tmp')) -and (Test-Path -LiteralPath (Join-Path $drop 'keep.tmp')) -and (Test-Path -LiteralPath (Join-Path $drop 'keep.txt'))) 'profile retains folder and excluded files'
    [IO.File]::WriteAllText((Join-Path $state 'profiles/Corrupt.json'),'{invalid profile}')
    $corrupt=Get-ZeroHash (Join-Path $state 'profiles/Corrupt.json'); $before=Get-ZeroHash (Join-Path $drop 'keep.tmp')
    $null=Run @('--profile','Corrupt') $state 1
    Check ((Get-ZeroHash (Join-Path $state 'profiles/Corrupt.json')) -eq $corrupt -and (Get-ZeroHash (Join-Path $drop 'keep.tmp')) -eq $before) 'corrupt profile preserved without processing replacement files'
    $null=Run @('--volume',$files) $state 1
    Check ((Get-ZeroHash $sibling) -eq $sentinel) 'whole-volume command refused'
    $report.status='passed'
} catch { $report.status='failed'; $report.error=$_.Exception.Message; throw }
finally { $report.checks=$checks.ToArray(); Write-ZeroJson (Join-Path $root 'result.json') $report }
Write-Host "Passed $($checks.Count) disposable Zero core checks. Fixtures retained at $root."
