# ============================================================
#  LOCAmcp 电脑端一键打包（Windows 版，移植自手机上的 打包.sh）
#  ★ 与 打包.sh 的关键差异（已按官方二进制的真实构建参数修正）：
#     · arm64  → GOOS=android GOARCH=arm64
#     · armv7  → GOOS=linux   GOARCH=arm   GOARM=7
#     · x86_64 → GOOS=linux   GOARCH=amd64
#     原始文档 01/07 把三个都写成 GOOS=android，那是错的（arm/amd64 编不出来）
#  ★ 只落本地，绝不上传官网（要发布必须另外明确执行）
#  用法： pwsh -File build-package.ps1 -Version 2.0.5
# ============================================================
param(
    [string]$Version = '2.0.5',
    [string]$Root    = 'C:\Users\1\Documents\LOCAmcp',
    [string]$BaseZip = 'C:\Users\1\Desktop\LOCAmcp模块备份\06-成品包\LOCAmcp-v2.0.4-通用版.zip',
    [string]$Apk     = 'C:\Users\1\Desktop\LOCAmcp模块备份\06-成品包\LOCAmcp-AI-v2.0.3.apk',
    [string]$SrcBin  = 'C:\Users\1\Documents\LOCAmcp\build2',
    [string]$Overlay = 'C:\Users\1\Documents\LOCAmcp\overlay'   # 本地覆盖目录（默认生效 ✓ 里面放要替换基底的文件）
)

$ErrorActionPreference = 'Stop'
$sevenZ = 'C:\Users\1\scoop\shims\7z.exe'

function Get-ZipFileList($zip) {
    $slt = & $sevenZ l -slt $zip
    $files = @()
    $cur = $null
    foreach ($line in $slt) {
        if ($line -like 'Path = *') { $cur = $line.Substring(7).Trim() }
        elseif ($line -like 'Folder = *') {
            if ($line.Substring(9).Trim() -eq '-' -and $cur) {
                $files += ($cur -replace '\\', '/')
            }
            $cur = $null
        }
    }
    return $files
}

# ---- 版本号 → versionCode（规则：主*100 + 次*10 + 修订）----
$vc = ($Version -split '\.') | ForEach-Object { [int]$_ }
$VC = $vc[0]*100 + $vc[1]*10 + $vc[2]

$OutDir = Join-Path $Root 'out'
$Work   = Join-Path $Root "work\rel$VC"
$Mod    = Join-Path $Work 'mod'
$ZipOut = Join-Path $OutDir "LOCAmcp-v$Version-通用版.zip"

Write-Host "=== 打包 v$Version (versionCode=$VC) ===" -ForegroundColor Cyan

# ---- 0) 清场 ----
if (Test-Path $Work) { Remove-Item $Work -Recurse -Force }
New-Item -ItemType Directory -Force -Path $Mod, $OutDir | Out-Null

# ---- 1) 校验三架构编译产物 ----
$archMap = [ordered]@{ 'arm64' = 'arm64-v8a'; 'armv7' = 'armeabi-v7a'; 'x86_64' = 'x86_64' }
$binFiles = @{}
foreach ($a in $archMap.Keys) {
    $f = Join-Path $SrcBin "locamcp-$a"
    if (-not (Test-Path $f)) { throw "缺少编译产物: $f（先跑 build-all.ps1）" }
    $len = (Get-Item $f).Length
    if ($len -lt 5000000) { throw "产物异常: $a 只有 $len 字节（应 >5MB）" }
    $binFiles[$a] = $f
    Write-Host ("  二进制 {0,-7} {1,10} 字节  OK" -f $a, $len) -ForegroundColor Green
}

# ---- 2) 以上一版 zip 为结构基底 ----
if (-not (Test-Path $BaseZip)) { throw "基底 zip 不存在: $BaseZip" }
Write-Host "  基底 zip: $(Split-Path $BaseZip -Leaf)"
$baseFiles = Get-ZipFileList $BaseZip
& $sevenZ x $BaseZip "-o$Mod" -y | Out-Null
if ($LASTEXITCODE -ne 0) { throw "解包基底失败" }

# ---- 3) 可选：用手机上的真实模块文件覆盖（脚本/配置以手机为准）----
if ($Overlay -and (Test-Path $Overlay)) {
    Write-Host "  用手机模块目录覆盖: $Overlay" -ForegroundColor Yellow
    Copy-Item -Path (Join-Path $Overlay '*') -Destination $Mod -Recurse -Force
}

# ---- 3.5) 脚本里的版本号占位符 @VERSION@ 换成这次的 -Version ✓（2026-10-17 新增）
# ★ 为什么这么干：action.sh / customize.sh 里原来写死 "1.0.14" ✗
#   一版一版继承下来就再也没改过 ✓ 装模块时显示的版本号一直是错的 ✗
# ★ 为什么不在脚本里运行时读 module.prop：
#   安装脚本不该依赖外部命令（sed/head 万一缺了会影响安装 ✓）
#   构建期换掉 = 包里就是写死的正确版本 ✓ 零运行时风险 ✓
$verFiles = @('action.sh', 'customize.sh', 'common.sh', 'service.sh', 'uninstall.sh', 'watchdog.sh')
foreach ($sf in $verFiles) {
    $vp = Join-Path $Mod $sf
    if (-not (Test-Path $vp)) { continue }
    $vt = [System.IO.File]::ReadAllText($vp)
    if ($vt.Contains('@VERSION@')) {
        $vt = $vt.Replace('@VERSION@', $Version)
        [System.IO.File]::WriteAllText($vp, $vt, (New-Object System.Text.UTF8Encoding($false)))
        Write-Host "  ✓ $sf ：@VERSION@ → $Version" -ForegroundColor Green
    }
}
# ★ 兜底：还有脚本残留旧写死的版本号（1.0.1x）就报出来 ✗ 别悄悄发出去 ✓
$oldVerRe = '1\.0\.1[0-9]'
foreach ($sf in $verFiles) {
    $vp = Join-Path $Mod $sf
    if (-not (Test-Path $vp)) { continue }
    if ([System.IO.File]::ReadAllText($vp) -match $oldVerRe) {
        Write-Host "  ✗ $sf 里还有写死的旧版本号（1.0.1x）✗ 装机会显示错的版本 ✓" -ForegroundColor Red
        $fail++
    }
}

# ---- 3.7) 去掉包里的注释（2026-10-25 新增 ✓ 作者要求发版前跑 ✓）----
# ★ 为什么：.sh / .java 里的注释把内部思路、修过的 bug、版本历史全暴露了 ✗
#   （作者原话：例如 customize.sh 顶上那一大段"本次修的 bug"）
# ★ 做什么：只删【整行注释】✓ 行尾注释不碰 ✓ heredoc 里的内容一行不动 ✓
#   shebang 保留 ✓ .java 删 // 与 /* */ ✓ 字符串里的 # / // 不动 ✓
# ★ 安全检查：跑完必须 sh -n 全过 ✓（脚本：见 strip-comments.ps1 头部说明 ✓）
$stripTool = Join-Path $Root 'strip-comments.ps1'
if (-not (Test-Path $stripTool)) { throw "找不到 strip-comments.ps1（应放在 $Root 下）→ 注释没删 ✗ 别打包" }
Write-Host "=== 去掉脚本注释 ===" -ForegroundColor Cyan
try {
    & $stripTool -Dir $Mod
} catch {
    throw "去注释失败：$($_.Exception.Message)"
}
# ---- 4) 放入三架构二进制 ----
foreach ($a in $archMap.Keys) {
    $dstDir = Join-Path $Mod "bin\$($archMap[$a])"
    New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
    Copy-Item -LiteralPath $binFiles[$a] -Destination (Join-Path $dstDir 'locamcp') -Force
}

# ---- 5) 客户端 APK —— 【不再打包进模块】✗（作者要求 2026-10-17 ✓）----
# ★ 为什么删掉：
#   ① 减小模块体积（APK 有 4.5MB ✓）
#   ② 少一个可被篡改的文件 ✓
#   ③ 破解者那个换皮包也是【没有 APK】的 ✓ 我们比他更干净 ✓
# ★ 副作用（重要 ✗ 必须知道）：
#   模块不再自动安装客户端 APK ✓ 买家要【自己装】✓
#   customize.sh / service.sh / action.sh 里三处安装逻辑都有 [ -f ... ] 守卫 ✓
#   所以删掉后只是"跳过安装"✓ 不会报错 ✓ 不会影响模块本身 ✓
$appDir = Join-Path $Mod 'app'
if (Test-Path $appDir) {
    Remove-Item -LiteralPath $appDir -Recurse -Force
    Write-Host "  ✓ 已移除 app/（APK 与 app/ver 不再打包 ✓ 买家自行安装 ✓）" -ForegroundColor Yellow
} else {
    Write-Host "  · app/ 本来就不在 ✓"
}

# ---- 6) module.prop 版本 ----
$mp = Join-Path $Mod 'module.prop'
$prop = [System.IO.File]::ReadAllText($mp)
$prop = $prop -replace '(?m)^version=.*', "version=v$Version"
$prop = $prop -replace '(?m)^versionCode=.*', "versionCode=$VC"
[System.IO.File]::WriteAllText($mp, $prop, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "--- module.prop ---"
($prop.Trim() -split "`n") | ForEach-Object { "  $_" }

# ---- 6.5) 封印身份文件（seal.txt 必须在 zip 根目录 ✓ 模块启动时要读 ✓）----
# ★ seal.txt 和二进制在同一目录（build-all.ps1 的 $Out）✗ 不是 $OutDir ✓
$firstArch = @($archMap.Keys)[0]
$sealSrc = Join-Path (Split-Path $binFiles[$firstArch] -Parent) 'seal.txt'
if (-not (Test-Path $sealSrc)) { $sealSrc = Join-Path $OutDir 'seal.txt' }
if (Test-Path $sealSrc) {
    Copy-Item -LiteralPath $sealSrc -Destination (Join-Path $Mod 'seal.txt') -Force
    Write-Host "  ✓ seal.txt 已放进包根目录" -ForegroundColor Green
} else {
    Write-Host "  ✗ 没有 seal.txt ✗ 这个包没有防篡改能力！先跑 build-all.ps1 -Version $Version" -ForegroundColor Red
    $fail++
}
# ---- 6.8) 生成 seal.list + 用清单重新封印二进制 ✓（2026-10-17 新增）
# ★ 为什么必须在【这里】而不是 build-all：
#   seal.list 要收录装配好的模块目录里所有文件 ✗ 目录在打包时才齐 ✓
# ★ 为什么必须【重新】封印：
#   build-all 封的是"只算二进制正文"的旧哈希 ✗
#   这里要用"正文 + seal.list"的新哈希 ✓ 覆盖掉 ✓
$sealtool = 'C:\Users\1\Documents\LOCAmcp\sealtool\sealtool.exe'
if (-not (Test-Path $sealtool)) { throw "找不到 sealtool.exe: $sealtool" }
Write-Host "=== 生成 seal.list 并重新封印 ===" -ForegroundColor Cyan
$listOut = & $sealtool list $Mod 2>&1
$listOut | ForEach-Object { "  $_" }
if ($LASTEXITCODE -ne 0) { throw "生成 seal.list 失败" }
$sealListPath = Join-Path $Mod 'seal.list'
if (-not (Test-Path $sealListPath)) { throw "seal.list 没生成出来 ✗" }

# ---- 6.85) ★ 2026-10-25 修漏：把 sealtool 跳过的【可执行文件】补进清单 ----
# ★ 为什么必须补（作者实测"改了文件既不拦也不报"，根因就在这里 ✗）：
#   sealtool list 会把 bin/ 下的"二进制"全跳过 ✗
#     3 个 locamcp → 不能进清单（封印会在末尾追加 56 字节 → 哈希必然变 ✗）
#                    它们由①二进制封印单独保护 ✓
#     4 个 qjs    → ★ 必须进清单 ✗ js_run 会以 root 身份直接执行它 ✓
#                    换掉 bin/qjs 等于给破解者一个 root 后门 ✓ 之前完全没保护 ✗
#   META-INF 不进清单 ✓（Magisk/APatch 安装时未必保留 ✓ 进了会误报 ✗）
#   module.prop / seal.txt 由②③身份与版本校验单独保护 ✓
$declared = @{}
foreach ($ln in [System.IO.File]::ReadAllLines($sealListPath)) {
    $m = [regex]::Match($ln, '^([0-9a-fA-F]{64})\s+(.+)$')
    if ($m.Success) { $declared[$m.Groups[2].Value.Trim()] = $true }
}
$extra = New-Object System.Collections.Generic.List[string]
$binRoot = Join-Path $Mod 'bin'
if (Test-Path $binRoot) {
    foreach ($f in Get-ChildItem $binRoot -Recurse -File) {
        if ($f.Name -eq 'locamcp') { continue }
        $rel = ($f.FullName.Substring($Mod.Length).TrimStart('\', '/')) -replace '\\', '/'
        if ($declared.ContainsKey($rel)) { continue }
        $h = (Get-FileHash $f.FullName -Algorithm SHA256).Hash.ToLower()
        $extra.Add("$h   $rel")
    }
}
if ($extra.Count -gt 0) {
    $txt = [System.IO.File]::ReadAllText($sealListPath).TrimEnd("`r", "`n")
    $txt += "`n" + ($extra -join "`n") + "`n"
    [System.IO.File]::WriteAllText($sealListPath, $txt, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "  ✓ 补进 seal.list：$($extra.Count) 个文件（sealtool 跳过的可执行文件 ✓）" -ForegroundColor Green
    foreach ($e in $extra) { Write-Host ("      " + ($e -split '\s+', 2)[1]) -ForegroundColor DarkGray }
}

foreach ($a in $archMap.Keys) {
    $bin = $binFiles[$a]
    $target = Join-Path $Mod ("bin/" + $archMap[$a] + "/locamcp")
    Copy-Item -LiteralPath $bin -Destination $target -Force
    $r = & $sealtool seal $target "v$Version" $VC $sealListPath 2>&1
    if ($LASTEXITCODE -ne 0) { Write-Host "  ✗ 封印失败 $a" -ForegroundColor Red; $r | ForEach-Object { "      $_" }; $fail++ }
    else { Write-Host ("  ✓ {0,-7} 已用清单重新封印 {1,10} 字节" -f $a, (Get-Item $target).Length) -ForegroundColor Green }
}
$env:SEAL_IDENTITY_OUT = Join-Path $Mod 'seal.txt'
& $sealtool seal (Join-Path $Mod 'bin/arm64-v8a/locamcp') "v$Version" $VC $sealListPath 2>&1 | Out-Null
Copy-Item -LiteralPath (Join-Path $OutDir 'seal.txt') -Destination (Join-Path $Mod 'seal.txt') -Force -ErrorAction SilentlyContinue
$env:SEAL_IDENTITY_OUT = $null
# ---- 7) 打 zip（第一层直接是 module.prop，绝不能多包一层）----
if (Test-Path $ZipOut) { Remove-Item $ZipOut -Force }
Push-Location $Mod
& $sevenZ a -tzip -mx=9 $ZipOut . | Out-Null
$zrc = $LASTEXITCODE
Pop-Location
if ($zrc -ne 0) { throw "打包失败" }
Write-Host "  → $ZipOut  $((Get-Item $ZipOut).Length) 字节" -ForegroundColor Green

# ---- 8) 自检 ----
Write-Host "=== 自检 ===" -ForegroundColor Cyan
$newFiles = Get-ZipFileList $ZipOut
Write-Host "  zip 内文件数: $($newFiles.Count)（基底 $($baseFiles.Count)）"

$fail = 0
if ($newFiles -contains 'seal.txt') {
    Write-Host "  ✓ seal.txt 在根目录（防篡改 ✓）" -ForegroundColor Green
} else { Write-Host "  ✗ 包根没有 seal.txt ✗ 模块会拒绝启动！" -ForegroundColor Red; $fail++ }
if ($newFiles -contains 'module.prop') {
    Write-Host "  ✓ module.prop 在根目录（Magisk 可装）" -ForegroundColor Green
} else { Write-Host "  ✗ module.prop 不在根目录！" -ForegroundColor Red; $fail++ }

foreach ($a in $archMap.Keys) {
    $pat = "bin/$($archMap[$a])/locamcp"
    if ($newFiles -contains $pat) { Write-Host "  ✓ $pat" -ForegroundColor Green }
    else { Write-Host "  ✗ 缺 $pat" -ForegroundColor Red; $fail++ }
}
if (-not ($newFiles -contains 'app/LOCAmcp.apk')) { Write-Host "  ✓ 包内没有 APK ✓（按作者要求 ✓ 买家自行安装）" -ForegroundColor Green }
else { Write-Host "  ✗ 包里还有 APK ✗（应该删掉 ✓）" -ForegroundColor Red; $fail++ }

# 与基底逐文件比对：基底有、新包没有的 = 漏文件
# ★ 白名单：这些文件是【故意删掉】的 ✗ 不算"漏" ✓
#   app/LOCAmcp.apk + app/ver —— 按作者要求不再打包进模块 ✓
#   （模块里三处安装逻辑都有 [ -f ] 守卫 ✓ 删掉只是跳过安装 ✓）
$deliberatelyRemoved = @('app/LOCAmcp.apk', 'app/ver')
$missing = $baseFiles | Where-Object { $newFiles -notcontains $_ -and $deliberatelyRemoved -notcontains $_ }
if ($missing) {
    Write-Host "  ✗ 相比基底漏了 $($missing.Count) 个文件：" -ForegroundColor Red
    $missing | ForEach-Object { "      $_" }
    $fail++
} else {
    Write-Host "  ✓ 基底里的 $($baseFiles.Count) 个文件一个没漏" -ForegroundColor Green
}

# 二进制加密效果自查（铁律：编完必须检查产物，别只看退出码 0）
# ★ 2026-10-11 改：原来查的是明文字面量 'update_fetch' ✗
#   但全量加密后所有字符串都被 deob 包住了 ✗ 二进制里当然找不到它 ✓
#   所以改成【直接度量加密效果】✗ 这才是真正该守的红线 ✓
#   ⚠ 必须用 UTF8 读 ✗ 用 ASCII 读中文会变乱码，统计全错 ✓
foreach ($a in $archMap.Keys) {
    $txt = [System.Text.Encoding]::UTF8.GetString([System.IO.File]::ReadAllBytes($binFiles[$a]))
    $cjk  = ([regex]::Matches($txt, '[\u4e00-\u9fa5]{2,}')).Count
    $sens = 0
    foreach ($w in @('卡密', '授权', '会员', '激活', '到期', '购买', '付费')) {
        $sens += ([regex]::Matches($txt, [regex]::Escape($w))).Count
    }
    $priv = ([regex]::Matches($txt, '/data/adb/locamcp-mcp/')).Count
    $ptype = ([regex]::Matches($txt, 'main\.Tool\b')).Count
    $okAll = ($cjk -le 300) -and ($sens -eq 0) -and ($priv -eq 0) -and ($ptype -eq 0)
    if ($okAll) {
        Write-Host ("  ✓ {0,-7} 明文中文={1} 敏感词=0 私有路径=0 标识符已混淆" -f $a, $cjk) -ForegroundColor Green
    } else {
        Write-Host ("  ✗ {0,-7} 明文中文={1} 敏感词={2} 私有路径={3} 未混淆标识符={4}" -f $a, $cjk, $sens, $priv, $ptype) -ForegroundColor Red
        $fail++
    }
}

# ---- 9) 写 SHA256 ----
$shaFile = Join-Path $OutDir "SHA256-v$Version.txt"
$lines = @()
$lines += "$((Get-FileHash $ZipOut -Algorithm SHA256).Hash.ToLower())  $(Split-Path $ZipOut -Leaf)"
foreach ($a in @('arm64','armv7','x86_64')) {
    $lines += "$((Get-FileHash $binFiles[$a] -Algorithm SHA256).Hash.ToLower())  r$VC-locamcp-$a"
}
[System.IO.File]::WriteAllText($shaFile, ($lines -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))
Write-Host "--- SHA256-v$Version.txt ---"
$lines | ForEach-Object { "  $_" }

if ($fail -gt 0) { Write-Host "=== ✗ 自检有 $fail 项不通过，别用这个包 ===" -ForegroundColor Red; exit 1 }
Write-Host "=== ✓ 全部自检通过（★ 没有上传官网，也没碰任何服务器 ★）===" -ForegroundColor Cyan
