# ============================================================
#  LOCAmcp 电脑端三架构编译（Windows 版）
#  ★ 参数按官方二进制的真实构建信息校正（从 bin/*/locamcp 里读出来的）：
#      arm64 : GOOS=android GOARCH=arm64  GOARM64=v8.0  CGO_ENABLED=0
#      armv7 : GOOS=linux   GOARCH=arm    GOARM=7      CGO_ENABLED=0
#      x86_64: GOOS=linux   GOARCH=amd64  GOAMD64=v1   CGO_ENABLED=0
#     统一 -tags netgo,osusergo -trimpath -ldflags "-s -w"
#  ★ 依赖必须锁 golang.org/x/crypto v0.57.0（官方用的就是这版）
#     源码里 tools_site.go 引了 golang.org/x/crypto/ssh；
#     而备份里的 go.mod 没有这条 require → 不锁就会自动拉最新的 v0.58.0，编出来不是同一个东西
#  用法： pwsh -File build-all.ps1
# ============================================================
param(
    [string]$Src  = 'C:\Users\1\Desktop\LOCAmcp模块备份\02-源码\模块Go源码-mymcp-src',
    [string]$Work = 'C:\Users\1\Documents\LOCAmcp\mymcp-src',
    [string]$Out  = 'C:\Users\1\Documents\LOCAmcp\build2',
    # ★ 默认开启混淆（发布用）✗ 调试时加 -NoObfuscate 关掉 ✓
    [string]$Version = "0.0.0",
    [switch]$NoObfuscate
)

$ErrorActionPreference = 'Stop'
Write-Host "=== LOCAmcp 三架构编译 ===" -ForegroundColor Cyan

# ---- 1) 同步源码到工作副本 ----
if (-not (Test-Path $Work)) { New-Item -ItemType Directory -Force -Path $Work | Out-Null }
$copied = 0
foreach ($f in (Get-ChildItem -LiteralPath $Src -Filter *.go -File)) {
    $dst = Join-Path $Work $f.Name
    if (-not (Test-Path $dst) -or (Get-FileHash $f.FullName).Hash -ne (Get-FileHash $dst).Hash) {
        Copy-Item -LiteralPath $f.FullName -Destination $dst -Force
        $copied++
    }
}
Write-Host "  源码同步: 新增/更新 $copied 个 .go（共 $((Get-ChildItem -LiteralPath $Work -Filter *.go).Count) 个）"
if (-not (Test-Path $Out)) { New-Item -ItemType Directory -Force -Path $Out | Out-Null }

# ---- 2) 锁定依赖版本 ----
$goMod = Join-Path $Work 'go.mod'
$desired = "module locamcp`n`ngo 1.27`n`nrequire golang.org/x/crypto v0.57.0`n"
[System.IO.File]::WriteAllText($goMod, $desired, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "  go.mod 已锁定 x/crypto v0.57.0"

# ---- 3) 环境 ----
$env:CGO_ENABLED = '0'
$env:GOFLAGS     = '-mod=mod'
$env:GOPROXY     = 'https://goproxy.cn,direct'
$env:GOSUMDB     = 'off'

$specs = @(
    @{ n='arm64';  goos='android'; goarch='arm64'; extra=@{ GOARM64='v8.0' } },
    @{ n='armv7';  goos='linux';   goarch='arm';   extra=@{ GOARM='7' } },
    @{ n='x86_64'; goos='linux';   goarch='amd64'; extra=@{ GOAMD64='v1' } }
)

# ---- 3.5) 混淆器（garble）----
# ★ 发布版【默认开启】✗ 调试时可以 -NoObfuscate 关掉 ✓
#   garble 会：
#     · 把所有包名/类型名/函数名/变量名换成无意义标识符 ✓
#     · 去掉文件路径与行号信息 ✓
#     · 让静态分析里"按名字找关键函数"这条路走不通 ✓
#   实测：garble -tiny 的产物【比普通构建还小】（10.8MB vs 11.3MB ✓）
#   注意：不要用 -literals ✗ 本模块字符串太多，体积会涨到 4 倍（49MB）✗
#         字符串加密我们已经自己做了（AES-256-CTR ✓ 见 license.go ✓）
$Obfuscate = -not $NoObfuscate
$garbleExe = Join-Path (go env GOPATH) 'bin\garble.exe'
if ($Obfuscate -and -not (Test-Path $garbleExe)) {
    Write-Host "  未找到 garble ✗ 尝试安装..." -ForegroundColor Yellow
    & go install mvdan.cc/garble@latest 2>&1 | Select-Object -Last 2 | ForEach-Object { "      $_" }
}
$UseGarble = $Obfuscate -and (Test-Path $garbleExe)
if ($UseGarble) {
    Write-Host "  混淆: 已开启（garble -tiny ✓ 标识符全混淆 ✓）" -ForegroundColor Green
} elseif ($Obfuscate) {
    Write-Host "  混淆: ✗ 开启失败（garble 没装上）→ 退回普通构建（字符串加密仍生效 ✓）" -ForegroundColor Yellow
} else {
    Write-Host "  混淆: 已关闭（调试构建 ✓）" -ForegroundColor Yellow
}

Push-Location $Work
foreach ($s in $specs) {
    $env:GOOS = $s.goos; $env:GOARCH = $s.goarch
    foreach ($k in @('GOARM64','GOARM','GOAMD64')) { if (Test-Path "Env:$k") { Remove-Item "Env:$k" } }
    foreach ($k in $s.extra.Keys) { Set-Item -Path "Env:$k" -Value $s.extra[$k] }

    $outFile = Join-Path $Out "locamcp-$($s.n)"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    if ($UseGarble) {
        # garble 的调用方式与 go build 兼容 ✓ -tiny 相当于更强的 -s -w ✓
        $err = & $garbleExe -tiny build -tags netgo,osusergo -trimpath -o $outFile . 2>&1
    } else {
        $err = & go build -tags netgo,osusergo -trimpath -ldflags '-s -w' -o $outFile . 2>&1
    }
    $code = $LASTEXITCODE
    $sw.Stop()

    if ($code -ne 0 -or -not (Test-Path $outFile)) {
        Write-Host "  ✗ $($s.n) 编译失败 (exit=$code)" -ForegroundColor Red
        $err | ForEach-Object { "      $_" }
        Pop-Location
        throw "$($s.n) 编译失败"
    }
    $len = (Get-Item $outFile).Length
    if ($len -lt 5000000) { Pop-Location; throw "$($s.n) 产物异常（$len 字节）" }
    Write-Host ("  ✓ {0,-7} goos={1,-8} {2,10} 字节  {3}s" -f $s.n, $s.goos, $len, [math]::Round($sw.Elapsed.TotalSeconds,1)) -ForegroundColor Green
}
Pop-Location

# ---- 3.8) 封印（把整包哈希 + 身份 + 版本烙进二进制 ✓）----
# ★ 为什么在编译后做：必须对【最终字节】算哈希 ✗ 编完才有最终字节 ✓
# ★ 封印后文件末尾多 56 字节 ✓ ELF 允许尾部附加数据 ✓ 不影响执行 ✓
$sealtool = 'C:\Users\1\Documents\LOCAmcp\sealtool\sealtool.exe'
if (Test-Path $sealtool) {
    # ★ 公式必须和 build-package.ps1 完全一致 ✗ 否则 seal.txt 和 module.prop 的
    #   versionCode 对不上 → 模块启动自检会失败 → 直接拒绝启动（发出去就是砖头 ✗✓）
    #   实测踩过一次：我这边算 20023，打包那边算 223 ✗ 差点发布 ✗
    $vc = 0
    $pv = $Version -split '\.'
    if ($pv.Count -ge 3) {
        $vc = ([int]$pv[0])*100 + ([int]$pv[1])*10 + ([int]$pv[2])
    } elseif ($pv.Count -eq 2) {
        $vc = ([int]$pv[0])*100 + ([int]$pv[1])*10
    } elseif ($pv.Count -eq 1) {
        $vc = ([int]$pv[0])*100
    }
    Write-Host "=== 封印（v$Version / code $vc）===" -ForegroundColor Cyan
    $sealTxt = Join-Path $Out 'seal.txt'
    $env:SEAL_IDENTITY_OUT = $sealTxt
    foreach ($s in $specs) {
        $f = Join-Path $Out "locamcp-$($s.n)"
        $r = & $sealtool seal $f "v$Version" $vc 2>&1
        if ($LASTEXITCODE -ne 0) { Write-Host "  ✗ 封印失败 $($s.n)" -ForegroundColor Red; $r | ForEach-Object { "      $_" }; throw "封印失败" }
        $sz = (Get-Item $f).Length
        Write-Host ("  ✓ {0,-7} 封印完成 {1,10} 字节" -f $s.n, $sz) -ForegroundColor Green
    }
    $env:SEAL_IDENTITY_OUT = $null
    if (Test-Path $sealTxt) { Write-Host "  ✓ 身份文件: $sealTxt" -ForegroundColor Green }
} else {
    Write-Host "  ✗ 找不到 sealtool.exe ✗ 跳过封印（这次发布的包没有防篡改能力！）" -ForegroundColor Red
    Write-Host "     放到: $sealtool" -ForegroundColor Yellow
}

# ---- 4) 防破解自查 ----
# ★ 这几项是【直接度量混淆效果】的 ✗ 比看某个标记串靠谱得多 ✓
#   ① 标识符已混淆：main.Tool 这类名字必须找不到 ✓
#   ② 旧弱混淆 payload 必须消失（它是旧版授权地址的 base64 ✓）
#   ③ 明文中文串要少：这些才是真正会暴露逻辑的东西 ✗
#      剩下的一般都是 Go 标准库自带的表（日文年号 / CJK 字符范围 ✓）无害 ✓
#      阈值 300 ✗ 超过就说明有大批字符串没被加密 ✓
#   ④ 敏感词必须为 0：卡密 / 授权 / 会员 / 激活 ✓
#   ⑤ 模块私有路径必须为 0：/data/adb/locamcp-mcp/ 下有什么文件不能让人看到 ✓
Write-Host "=== 防破解自查 ===" -ForegroundColor Cyan
$allOK = $true
foreach ($s in $specs) {
    $f = Join-Path $Out "locamcp-$($s.n)"
    $bytes = [System.IO.File]::ReadAllBytes($f)
    # ★ 必须用 UTF8 读 ✗ 用 ASCII 会把中文变成乱码，统计全错 ✓
    $txt = [System.Text.Encoding]::UTF8.GetString($bytes)

    $plainType = ([regex]::Matches($txt, 'main\.Tool\b')).Count
    $oldLeak   = ([regex]::Matches($txt, 'b1IxFPCY7s\+TaUcmGfjI9o9vT3sQ88O0')).Count
    $cjk       = ([regex]::Matches($txt, '[\u4e00-\u9fa5]{2,}')).Count
    $sens      = 0
    foreach ($w in @('卡密', '授权', '会员', '激活', '到期', '购买', '付费')) {
        $sens += ([regex]::Matches($txt, [regex]::Escape($w))).Count
    }
    $privPath  = ([regex]::Matches($txt, '/data/adb/locamcp-mcp/')).Count

    $m1 = if ($plainType -eq 0) { 'OK' } else { "X $plainType" }
    $m2 = if ($oldLeak -eq 0) { 'OK' } else { "X $oldLeak" }
    $m3 = if ($cjk -le 300) { "OK $cjk" } else { "X $cjk" }
    $m4 = if ($sens -eq 0) { 'OK' } else { "X $sens" }
    $m5 = if ($privPath -eq 0) { 'OK' } else { "X $privPath" }

    if ($plainType -gt 0 -or $oldLeak -gt 0 -or $cjk -gt 300 -or $sens -gt 0 -or $privPath -gt 0) { $allOK = $false }
    Write-Host ("  {0,-7} 标识符={1,-7} 旧payload={2,-7} 明文中文={3,-9} 敏感词={4,-7} 私有路径={5}" -f $s.n, $m1, $m2, $m3, $m4, $m5)
}
if (-not $allOK) {
    Write-Host "  X 自查未通过 X 【不要发布】X 先查是哪一类漏了" -ForegroundColor Red
} else {
    Write-Host "  OK 五项防破解自查全部通过 OK 可以发布" -ForegroundColor Green
}Write-Host "=== 编译完成 ===" -ForegroundColor Cyan
