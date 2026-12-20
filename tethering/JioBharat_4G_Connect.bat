@echo off
setlocal EnableExtensions EnableDelayedExpansion
title JioBharat V4 - 4G USB Modem Connect (*99#)

set "CONN_NAME=JioBharat 4G"
set "DIAL_NUM=*99#"
set "PBK=%APPDATA%\Microsoft\Network\Connections\Pbk\rasphone.pbk"

echo ================================================================
echo   JioBharat V4 (JBV191M2) - 1-Click 4G USB Modem Toggle
echo ================================================================
echo.

:: 1. If already connected, disconnect cleanly
rasdial | findstr /I /C:"%CONN_NAME%" >nul 2>&1
if %ERRORLEVEL%==0 (
    echo [INFO] "%CONN_NAME%" is currently CONNECTED.
    echo [INFO] Disconnecting...
    rasdial "%CONN_NAME%" /DISCONNECT
    echo.
    echo [DONE] Disconnected cleanly.
    timeout /t 3 >nul
    exit /b 0
)

:: 2. Detect live modem (SPRD Modem on MI_00, or Standard Modem attached to SPRD AT COM port)
set "MODEM_NAME="
set "MODEM_PORT="
set "MODEM_DEVID="
for /f "usebackq tokens=1,2,3 delims=|" %%A in (`powershell -NoProfile -Command ^
    "$atPorts = @(Get-PnpDevice -PresentOnly -Class Ports -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -match 'VID_1782&PID_000B&MI_00' } | ForEach-Object { if ($_.FriendlyName -match '\((COM\d+)\)') { $matches[1] } });" ^
    "$all = Get-CimInstance Win32_POTSModem -ErrorAction SilentlyContinue;" ^
    "$m = $all | Where-Object { $_.DeviceID -match 'VID_1782&PID_000B&MI_00' } | Select-Object -First 1;" ^
    "if (-not $m -and $atPorts.Count -gt 0) { $m = $all | Where-Object { $atPorts -contains $_.AttachedTo } | Select-Object -First 1 };" ^
    "if (-not $m) { $m = $all | Where-Object { $_.DeviceID -match 'VID_1782' } | Select-Object -First 1 };" ^
    "if ($m) { Write-Output ($m.Name + '|' + $m.AttachedTo + '|' + $m.DeviceID) }"`) do (
    set "MODEM_NAME=%%A"
    set "MODEM_PORT=%%B"
    set "MODEM_DEVID=%%C"
)

if "%MODEM_NAME%"=="" (
    echo [ERROR] No JioBharat V4 modem ^(SPRD Modem^) found!
    echo.
    echo Quick check:
    echo   1. Keep Mobile Data ON and USB Log ON ^(*#*#0574#*#*^).
    echo   2. Plug the JioBharat V4 into this PC with a USB data cable.
    echo   3. If it shows as "Unisoc Phone" under Universal Serial Bus devices
    echo      ^(WinUSB^) or Other devices, switch interface MI_00 to:
    echo        Device Manager ^> Update driver ^> Browse my computer
    echo        ^> Let me pick from a list ^> Modems ^> UNISOC ^> SPRD Modem
    echo.
    choice /C YN /N /M "Open Device Manager now? [Y/N]: "
    if !ERRORLEVEL!==1 start "" devmgmt.msc
    pause
    exit /b 1
)

echo [OK] Found modem : %MODEM_NAME%
echo [OK] Port        : %MODEM_PORT%
echo [OK] Device ID   : %MODEM_DEVID%

echo %MODEM_DEVID% | findstr /I /C:"MI_03" >nul 2>&1
if %ERRORLEVEL%==0 (
    echo.
    echo [WARN] This modem is bound to MI_03 ^(silent port^)!
    echo        On JioBharat V4 ^(PID_000B^), MI_00 ^(SPRD AT COM6^) is the live AT/PPP modem port.
    echo.
)

:: 3. Check if Dial-Up entry exists; if not, create it in user rasphone.pbk
set "HAS_ENTRY=0"
if exist "%PBK%" (
    findstr /I /C:"[%CONN_NAME%]" "%PBK%" >nul 2>&1
    if !ERRORLEVEL!==0 set "HAS_ENTRY=1"
)

if "%HAS_ENTRY%"=="0" (
    echo.
    echo [SETUP] Creating Windows Dial-Up profile "%CONN_NAME%" ^(%DIAL_NUM% on %MODEM_PORT%^)...
    powershell -NoProfile -Command ^
        "$pbk = $env:PBK;" ^
        "$dir = Split-Path -Parent $pbk;" ^
        "if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null };" ^
        "$entry = @(" ^
        "  '[%CONN_NAME%]'," ^
        "  'Encoding=1'," ^
        "  'PBVersion=6'," ^
        "  'Type=1'," ^
        "  'AutoLogon=0'," ^
        "  'UseRasCredentials=1'," ^
        "  'LowDateTime=0'," ^
        "  'HighDateTime=0'," ^
        "  'DialParamsUID=1001'," ^
        "  'Guid=69C7C861C4014131A9478784EAC5ED0D'," ^
        "  'VpnStrategy=0'," ^
        "  'ExcludedProtocols=0'," ^
        "  'LcpExtensions=0'," ^
        "  'DataEncryption=0'," ^
        "  'SwCompression=0'," ^
        "  'NegotiateMultilinkAlways=0'," ^
        "  'SkipDoubleDialDialog=0'," ^
        "  'DialMode=1'," ^
        "  'OverridePref=15'," ^
        "  'RedialAttempts=2'," ^
        "  'RedialSeconds=5'," ^
        "  'IdleDisconnectSeconds=0'," ^
        "  'RedialOnLinkFailure=1'," ^
        "  'CallbackMode=0'," ^
        "  'CustomDialDll='," ^
        "  'CustomDialFunc='," ^
        "  'CustomRasDialDll='," ^
        "  'ForceSecureCompartment=0'," ^
        "  'DisableIKENameEkuCheck=0'," ^
        "  'AuthenticateServer=0'," ^
        "  'ShareMsFilePrint=0'," ^
        "  'BindMsNetClient=0'," ^
        "  'SharedPhoneNumbers=0'," ^
        "  'GlobalDeviceSettings=0'," ^
        "  'PrerequisiteEntry='," ^
        "  'PrerequisitePbk='," ^
        "  'PreferredPort=%MODEM_PORT%'," ^
        "  'PreferredDevice=%MODEM_NAME%'," ^
        "  'PreferredBps=115200'," ^
        "  'PreferredHwFlow=0'," ^
        "  'PreferredProtocol=0'," ^
        "  'PreferredCompression=0'," ^
        "  'PreferredSpeaker=0'," ^
        "  'PreferredMdmProtocol=0'," ^
        "  'PreviewUserPw=0'," ^
        "  'PreviewDomain=0'," ^
        "  'PreviewPhoneNumber=0'," ^
        "  'ShowDialingProgress=1'," ^
        "  'ShowMonitorIconInTaskBar=1'," ^
        "  'CustomAuthKey=0'," ^
        "  'AuthRestrictions=128'," ^
        "  'IpPrioritizeRemote=1'," ^
        "  'IpInterfaceMetric=0'," ^
        "  'IpHeaderCompression=0'," ^
        "  'IpAddress=0.0.0.0'," ^
        "  'IpDnsAddress=0.0.0.0'," ^
        "  'IpDns2Address=0.0.0.0'," ^
        "  'IpWinsAddress=0.0.0.0'," ^
        "  'IpWins2Address=0.0.0.0'," ^
        "  'IpAssign=1'," ^
        "  'IpNameAssign=1'," ^
        "  'IpDnsFlags=0'," ^
        "  'IpNBTFlags=0'," ^
        "  'TcpWindowSize=0'," ^
        "  'UseFlags=2'," ^
        "  'IpSecFlags=0'," ^
        "  'IpDnsSuffix='," ^
        "  'Ipv6Assign=1'," ^
        "  'Ipv6Address=::'," ^
        "  'Ipv6PrefixLength=0'," ^
        "  'Ipv6PrioritizeRemote=1'," ^
        "  'Ipv6InterfaceMetric=0'," ^
        "  'Ipv6NameAssign=1'," ^
        "  'Ipv6DnsAddress=::'," ^
        "  'Ipv6Dns2Address=::'," ^
        "  'Ipv6Prefix=0000000000000000'," ^
        "  'Ipv6InterfaceId=0000000000000000'," ^
        "  'DisableClassBasedDefaultRoute=0'," ^
        "  'DisableMobility=0'," ^
        "  'NetworkOutageTime=0'," ^
        "  'NumNrptRules=0'," ^
        "  'NumRoutes=0'," ^
        "  'MEDIA=serial'," ^
        "  'Port=%MODEM_PORT%'," ^
        "  'Device=%MODEM_NAME%'," ^
        "  'ConnectBPS=115200'," ^
        "  'HwFlowControl=0'," ^
        "  'Protocol=0'," ^
        "  'Compression=0'," ^
        "  'Speaker=0'," ^
        "  'MdmProtocol=0'," ^
        "  'DEVICE=modem'," ^
        "  'PhoneNumber=%DIAL_NUM%'," ^
        "  'AreaCode='," ^
        "  'CountryCode=0'," ^
        "  'CountryID=0'," ^
        "  'UseDialingRules=0'," ^
        "  'Comment=JioBharat V4 USB 4G PPP Modem (jionet)'," ^
        "  'FriendlyName='," ^
        "  'LastSelectedPhone=0'," ^
        "  'PromoteAlternates=0'," ^
        "  'TryNextAlternateOnFail=1'," ^
        "  ''" ^
        ");" ^
        "Add-Content -Path $pbk -Value $entry -Encoding ASCII"
    echo [SETUP] Profile "%CONN_NAME%" created.
)

:: 4. Dial *99#
echo.
echo [DIAL] Connecting "%CONN_NAME%" ^(%DIAL_NUM% on %MODEM_PORT%^)...
rasdial "%CONN_NAME%" "" ""
if not %ERRORLEVEL%==0 (
    echo.
    echo [ERROR] Dial-up connection failed.
    echo   - Make sure Mobile Data is ON on the JioBharat V4.
    echo   - Make sure SPRD Modem is bound to MI_00 ^(not MI_03^).
    echo   - Or open Windows Settings ^> Network ^& internet ^> Dial-up to inspect.
    pause
    exit /b 1
)

echo.
echo [PASS] Connected! Checking IP and internet...
powershell -NoProfile -Command "Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -like '*JioBharat*' } | Format-Table InterfaceAlias, IPAddress, PrefixLength -AutoSize"
ping -n 2 1.1.1.1
echo.
echo To share this internet to your Android phone over Wi-Fi:
echo   Windows Settings ^> Network ^& internet ^> Mobile hotspot ^> ON
choice /C YN /N /M "Open Windows Mobile Hotspot settings now? [Y/N]: "
if %ERRORLEVEL%==1 start "" ms-settings:network-mobilehotspot
echo.
echo Run this .bat file again anytime to DISCONNECT.
pause
exit /b 0
