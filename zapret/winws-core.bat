@echo off
chcp 65001 > nul
setlocal EnableExtensions

cd /d "%~dp0"

set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
set "LUA=%~dp0lua\"

if not exist "%LISTS%ipset-exclude-user.txt" echo 203.0.113.113/32>"%LISTS%ipset-exclude-user.txt"
if not exist "%LISTS%list-general-user.txt" (
    echo # Never leave this file empty>"%LISTS%list-general-user.txt"
    echo domain.example.abc>>"%LISTS%list-general-user.txt"
)
if not exist "%LISTS%list-exclude-user.txt" echo domain.example.abc>"%LISTS%list-exclude-user.txt"

call :load_game_filter
call :load_youtube_ws

echo winws-core: YouTube WS mode = %YoutubeWSMode%, GameFilter TCP = %GameFilterTCP%, UDP = %GameFilterUDP%

cd /d "%BIN%"

"%BIN%winws2.exe" --wf-tcp-out=80,443,2053,2083,2087,2096,8443,%GameFilterTCP% --wf-udp-out=443,19294-19344,50000-50100,%GameFilterUDP% %YoutubeWSOptions% --blob=zero4:0x00000000 --lua-init=@"%LUA%blobs.lua" --lua-init=@"%LUA%zapret-lib.lua" --lua-init=@"%LUA%zapret-antidpi.lua" --template=i --ipset-exclude="%LISTS%ipset-exclude.txt" --ipset-exclude="%LISTS%ipset-exclude-user.txt" --new --template=h --hostlist-exclude="%LISTS%list-exclude.txt" --hostlist-exclude="%LISTS%list-exclude-user.txt" --import=i --new %YoutubeWSProfile% --name="Domain Quic" --filter-udp=443 --hostlist="%LISTS%list-general.txt" --hostlist="%LISTS%list-general-user.txt" --import=h --payload=quic_initial --lua-desync=fake:blob=quic_google:repeats=6 --new --name="Discord Voice" --filter-udp=19294-19344,50000-50100 --filter-l7=discord,stun --payload=discord_ip_discovery,stun --lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6 --new --name="Discord Media" --filter-tcp=2053,2083,2087,2096,8443 --hostlist-domains=discord.media --payload=tls_client_hello --lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google --new --name="Youtube" --filter-tcp=443 --hostlist="%LISTS%list-google.txt" --payload=tls_client_hello --lua-desync=fake:blob=zero4:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=11 --lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=11 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero --new --name="Domain TLS" --filter-tcp=80,443 --hostlist="%LISTS%list-general.txt" --hostlist="%LISTS%list-general-user.txt" --import=h --payload=tls_client_hello,http_req --lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda --new --name="Telegram CF" --filter-tcp=80,443 --hostlist="%LISTS%list-telegram.txt" --payload=tls_client_hello,http_req --lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=8 --lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero --new --name="IP Quic" --filter-udp=443 --ipset="%LISTS%ipset-all.txt" --import=h --payload=quic_initial --lua-desync=fake:blob=quic_google:repeats=6 --new --name="IP TLS" --filter-tcp=80,443,8443 --ipset="%LISTS%ipset-all.txt" --import=h --payload=tls_client_hello,http_req --lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda --new --name="GameFilter TCP" --filter-tcp=%GameFilterTCP% --ipset="%LISTS%ipset-all.txt" --import=i --out-range=-n3 --payload=all --lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda:payload=all --new --name="GameFilter UDP" --filter-udp=%GameFilterUDP% --ipset="%LISTS%ipset-all.txt" --import=i --out-range=-n2 --payload=all --lua-desync=fake:blob=ACTIVE_GAME:repeats=12:payload=all
exit /b %ERRORLEVEL%


:load_game_filter
set "GameFilterMode=disabled"
set "GameFilterTCPRange=1024-65535"
set "GameFilterUDPRange=1024-65535"
set "GameFilterTCP=12"
set "GameFilterUDP=12"
set "GameFilter=12"
set "gameFlagFile=%~dp0utils\game_filter.enabled"
if not exist "%gameFlagFile%" exit /b 0

set "GameFilterTCPCandidate="
set "GameFilterUDPCandidate="
for /f "usebackq tokens=1,* delims==" %%A in ("%gameFlagFile%") do (
    if /i "%%A"=="mode" set "GameFilterMode=%%B"
    if /i "%%A"=="all" set "GameFilterMode=all"
    if /i "%%A"=="udp" (
        if "%%B"=="" (set "GameFilterMode=udp") else set "GameFilterUDPCandidate=%%B"
    )
    if /i "%%A"=="tcp" (
        if "%%B"=="" (set "GameFilterMode=tcp") else set "GameFilterTCPCandidate=%%B"
    )
)

call :validate_game_filter_range "%GameFilterTCPCandidate%"
if defined ValidatedGameFilterRange set "GameFilterTCPRange=%ValidatedGameFilterRange%"
call :validate_game_filter_range "%GameFilterUDPCandidate%"
if defined ValidatedGameFilterRange set "GameFilterUDPRange=%ValidatedGameFilterRange%"

if /i "%GameFilterMode%"=="all" (
    set "GameFilter=%GameFilterTCPRange%"
    set "GameFilterTCP=%GameFilterTCPRange%"
    set "GameFilterUDP=%GameFilterUDPRange%"
) else if /i "%GameFilterMode%"=="tcp" (
    set "GameFilter=%GameFilterTCPRange%"
    set "GameFilterTCP=%GameFilterTCPRange%"
) else if /i "%GameFilterMode%"=="udp" (
    set "GameFilter=%GameFilterUDPRange%"
    set "GameFilterUDP=%GameFilterUDPRange%"
)
exit /b 0

:validate_game_filter_range
set "ValidatedGameFilterRange="
setlocal EnableDelayedExpansion
set "GameFilterRangeToValidate=%~1"
set "GameFilterRangeToValidate=!GameFilterRangeToValidate: =!"
if not defined GameFilterRangeToValidate exit /b
for %%A in ("!GameFilterRangeToValidate:,=" "!") do (
    call :gf_validate_item "%%~A"
    if not defined GameFilterRangeItemValid exit /b
)
endlocal & set "ValidatedGameFilterRange=%GameFilterRangeToValidate%"
exit /b

:gf_validate_item
set "GameFilterRangeItemValid="
setlocal EnableDelayedExpansion
set "GameFilterRangeItem=%~1"
echo(!GameFilterRangeItem!| findstr /r /x /c:"[1-9][0-9]*" /c:"[1-9][0-9]*-[1-9][0-9]*" > nul || exit /b
for /f "tokens=1,2 delims=-" %%A in ("!GameFilterRangeItem!") do (
    set "GameFilterRangeStart=%%A"
    set "GameFilterRangeEnd=%%B"
)
if not defined GameFilterRangeEnd set "GameFilterRangeEnd=!GameFilterRangeStart!"
if not "!GameFilterRangeStart:~5,1!"=="" exit /b
if not "!GameFilterRangeEnd:~5,1!"=="" exit /b
set /a GameFilterRangeStartNumber=GameFilterRangeStart, GameFilterRangeEndNumber=GameFilterRangeEnd
if !GameFilterRangeStartNumber! gtr 65535 exit /b
if !GameFilterRangeEndNumber! gtr 65535 exit /b
if !GameFilterRangeStartNumber! gtr !GameFilterRangeEndNumber! exit /b
endlocal & set "GameFilterRangeItemValid=1"
exit /b

:load_youtube_ws
set "YoutubeWSFile=%~dp0utils\youtube_ws.enabled"
set "YoutubeWSRequestedMode="
set "YoutubeWSMode=disabled"
set "YoutubeWSActions="
set "YoutubeWSExtra="
set "YoutubeWSOptions="
set "YoutubeWSProfile="

for /f "tokens=2 delims==" %%A in ('findstr /i /r /x /c:"mode=[a-z][a-z0-9-]*" "%YoutubeWSFile%" 2^>nul') do set "YoutubeWSRequestedMode=%%A"
if not exist "%YoutubeWSFile%" set "YoutubeWSRequestedMode=ws-disorder"

if /i "%YoutubeWSRequestedMode%"=="disabled" exit /b 0
if /i "%YoutubeWSRequestedMode%"=="ws-fake" goto :ws_mode_fake
if /i "%YoutubeWSRequestedMode%"=="ws-disorder" goto :ws_mode_disorder
if /i "%YoutubeWSRequestedMode%"=="ws-disorder2" goto :ws_mode_disorder2
echo winws-core: unknown YouTube WS mode "%YoutubeWSRequestedMode%" - YouTube WS disabled
exit /b 0

:ws_mode_fake
set "YoutubeWSMode=ws-fake"
set "YoutubeWSActions=--lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero"
set "YoutubeWSExtra=--blob=gz:0x00000000"
goto :ws_finish

:ws_mode_disorder
set "YoutubeWSMode=ws-disorder"
set "YoutubeWSActions=--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero"
goto :ws_finish

:ws_mode_disorder2
set "YoutubeWSMode=ws-disorder2"
set "YoutubeWSActions=--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero"

:ws_finish
set "YoutubeWSOptions=--wf-tcp-empty=1 --ipcache-hostname=1 --lua-init=@"..\lua\wssize-compensate.lua" --lua-init=@"..\lua\wssize-retry.lua""
if defined YoutubeWSExtra set "YoutubeWSOptions=%YoutubeWSOptions% %YoutubeWSExtra%"
set "YoutubeWSProfile=--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all --in-range=-s1 --lua-desync=wssize_first_retry --lua-desync=wssize_compensate --in-range=x --lua-desync=wssize:wsize=1:scale=1 --payload=tls_client_hello %YoutubeWSActions% --new"
exit /b 0
