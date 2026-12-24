@echo off
chcp 65001 >nul
set "EXE_PATH=%~dp0dist\CDriveCleaner.exe"
if not exist "%EXE_PATH%" (
    echo [错误] 未找到已发布程序: "%EXE_PATH%"
    echo 请先执行发布命令:
    echo   dotnet publish D:\CDriveCleaner\src\CDriveCleaner\CDriveCleaner.csproj -c Release -o D:\CDriveCleaner\dist --self-contained false
    pause
    exit /b 1
)
start "" "%EXE_PATH%"
