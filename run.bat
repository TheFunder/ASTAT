@echo off
setlocal
cd /d "%~dp0"
if exist "build\compose\binaries\main\app\ASTAT\ASTAT.exe" (
    start "" "build\compose\binaries\main\app\ASTAT\ASTAT.exe"
    exit /b 0
)
set "JAVA_HOME=C:\Users\vladi\AppData\Local\Android\jdk-17"
set "PATH=%JAVA_HOME%\bin;%PATH%"
set "GRADLE_BIN=C:\Users\vladi\.gradle\wrapper\dists\gradle-9.3.1-all\9ot9r568e8zfvvd4mn8rbu1j0\gradle-9.3.1\bin\gradle.bat"
call "%GRADLE_BIN%" run --no-daemon %*
