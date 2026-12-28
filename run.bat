@echo off
setlocal
cd /d "%~dp0"
if exist "build\compose\binaries\main\app\ASTAT\ASTAT.exe" (
    start "" "build\compose\binaries\main\app\ASTAT\ASTAT.exe"
    exit /b 0
)
if defined JAVA_HOME (
    set "PATH=%JAVA_HOME%\bin;%PATH%"
)
if exist "gradlew.bat" (
    call "gradlew.bat" run --no-daemon %*
    exit /b %ERRORLEVEL%
)
where gradle >nul 2>&1
if errorlevel 1 (
    echo [ASTAT] gradle not found on PATH and gradlew.bat is missing. Set JAVA_HOME and install Gradle.
    exit /b 1
)
call gradle run --no-daemon %*
