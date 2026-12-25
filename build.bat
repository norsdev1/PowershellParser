@echo off
rem Build PowerShellParser with MinGW-w64 (g++ and windres on PATH)
if not exist build mkdir build
windres -I res res\app.rc -O coff -o build\app.res.o || exit /b 1
g++ -std=c++17 -O2 -DNDEBUG -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0A00 -municode -mwindows -static -s -o build\PowerShellParser.exe src\core\decode.cpp src\core\records.cpp src\win\main.cpp src\win\acquire.cpp build\app.res.o -lwevtapi -lshell32 -lgdi32 -luser32 -ladvapi32 -ldwmapi -ld2d1 -ldwrite -lwindowscodecs -lsecur32 -lole32 || exit /b 1
del build\app.res.o
echo Built build\PowerShellParser.exe
