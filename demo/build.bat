@echo off
rem builds the demo pair — run in x64 Native Tools Command Prompt
cl /nologo /LD /O2 v1.c /Fe:v1.dll
cl /nologo /LD /O2 v2.c /Fe:v2.dll
echo [ok] v1.dll v2.dll
