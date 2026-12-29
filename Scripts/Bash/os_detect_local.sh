#!/bin/bash
# License: MIT, Copyright (c) 2024 Dolev Farhi. Adapted from Black Hat Bash (ch08/os_detect.sh); see NOTICE.md.
OS="$(uname)"

case $OS in
  "Linux")
    OS="Linux"
    ;;
  "FreeBSD")
    OS="FreeBSD"
    ;;
  # Cygwin, MSYS2 and Git Bash (MinGW) report CYGWIN_NT-*, MSYS_NT-* and MINGW*_NT-*.
  "WindowsNT"|CYGWIN_NT*|MSYS_NT*|MINGW*_NT*)
    OS="Windows"
    ;;
  "Darwin") 
    OS="Mac"
    ;;
  *) 
    OS="Unknown"
  ;;
esac

echo "The detected operating system is ${OS}"

if [[ "${OS}" == "Unknown" ]]; then
  exit 1
fi

exit 0
