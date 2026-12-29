/* License: MIT, Copyright (c) 2024 Dolev Farhi. Copied from Black Hat Bash (ch12/system_sleep.c); see NOTICE.md. */
#include <stdio.h>
#include <stdlib.h>

int main(int argc,char* argv[]){
    int status;
    status = system("sleep 100");
    return status;
}
