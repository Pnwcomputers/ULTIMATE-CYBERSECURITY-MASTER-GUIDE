/* License: MIT, Copyright (c) 2024 Dolev Farhi. Adapted from Black Hat Bash (ch09/getuser.c); see NOTICE.md. */
#include <stdio.h>
#include <stdlib.h>

int main( void )
{
    // This has the potential to get hijacked 
    system("whoami");

    // Absolute path avoids PATH lookup for whoami; system() still runs /bin/sh
    system("/usr/bin/whoami");
    
    return 0;
}
