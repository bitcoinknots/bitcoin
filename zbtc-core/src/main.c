#include <stdio.h>

#include "zbtc/version.h"

int main(void)
{
    (void)printf("ZBTC Core %s\n", ZBTC_VERSION_STRING);
    (void)printf("Status: bootstrap skeleton; blockchain functionality is not implemented.\n");
    return 0;
}
