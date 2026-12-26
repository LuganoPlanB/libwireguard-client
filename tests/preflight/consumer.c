#include "smoke.h"

_Static_assert(__STDC_VERSION__ >= 201710L, "C17 is required");

int main(void)
{
    return wgc_preflight_smoke();
}
